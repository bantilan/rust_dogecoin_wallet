//! P2PKH ECDSA input signing (`dogecoin_tx_sign_input` equivalent) and a
//! minimal scriptSig verifier.
//!
//! scriptSig layout: `<push(DER || SIGHASH_ALL)> <push(compressed pubkey)>`.
//! Verification parses those two pushes, checks `hash160(pubkey)` against the
//! spent P2PKH script, recomputes the sighash, and ECDSA-verifies. It does NOT
//! execute arbitrary scripts — carrier inputs are verified by
//! [`crate::verification`] instead.

use super::sighash::{sighash32, SIGHASH_ALL};
use super::{TxError, TxTemplate};
use crate::crypto::ecdsa;
use crate::wallet::{hash160, parse_p2pkh_script};

/// Sign input `index` (a P2PKH spend of `script_pubkey`) with `sk32`.
/// Returns the 33-byte compressed pubkey of the signer.
pub fn sign_p2pkh_input(
    tx: &mut TxTemplate,
    index: usize,
    script_pubkey: &[u8],
    sk32: &[u8],
) -> Result<[u8; 33], TxError> {
    if parse_p2pkh_script(script_pubkey).is_none() {
        return Err(TxError::InvalidInput(
            "sign_p2pkh_input needs a P2PKH scriptPubKey".to_string(),
        ));
    }
    let digest = sighash32(tx, index, script_pubkey, SIGHASH_ALL)?;
    let sig = ecdsa::sign_digest(sk32, &digest)?;
    let pk = ecdsa::public_compressed_from_secret(sk32)?;
    let mut sig_plus = sig.der;
    sig_plus.push(SIGHASH_ALL as u8);
    let mut script_sig = Vec::with_capacity(sig_plus.len() + 34);
    push_data(&mut script_sig, &sig_plus);
    push_data(&mut script_sig, &pk);
    tx.vin
        .get_mut(index)
        .ok_or_else(|| TxError::InvalidInput("input index out of range".to_string()))?
        .script_sig = script_sig;
    Ok(pk)
}

/// Verify a signed P2PKH input. `false` on any malformed/wrong data (never panics).
pub fn verify_p2pkh_input(tx: &TxTemplate, index: usize, script_pubkey: &[u8]) -> bool {
    let Some(want_hash) = parse_p2pkh_script(script_pubkey) else {
        return false;
    };
    let Some(vin) = tx.vin.get(index) else {
        return false;
    };
    let pushes = match parse_pushes(&vin.script_sig) {
        Some(p) => p,
        None => return false,
    };
    if pushes.len() != 2 || pushes[0].is_empty() || pushes[1].len() != 33 {
        return false;
    }
    // Last byte of the signature push is the sighash type.
    let (der, sighash_byte) = pushes[0].split_at(pushes[0].len() - 1);
    if sighash_byte[0] as u32 != SIGHASH_ALL {
        return false;
    }
    if hash160(&pushes[1]) != want_hash {
        return false;
    }
    let digest = match sighash32(tx, index, script_pubkey, SIGHASH_ALL) {
        Ok(d) => d,
        Err(_) => return false,
    };
    matches!(ecdsa::verify_digest(&pushes[1], &digest, der), Ok(true))
}

/// Canonical push encoding for lengths used here (≤ 520 bytes).
pub fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    if data.is_empty() {
        script.push(0x00); // OP_0
    } else if data.len() <= 75 {
        script.push(data.len() as u8);
        script.extend_from_slice(data);
    } else if data.len() <= 255 {
        script.push(0x4c); // OP_PUSHDATA1
        script.push(data.len() as u8);
        script.extend_from_slice(data);
    } else {
        script.push(0x4d); // OP_PUSHDATA2
        script.extend_from_slice(&(data.len() as u16).to_le_bytes());
        script.extend_from_slice(data);
    }
}

/// Strict push-only parser. `None` on any non-push opcode, truncated push, or
/// trailing bytes. OP_0 decodes to an empty push.
pub fn parse_pushes(script: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        if op == 0x00 {
            out.push(Vec::new());
        } else if op <= 75 {
            let n = op as usize;
            if i + n > script.len() {
                return None;
            }
            out.push(script[i..i + n].to_vec());
            i += n;
        } else if op == 0x4c {
            if i >= script.len() {
                return None;
            }
            let n = script[i] as usize;
            i += 1;
            if i + n > script.len() {
                return None;
            }
            out.push(script[i..i + n].to_vec());
            i += n;
        } else if op == 0x4d {
            if i + 1 >= script.len() {
                return None;
            }
            let n = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
            i += 2;
            if i + n > script.len() {
                return None;
            }
            out.push(script[i..i + n].to_vec());
            i += n;
        } else {
            return None; // not a push opcode
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{TxIn, TxOut};
    use crate::wallet::{p2pkh_address, p2pkh_script};

    fn key_and_spk() -> ([u8; 32], Vec<u8>) {
        let sk = [0x07u8; 32];
        let pk = ecdsa::public_compressed_from_secret(&sk).unwrap();
        let spk = p2pkh_script(&hash160(&pk));
        // Sanity: address encodes (also exercises the wallet path).
        let _ = p2pkh_address(&pk, 0x71).unwrap();
        (sk, spk)
    }

    fn spend_tx(spk: &[u8]) -> TxTemplate {
        TxTemplate::new(
            vec![TxIn::unsigned([0xCC; 32], 0)],
            vec![TxOut {
                value_koinu: 99_000_000,
                script_pubkey: spk.to_vec(),
            }],
        )
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let (sk, spk) = key_and_spk();
        let mut tx = spend_tx(&spk);
        let pk = sign_p2pkh_input(&mut tx, 0, &spk, &sk).unwrap();
        assert_eq!(pk, ecdsa::public_compressed_from_secret(&sk).unwrap());
        assert!(verify_p2pkh_input(&tx, 0, &spk));
        // The signature commits to the outputs: mutating one breaks verify.
        let mut evil = tx.clone();
        evil.vout[0].value_koinu += 1;
        assert!(!verify_p2pkh_input(&evil, 0, &spk));
    }

    #[test]
    fn wrong_key_wrong_spk_unsigned_fail() {
        let (sk, spk) = key_and_spk();
        let mut tx = spend_tx(&spk);
        assert!(!verify_p2pkh_input(&tx, 0, &spk)); // unsigned
        sign_p2pkh_input(&mut tx, 0, &spk, &sk).unwrap();
        let other_spk = p2pkh_script(&[0x99u8; 20]);
        assert!(!verify_p2pkh_input(&tx, 0, &other_spk));
        assert!(!verify_p2pkh_input(&tx, 1, &spk)); // bad index
        let mut bad = tx.clone();
        bad.vin[0].script_sig[5] ^= 0xff;
        assert!(!verify_p2pkh_input(&bad, 0, &spk));
    }

    #[test]
    fn push_codec_roundtrip_edge_lengths() {
        for len in [0, 1, 75, 76, 255, 256, 520] {
            let data = vec![0xABu8; len];
            let mut s = Vec::new();
            push_data(&mut s, &data);
            assert_eq!(parse_pushes(&s), Some(vec![data]));
        }
        assert_eq!(parse_pushes(&[]), Some(vec![]));
        assert_eq!(parse_pushes(&[0x51]), None); // OP_1 is not a push
        assert_eq!(parse_pushes(&[0x02, 0xAA]), None); // truncated
    }
}
