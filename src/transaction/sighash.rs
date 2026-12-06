//! Legacy `SIGHASH_ALL` sighash (the `dogecoin_tx_sighash32` equivalent).
//!
//! Algorithm (identical to Bitcoin legacy sighash; Dogecoin has no segwit):
//! serialize a copy of the tx with every input's `script_sig` emptied EXCEPT
//! input `index`, which gets `script_code` (the spent output's scriptPubKey
//! for P2PKH), then append the 4-byte LE hash type and take `SHA256d`.
//! The 32-byte digest is what ECDSA and the PQ schemes sign.

use sha2::{Digest, Sha256};

use super::{TxError, TxTemplate};

/// `SIGHASH_ALL` — the only hash type this wallet produces.
pub const SIGHASH_ALL: u32 = 1;

/// Compute the 32-byte sighash digest for input `index`.
pub fn sighash32(
    tx: &TxTemplate,
    index: usize,
    script_code: &[u8],
    hash_type: u32,
) -> Result<[u8; 32], TxError> {
    if hash_type != SIGHASH_ALL {
        return Err(TxError::InvalidInput(format!(
            "unsupported sighash type {hash_type} (only SIGHASH_ALL=1)"
        )));
    }
    if index >= tx.vin.len() {
        return Err(TxError::InvalidInput(format!(
            "sighash input index {index} out of range (vin={})",
            tx.vin.len()
        )));
    }
    let mut clone = tx.clone();
    for (i, vin) in clone.vin.iter_mut().enumerate() {
        vin.script_sig = if i == index {
            script_code.to_vec()
        } else {
            Vec::new()
        };
    }
    let mut preimage = clone.serialize();
    preimage.extend_from_slice(&hash_type.to_le_bytes());
    let first = Sha256::digest(&preimage);
    let second = Sha256::digest(first);
    Ok(second.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{TxIn, TxOut};

    fn fixture() -> (TxTemplate, Vec<u8>) {
        let spk = vec![
            0x76, 0xa9, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x88, 0xac,
        ];
        let tx = TxTemplate::new(
            vec![TxIn::unsigned([0xAA; 32], 0), TxIn::unsigned([0xBB; 32], 1)],
            vec![TxOut {
                value_koinu: 50_000_000,
                script_pubkey: spk.clone(),
            }],
        );
        (tx, spk)
    }

    #[test]
    fn golden_vector_regression() {
        // Golden vector cross-checked with an independent Python
        // implementation of legacy SIGHASH_ALL (scriptCode-substituted
        // SHA256d); pins exact bytes so serialization drift fails loudly.
        let (tx, spk) = fixture();
        let h0 = sighash32(&tx, 0, &spk, SIGHASH_ALL).unwrap();
        let h1 = sighash32(&tx, 1, &spk, SIGHASH_ALL).unwrap();
        assert_eq!(
            hex::encode(h0),
            "cec3f527fba594c5da656f6e9f9f31bcaac295fb3a46888c513e2e10f3d69f20"
        );
        assert_eq!(
            hex::encode(h1),
            "a97899ea7ab2023d23a3306c0e4a2c41629cf04b78fd418f85acadd559277804"
        );
    }

    #[test]
    fn sighash_binds_to_index_script_and_tx() {
        let (tx, spk) = fixture();
        let base = sighash32(&tx, 0, &spk, SIGHASH_ALL).unwrap();
        // Different index.
        assert_ne!(base, sighash32(&tx, 1, &spk, SIGHASH_ALL).unwrap());
        // Different script code.
        let mut other = spk.clone();
        other[3] ^= 0x01;
        assert_ne!(base, sighash32(&tx, 0, &other, SIGHASH_ALL).unwrap());
        // Different output value.
        let mut tx2 = tx.clone();
        tx2.vout[0].value_koinu += 1;
        assert_ne!(base, sighash32(&tx2, 0, &spk, SIGHASH_ALL).unwrap());
        // Existing scriptSigs are ignored (cleared before hashing).
        let mut tx3 = tx.clone();
        tx3.vin[0].script_sig = vec![0xde, 0xad];
        assert_eq!(base, sighash32(&tx3, 0, &spk, SIGHASH_ALL).unwrap());
    }

    #[test]
    fn bad_index_and_type_rejected() {
        let (tx, spk) = fixture();
        assert!(sighash32(&tx, 2, &spk, SIGHASH_ALL).is_err());
        assert!(sighash32(&tx, 0, &spk, 2).is_err());
        assert!(sighash32(&tx, 0, &spk, 0).is_err());
    }
}
