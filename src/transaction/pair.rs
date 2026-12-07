//! Commit/reveal pair lifecycle: one ordered build path, persistent states,
//! and offline adoption of pairs built before pair tracking existed.
//!
//! The full lifecycle (all offline until broadcast):
//! 1. sighash TX_BASE (input 0, SIGHASH_ALL) → 2. PQ-sign → 3. locally
//!    PQ-verify the fresh signature → 4. `commit = SHA256(pk || sig)` →
//! 5. build TX_C (OP_RETURN + carriers) → 6. ECDSA-sign TX_C → 7. final
//!    TX_C txid → 8. build TX_R over the final outpoints (fee from the
//!    measured size) → 9. locally verify TX_C + TX_R together → 10. persist
//!    the pair → 11. broadcast TX_C, then TX_R → 12. monitor + verify.
//!
//! [`build_prepared_pair`] performs steps 1–9; callers persist (10) before
//! any broadcast (11). [`adopt_pair_from_stored`] rebuilds the recovery
//! payload for pairs whose TX_C/TX_R already exist (e.g. built before pair
//! tracking): it NEVER re-signs — the original pk/sig come from the stored
//! TX_R carriers, and any mismatch fails loudly instead of minting a fresh
//! signature that could never match the on-chain commitment.

use super::commit::{build_commit_tx, reconstruct_tx_base};
use super::fees::required_tx_r_fee;
use super::reveal::build_reveal_tx;
use super::sighash::{sighash32, SIGHASH_ALL};
use super::{TxError, TxTemplate};
use crate::carrier::{parse_part_scriptsig, reassemble, CARRIER_SPK};
use crate::crypto::{commitment, Algorithm};

// ---------------------------------------------------------------------------
// Lifecycle states (persisted as snake_case names in `pq_pairs.state`)
// ---------------------------------------------------------------------------

/// Persistent commit/reveal lifecycle state. TX_C and TX_R confirmations are
/// tracked per-leg alongside (see [`crate::storage::PqPair`); both legs may
/// confirm in the same block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqState {
    Draft,
    PqSignatureGenerated,
    CommitmentPrepared,
    RevealPrepared,
    ReadyToBroadcast,
    CommitmentBroadcast,
    CommitmentInMempool,
    RevealBroadcast,
    RevealInMempool,
    CommitmentConfirmed,
    RevealConfirmed,
    PqVerificationPending,
    PqVerified,
    /// Explicit experimental commitment-only mode: no TX_R exists or is
    /// wanted. Never a silent fallback — only for `*-commit` builds.
    CommitmentOnly,
    RevealFailed,
    CommitmentMismatch,
    PqSignatureInvalid,
    CarrierSpentUnexpectedly,
    RecoveryRequired,
}

impl PqState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::PqSignatureGenerated => "pq_signature_generated",
            Self::CommitmentPrepared => "commitment_prepared",
            Self::RevealPrepared => "reveal_prepared",
            Self::ReadyToBroadcast => "ready_to_broadcast",
            Self::CommitmentBroadcast => "commitment_broadcast",
            Self::CommitmentInMempool => "commitment_in_mempool",
            Self::RevealBroadcast => "reveal_broadcast",
            Self::RevealInMempool => "reveal_in_mempool",
            Self::CommitmentConfirmed => "commitment_confirmed",
            Self::RevealConfirmed => "reveal_confirmed",
            Self::PqVerificationPending => "pq_verification_pending",
            Self::PqVerified => "pq_verified",
            Self::CommitmentOnly => "commitment_only",
            Self::RevealFailed => "reveal_failed",
            Self::CommitmentMismatch => "commitment_mismatch",
            Self::PqSignatureInvalid => "pq_signature_invalid",
            Self::CarrierSpentUnexpectedly => "carrier_spent_unexpectedly",
            Self::RecoveryRequired => "recovery_required",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "draft" => Some(Self::Draft),
            "pq_signature_generated" => Some(Self::PqSignatureGenerated),
            "commitment_prepared" => Some(Self::CommitmentPrepared),
            "reveal_prepared" => Some(Self::RevealPrepared),
            "ready_to_broadcast" => Some(Self::ReadyToBroadcast),
            "commitment_broadcast" => Some(Self::CommitmentBroadcast),
            "commitment_in_mempool" => Some(Self::CommitmentInMempool),
            "reveal_broadcast" => Some(Self::RevealBroadcast),
            "reveal_in_mempool" => Some(Self::RevealInMempool),
            "commitment_confirmed" => Some(Self::CommitmentConfirmed),
            "reveal_confirmed" => Some(Self::RevealConfirmed),
            "pq_verification_pending" => Some(Self::PqVerificationPending),
            "pq_verified" => Some(Self::PqVerified),
            "commitment_only" => Some(Self::CommitmentOnly),
            "reveal_failed" => Some(Self::RevealFailed),
            "commitment_mismatch" => Some(Self::CommitmentMismatch),
            "pq_signature_invalid" => Some(Self::PqSignatureInvalid),
            "carrier_spent_unexpectedly" => Some(Self::CarrierSpentUnexpectedly),
            "recovery_required" => Some(Self::RecoveryRequired),
            _ => None,
        }
    }

    /// Terminal: nothing further to broadcast or monitor.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::PqVerified
                | Self::CommitmentOnly
                | Self::CommitmentMismatch
                | Self::PqSignatureInvalid
        )
    }

    /// Needs operator attention or monitoring (the "pending" view).
    pub fn is_pending(self) -> bool {
        !self.is_terminal()
    }
}

/// State names for the pending/recovery view (order-stable for queries).
pub const PENDING_STATES: [&str; 15] = [
    "draft",
    "pq_signature_generated",
    "commitment_prepared",
    "reveal_prepared",
    "ready_to_broadcast",
    "commitment_broadcast",
    "commitment_in_mempool",
    "reveal_broadcast",
    "reveal_in_mempool",
    "commitment_confirmed",
    "reveal_confirmed",
    "pq_verification_pending",
    "reveal_failed",
    "carrier_spent_unexpectedly",
    "recovery_required",
];

// ---------------------------------------------------------------------------
// Carrier helpers (re-derived from bytes, never trusted from labels)
// ---------------------------------------------------------------------------

/// Vout indexes of the canonical carrier-P2SH outputs in TX_C.
pub fn carrier_vouts_of(txc: &TxTemplate) -> Vec<u32> {
    txc.vout
        .iter()
        .enumerate()
        .filter(|(_, o)| o.script_pubkey.as_slice() == CARRIER_SPK)
        .map(|(n, _)| n as u32)
        .collect()
}

/// Summed carrier output value in TX_C (saturating).
pub fn carrier_total_of(txc: &TxTemplate) -> i64 {
    txc.vout
        .iter()
        .filter(|o| o.script_pubkey.as_slice() == CARRIER_SPK)
        .map(|o| o.value_koinu)
        .fold(0, |a, b| a.saturating_add(b))
}

// ---------------------------------------------------------------------------
// One ordered build path (offline; broadcast + persist are the caller's job)
// ---------------------------------------------------------------------------

/// Fully prepared pair: both legs built, locally verified, ready to persist
/// and (after explicit approval) broadcast. `txr` is `None` for
/// commitment-only builds.
#[derive(Debug, Clone)]
pub struct PreparedPair {
    pub txc: TxTemplate,
    pub txr: Option<TxTemplate>,
    pub sighash: [u8; 32],
    pub pq_sig: Vec<u8>,
    pub commitment: [u8; 32],
    pub carrier_vouts: Vec<u32>,
    pub txr_fee_koinu: i64,
}

/// Build + locally verify a commit/reveal pair in one ordered pass.
/// `carrier_count == 0` selects the explicit commitment-only shape.
/// `ecdsa_sign` signs every TX_C input (wallet keys stay with the caller).
#[allow(clippy::too_many_arguments)]
pub fn build_prepared_pair(
    base: &TxTemplate,
    algorithm: Algorithm,
    pq_pk: &[u8],
    pq_sign: impl Fn(&[u8; 32]) -> Result<Vec<u8>, TxError>,
    input0_spk: &[u8],
    ecdsa_sign: impl Fn(&mut TxTemplate) -> Result<(), TxError>,
    carrier_count: usize,
    carrier_value_koinu: i64,
    txr_per_kb_koinu: i64,
    reveal_dest_spk: Vec<u8>,
) -> Result<PreparedPair, TxError> {
    let scheme = crate::crypto::scheme(algorithm);
    if !scheme.is_available() {
        return Err(TxError::Sign(format!(
            "{algorithm} backend unavailable in this build"
        )));
    }
    // 1–2. Sighash TX_BASE, PQ-sign.
    let sighash = sighash32(base, 0, input0_spk, SIGHASH_ALL)?;
    let pq_sig = pq_sign(&sighash)?;
    // 3. Locally verify the FRESH signature (fail closed, before committing).
    match scheme.verify(pq_pk, &sighash, &pq_sig) {
        Ok(true) => {}
        Ok(false) => {
            return Err(TxError::Sign(
                "fresh PQ signature failed local verification (malformed key/signature)"
                    .to_string(),
            ))
        }
        Err(e) => return Err(TxError::Sign(format!("fresh PQ signature invalid: {e}"))),
    }
    if carrier_count > 0 {
        super::fees::check_carrier_output(carrier_value_koinu, super::fees::CARRIER_OUTPUT_KOINU)?;
    }
    // 4–5. Commit, build TX_C.
    let commit = commitment::commitment32(pq_pk, &pq_sig);
    let (mut txc, _) =
        build_commit_tx(base, algorithm, &commit, carrier_count, carrier_value_koinu)?;
    // 6. ECDSA-sign TX_C, then self-verify input 0 (fail closed).
    ecdsa_sign(&mut txc)?;
    if !super::sign::verify_p2pkh_input(&txc, 0, input0_spk) {
        return Err(TxError::Sign(
            "TX_C input 0 failed ECDSA self-verification after signing".to_string(),
        ));
    }
    let carrier_vouts = carrier_vouts_of(&txc);
    if carrier_vouts.len() != carrier_count {
        return Err(TxError::Malformed(format!(
            "TX_C carries {} carrier outputs, want {carrier_count}",
            carrier_vouts.len()
        )));
    }
    if carrier_count == 0 {
        return Ok(PreparedPair {
            txc,
            txr: None,
            sighash,
            pq_sig,
            commitment: commit,
            carrier_vouts,
            txr_fee_koinu: 0,
        });
    }
    // 7–8. Final TX_C txid → TX_R over the final outpoints; fee from the
    // measured size (never a hardcoded constant).
    let mut serial = txc.txid();
    serial.reverse();
    let outpoints: Vec<([u8; 32], u32)> = carrier_vouts.iter().map(|v| (serial, *v)).collect();
    let probe = build_reveal_tx(
        algorithm,
        &outpoints,
        pq_pk,
        &pq_sig,
        reveal_dest_spk.clone(),
        carrier_value_koinu,
        0,
    )?;
    let txr_fee = required_tx_r_fee(probe.serialized_len(), txr_per_kb_koinu);
    super::fees::check_tx_r_fee(txr_fee, probe.serialized_len(), txr_per_kb_koinu)?;
    let txr = build_reveal_tx(
        algorithm,
        &outpoints,
        pq_pk,
        &pq_sig,
        reveal_dest_spk,
        carrier_value_koinu,
        txr_fee,
    )?;
    // 9. Verify TX_C + TX_R together before anyone persists or broadcasts.
    let carrier_total = carrier_total_of(&txc);
    let report =
        crate::verification::verify_full_reveal(&txc, &txr, algorithm, input0_spk, carrier_total);
    if report.status != crate::verification::VerificationStatus::FullyVerified {
        return Err(TxError::Sign(format!(
            "fresh pair failed local full-reveal verification: {} ({})",
            report.status, report.detail
        )));
    }
    Ok(PreparedPair {
        txc,
        txr: Some(txr),
        sighash,
        pq_sig,
        commitment: commit,
        carrier_vouts,
        txr_fee_koinu: txr_fee,
    })
}

// ---------------------------------------------------------------------------
// Offline adoption: recover the payload from already-stored raw transactions
// ---------------------------------------------------------------------------

/// Payload recovered from stored TX_C (+ TX_R) bytes. The PQ public key and
/// signature come from the TX_R carriers — the ORIGINAL bytes — and must
/// recommit-match the TX_C OP_RETURN; anything else is an error, never a
/// re-sign (a fresh randomized signature could not match the commitment).
#[derive(Debug, Clone)]
pub struct AdoptedPair {
    pub txc: TxTemplate,
    pub txr: Option<TxTemplate>,
    pub algorithm: Algorithm,
    pub commitment: [u8; 32],
    pub sighash: [u8; 32],
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
    pub carrier_vouts: Vec<u32>,
    pub carrier_each_koinu: i64,
    pub txr_fee_koinu: i64,
}

/// Rebuild the recovery payload from stored raw transactions.
/// `txr_raw` is `None` for commitment-only pairs (payload then stays empty:
/// without TX_R carriers the original signature is unrecoverable and the
/// pair reports that honestly instead of inventing one).
pub fn adopt_pair_from_stored(
    txc_raw: &[u8],
    txr_raw: Option<&[u8]>,
    input0_spk: &[u8],
) -> Result<AdoptedPair, TxError> {
    let txc = super::parse_legacy(txc_raw)?;
    let carrier_vouts = carrier_vouts_of(&txc);
    let carrier_total = carrier_total_of(&txc);
    let (base, algorithm, commit) = reconstruct_tx_base(&txc, carrier_total)?;
    let sighash = sighash32(&base, 0, input0_spk, SIGHASH_ALL)?;
    let carrier_each = carrier_vouts
        .first()
        .map(|v| txc.vout[*v as usize].value_koinu)
        .unwrap_or(0);

    let Some(txr_bytes) = txr_raw else {
        // Commitment-only: the original signature is NOT recoverable from
        // TX_C alone. Report that honestly (empty payload, commitment kept).
        return Ok(AdoptedPair {
            txc,
            txr: None,
            algorithm,
            commitment: commit,
            sighash,
            pk: Vec::new(),
            sig: Vec::new(),
            carrier_vouts,
            carrier_each_koinu: carrier_each,
            txr_fee_koinu: 0,
        });
    };
    let txr = super::parse_legacy(txr_bytes)?;
    // Every TX_R input must spend one of THIS TX_C's carrier outputs — never
    // another transaction's (wrong-txid and wrong-vout both fail here).
    let mut serial = txc.txid();
    serial.reverse();
    for (i, vin) in txr.vin.iter().enumerate() {
        if vin.prev_txid != serial {
            return Err(TxError::InvalidInput(format!(
                "TX_R input {i} spends {} instead of this TX_C",
                super::serial_to_txid_hex(&vin.prev_txid)
            )));
        }
        if !carrier_vouts.contains(&vin.vout) {
            return Err(TxError::InvalidInput(format!(
                "TX_R input {i} spends vout {} which is not a carrier output of this TX_C",
                vin.vout
            )));
        }
    }
    // Reassemble the ORIGINAL payload and recommit-match it.
    let mut parts = Vec::with_capacity(txr.vin.len());
    for (i, vin) in txr.vin.iter().enumerate() {
        parts.push(parse_part_scriptsig(&vin.script_sig).map_err(|e| {
            TxError::Malformed(format!("TX_R input {i} is not a carrier part: {e}"))
        })?);
    }
    if parts.is_empty() {
        return Err(TxError::Malformed("TX_R has no inputs".to_string()));
    }
    if parts.iter().any(|p| p.algorithm != algorithm) {
        return Err(TxError::Malformed(
            "TX_R carrier tag disagrees with the TX_C OP_RETURN tag".to_string(),
        ));
    }
    let (pk, sig) =
        reassemble(&parts).map_err(|e| TxError::Malformed(format!("carrier reassembly: {e}")))?;
    if !commitment::verify_commitment(&pk, &sig, &commit) {
        return Err(TxError::Malformed(
            "reassembled SHA256(pk||sig) does not match the TX_C commitment; \
             refusing to re-sign (a fresh signature could never match)"
                .to_string(),
        ));
    }
    // Full verification over the rebuilt base (sighash + PQ-verify).
    let report =
        crate::verification::verify_full_reveal(&txc, &txr, algorithm, input0_spk, carrier_total);
    if report.status != crate::verification::VerificationStatus::FullyVerified {
        return Err(TxError::Sign(format!(
            "stored pair failed full-reveal verification: {} ({})",
            report.status, report.detail
        )));
    }
    // TX_R fee from bytes: carrier inputs minus outputs (integer math).
    let inputs_total = carrier_each.checked_mul(txr.vin.len() as i64).unwrap_or(0);
    let txr_fee = inputs_total.saturating_sub(txr.total_out_koinu());
    Ok(AdoptedPair {
        txc,
        txr: Some(txr),
        algorithm,
        commitment: commit,
        sighash,
        pk,
        sig,
        carrier_vouts,
        carrier_each_koinu: carrier_each,
        txr_fee_koinu: txr_fee,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{TxIn, TxOut};
    use crate::wallet::{hash160, p2pkh_script};

    fn base_and_key() -> (TxTemplate, Vec<u8>, [u8; 32]) {
        let sk = [0x0Bu8; 32];
        let pk = crate::crypto::ecdsa::public_compressed_from_secret(&sk).unwrap();
        let spk = p2pkh_script(&hash160(&pk));
        let tx = TxTemplate::new(
            vec![TxIn::unsigned([0xD0; 32], 0)],
            vec![TxOut {
                value_koinu: 500_000_000,
                script_pubkey: spk.clone(),
            }],
        );
        (tx, spk, sk)
    }

    fn ecdsa_closure(
        spk: Vec<u8>,
        sk: [u8; 32],
    ) -> impl Fn(&mut TxTemplate) -> Result<(), TxError> {
        move |tx: &mut TxTemplate| {
            super::super::sign::sign_p2pkh_input(tx, 0, &spk, &sk)?;
            Ok(())
        }
    }

    #[test]
    fn state_names_roundtrip_and_pending_set() {
        for s in [
            PqState::Draft,
            PqState::PqSignatureGenerated,
            PqState::CommitmentPrepared,
            PqState::RevealPrepared,
            PqState::ReadyToBroadcast,
            PqState::CommitmentBroadcast,
            PqState::CommitmentInMempool,
            PqState::RevealBroadcast,
            PqState::RevealInMempool,
            PqState::CommitmentConfirmed,
            PqState::RevealConfirmed,
            PqState::PqVerificationPending,
            PqState::PqVerified,
            PqState::CommitmentOnly,
            PqState::RevealFailed,
            PqState::CommitmentMismatch,
            PqState::PqSignatureInvalid,
            PqState::CarrierSpentUnexpectedly,
            PqState::RecoveryRequired,
        ] {
            assert_eq!(PqState::parse(s.name()), Some(s));
        }
        assert_eq!(PqState::parse("bogus"), None);
        assert!(PqState::PqVerified.is_terminal());
        assert!(PqState::CommitmentOnly.is_terminal());
        assert!(!PqState::ReadyToBroadcast.is_terminal());
        assert!(PqState::RecoveryRequired.is_pending());
        assert!(!PqState::PqVerified.is_pending());
        assert_eq!(PENDING_STATES.len(), 15);
        for name in PENDING_STATES {
            assert!(PqState::parse(name).unwrap().is_pending(), "{name}");
        }
    }

    #[test]
    fn prepared_falcon_pair_builds_and_verifies() {
        let (base, spk, sk) = base_and_key();
        let scheme = crate::crypto::scheme(Algorithm::Falcon512);
        let kp = scheme.keygen().unwrap();
        let sk_bytes = kp.sk.as_bytes().to_vec();
        let prepared = build_prepared_pair(
            &base,
            Algorithm::Falcon512,
            &kp.pk,
            |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
            &spk,
            ecdsa_closure(spk.clone(), sk),
            1,
            100_000_000,
            100_000,
            spk.clone(),
        )
        .unwrap();
        assert_eq!(prepared.carrier_vouts, vec![2]);
        assert!(prepared.txr_fee_koinu >= 200_000);
        let txr = prepared.txr.unwrap();
        assert_eq!(txr.vin.len(), 1);
        assert!(commitment::verify_commitment(
            &kp.pk,
            &prepared.pq_sig,
            &prepared.commitment
        ));
    }

    #[test]
    fn commit_only_shape_has_no_reveal() {
        let (base, spk, sk) = base_and_key();
        let scheme = crate::crypto::scheme(Algorithm::Falcon512);
        let kp = scheme.keygen().unwrap();
        let sk_bytes = kp.sk.as_bytes().to_vec();
        let prepared = build_prepared_pair(
            &base,
            Algorithm::Falcon512,
            &kp.pk,
            |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
            &spk,
            ecdsa_closure(spk.clone(), sk),
            0,
            0,
            100_000,
            spk.clone(),
        )
        .unwrap();
        assert!(prepared.txr.is_none());
        assert!(prepared.carrier_vouts.is_empty());
        assert_eq!(prepared.txr_fee_koinu, 0);
    }

    #[test]
    fn broken_ecdsa_signer_fails_closed() {
        let (base, spk, _) = base_and_key();
        let scheme = crate::crypto::scheme(Algorithm::Falcon512);
        let kp = scheme.keygen().unwrap();
        let sk_bytes = kp.sk.as_bytes().to_vec();
        // Signer that signs nothing: input-0 self-verification must fail.
        let r = build_prepared_pair(
            &base,
            Algorithm::Falcon512,
            &kp.pk,
            |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
            &spk,
            |_| Ok(()),
            1,
            100_000_000,
            100_000,
            spk.clone(),
        );
        assert!(r.is_err());
    }

    #[test]
    fn adoption_recovers_payload_and_rejects_foreign_spends() {
        let (base, spk, sk) = base_and_key();
        let scheme = crate::crypto::scheme(Algorithm::Falcon512);
        let kp = scheme.keygen().unwrap();
        let sk_bytes = kp.sk.as_bytes().to_vec();
        let prepared = build_prepared_pair(
            &base,
            Algorithm::Falcon512,
            &kp.pk,
            |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
            &spk,
            ecdsa_closure(spk.clone(), sk),
            1,
            100_000_000,
            100_000,
            spk.clone(),
        )
        .unwrap();
        let txc_raw = prepared.txc.serialize();
        let txr_raw = prepared.txr.clone().unwrap().serialize();
        let adopted = adopt_pair_from_stored(&txc_raw, Some(&txr_raw), &spk).unwrap();
        assert_eq!(adopted.pk, kp.pk);
        assert_eq!(adopted.sig, prepared.pq_sig);
        assert_eq!(adopted.commitment, prepared.commitment);
        assert_eq!(adopted.sighash, prepared.sighash);
        assert_eq!(adopted.txr_fee_koinu, prepared.txr_fee_koinu);
        // TX_R spending a FOREIGN txid is refused (never adopt it).
        let mut evil = prepared.txr.unwrap();
        evil.vin[0].prev_txid = [0x99; 32];
        assert!(adopt_pair_from_stored(&txc_raw, Some(&evil.serialize()), &spk).is_err());
        // TX_R spending a non-carrier vout of the same TX_C is refused.
        let mut evil2 = txc_raw.clone();
        let _ = &mut evil2;
        let mut txr2 = super::super::parse_legacy(&txr_raw).unwrap();
        txr2.vin[0].vout = 0;
        assert!(adopt_pair_from_stored(&txc_raw, Some(&txr2.serialize()), &spk).is_err());
        // Commitment-only adoption keeps the commitment but no payload.
        let adopted = adopt_pair_from_stored(&txc_raw, None, &spk).unwrap();
        assert!(adopted.txr.is_none());
        assert!(adopted.pk.is_empty() && adopted.sig.is_empty());
        assert_eq!(adopted.commitment, prepared.commitment);
    }
}
