//! Stage 5 integration tests: end-to-end TX_C + TX_R commit/reveal flows,
//! verification statuses, and broadcast-policy gates. Fully offline — the
//! only "broadcast" target is the in-memory MockProvider, which records
//! instead of sending.

use rust_dogecoin_wallet::blockchain::{
    BroadcastConfirm, BroadcastPolicy, ChainProvider, MockProvider,
};
use rust_dogecoin_wallet::config::Network;
use rust_dogecoin_wallet::crypto::{self, Algorithm};
use rust_dogecoin_wallet::transaction::commit::{build_and_sign_commit_tx, build_commit_tx};
use rust_dogecoin_wallet::transaction::reveal::build_reveal_tx;
use rust_dogecoin_wallet::transaction::sign::verify_p2pkh_input;
use rust_dogecoin_wallet::transaction::{parse_legacy, TxError, TxIn, TxOut, TxTemplate};
use rust_dogecoin_wallet::verification::{
    verify_commitment_only, verify_full_reveal, VerificationStatus,
};
use rust_dogecoin_wallet::wallet::{hash160, p2pkh_script};

const CARRIER_VALUE: i64 = 100_000_000; // 1 DOGE per carrier output

fn base_and_key() -> (TxTemplate, Vec<u8>, [u8; 32]) {
    let sk = [0x0Bu8; 32];
    let pk = crypto::ecdsa::public_compressed_from_secret(&sk).unwrap();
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

/// Display-order txid bytes -> serial-order prev_txid bytes.
fn txid_serial(tx: &TxTemplate) -> [u8; 32] {
    let mut b = tx.txid();
    b.reverse();
    b
}

fn full_roundtrip(algorithm: Algorithm, carrier_count: usize) {
    let (base, spk, sk) = base_and_key();
    let scheme = crypto::scheme(algorithm);
    assert!(scheme.is_available());
    let kp = scheme.keygen().unwrap();
    let sk_bytes = kp.sk.as_bytes().to_vec();
    let carrier_total = carrier_count as i64 * CARRIER_VALUE;

    let (txc, commit, pq_sig) = build_and_sign_commit_tx(
        &base,
        algorithm,
        &kp.pk,
        |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
        &spk,
        &sk,
        carrier_count,
        CARRIER_VALUE,
    )
    .unwrap();

    // TX_C shape: base output (deducted) + OP_RETURN + carriers; ECDSA-signed.
    assert_eq!(txc.vout.len(), 2 + carrier_count);
    assert_eq!(txc.vout[0].value_koinu, 500_000_000 - carrier_total);
    assert_eq!(txc.vout[1].value_koinu, 0);
    assert!(verify_p2pkh_input(&txc, 0, &spk));
    assert!(rust_dogecoin_wallet::crypto::commitment::verify_commitment(
        &kp.pk, &pq_sig, &commit
    ));

    // Commitment-only check.
    let r = verify_commitment_only(&txc, algorithm, &kp.pk, &pq_sig);
    assert_eq!(r.status, VerificationStatus::CommitmentMatch);
    assert!(r.status.is_success());

    // TX_R spends the carrier outputs (vouts 2..2+count).
    let serial = txid_serial(&txc);
    let outpoints: Vec<([u8; 32], u32)> =
        (0..carrier_count).map(|i| (serial, 2 + i as u32)).collect();
    let txr = build_reveal_tx(
        algorithm,
        &outpoints,
        &kp.pk,
        &pq_sig,
        spk.clone(),
        CARRIER_VALUE,
        200_000,
    )
    .unwrap();
    assert_eq!(txr.vin.len(), carrier_count);

    // Full reveal over the parsed wire bytes (serialize -> parse -> verify).
    let txc_wire = parse_legacy(&txc.serialize()).unwrap();
    let txr_wire = parse_legacy(&txr.serialize()).unwrap();
    let r = verify_full_reveal(&txc_wire, &txr_wire, algorithm, &spk, carrier_total);
    assert_eq!(
        r.status,
        VerificationStatus::FullyVerified,
        "detail: {}",
        r.detail
    );
    assert!(r.sighash_hex.unwrap().len() == 64);
}

#[test]
fn falcon512_commit_reveal_end_to_end() {
    full_roundtrip(Algorithm::Falcon512, 1);
}

#[test]
fn dilithium2_commit_reveal_end_to_end() {
    full_roundtrip(Algorithm::Dilithium2, 3);
}

#[test]
fn tampered_reveal_yields_commitment_mismatch_not_green() {
    let (base, spk, sk) = base_and_key();
    let scheme = crypto::scheme(Algorithm::Falcon512);
    let kp = scheme.keygen().unwrap();
    let sk_bytes = kp.sk.as_bytes().to_vec();
    let (txc, _, pq_sig) = build_and_sign_commit_tx(
        &base,
        Algorithm::Falcon512,
        &kp.pk,
        |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
        &spk,
        &sk,
        1,
        CARRIER_VALUE,
    )
    .unwrap();

    let mut bad_sig = pq_sig.clone();
    let mid = bad_sig.len() / 2;
    bad_sig[mid] ^= 0x01;
    // Commitment-only check catches it.
    let r = verify_commitment_only(&txc, Algorithm::Falcon512, &kp.pk, &bad_sig);
    assert_eq!(r.status, VerificationStatus::CommitmentMismatch);
    assert!(!r.status.is_success());
    // Full-reveal check catches it too.
    let serial = txid_serial(&txc);
    let txr = build_reveal_tx(
        Algorithm::Falcon512,
        &[(serial, 2)],
        &kp.pk,
        &bad_sig,
        spk.clone(),
        CARRIER_VALUE,
        200_000,
    )
    .unwrap();
    let r = verify_full_reveal(&txc, &txr, Algorithm::Falcon512, &spk, CARRIER_VALUE);
    assert_eq!(r.status, VerificationStatus::CommitmentMismatch);
}

#[test]
fn verify_maps_every_outcome_to_its_status() {
    let (base, spk, sk) = base_and_key();
    let scheme = crypto::scheme(Algorithm::Dilithium2);
    let kp = scheme.keygen().unwrap();
    let sk_bytes = kp.sk.as_bytes().to_vec();
    let (txc, _, pq_sig) = build_and_sign_commit_tx(
        &base,
        Algorithm::Dilithium2,
        &kp.pk,
        |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
        &spk,
        &sk,
        3,
        CARRIER_VALUE,
    )
    .unwrap();

    // No OP_RETURN at all.
    let r = verify_commitment_only(&base, Algorithm::Dilithium2, &kp.pk, &pq_sig);
    assert_eq!(r.status, VerificationStatus::CommitmentMissing);
    // Wrong algorithm for this OP_RETURN tag.
    let r = verify_commitment_only(&txc, Algorithm::Falcon512, &kp.pk, &pq_sig);
    assert_eq!(r.status, VerificationStatus::CommitmentMismatch);
    // ECDSA is not a PQ algorithm.
    let r = verify_commitment_only(&txc, Algorithm::Ecdsa, &kp.pk, &pq_sig);
    assert_eq!(r.status, VerificationStatus::Failed);
    // Reveal with a missing part.
    let serial = txid_serial(&txc);
    let full_outpoints: Vec<([u8; 32], u32)> = (0..3).map(|i| (serial, 2 + i)).collect();
    let txr = build_reveal_tx(
        Algorithm::Dilithium2,
        &full_outpoints,
        &kp.pk,
        &pq_sig,
        spk.clone(),
        CARRIER_VALUE,
        500_000,
    )
    .unwrap();
    let mut partial = txr.clone();
    partial.vin.pop();
    let r = verify_full_reveal(
        &txc,
        &partial,
        Algorithm::Dilithium2,
        &spk,
        3 * CARRIER_VALUE,
    );
    assert_eq!(r.status, VerificationStatus::RevealPartial);
    // Raccoon without the native lib is Unknown, never fake-green.
    if !crypto::scheme(Algorithm::RaccoonG44).is_available() {
        let r = verify_full_reveal(&txc, &txr, Algorithm::RaccoonG44, &spk, 3 * CARRIER_VALUE);
        assert_eq!(r.status, VerificationStatus::Unknown);
    }
    // Status codes are stable 0..=7.
    for (s, code) in [
        (VerificationStatus::Unknown, 0),
        (VerificationStatus::CommitmentMissing, 1),
        (VerificationStatus::CommitmentMatch, 2),
        (VerificationStatus::CommitmentMismatch, 3),
        (VerificationStatus::RevealPartial, 4),
        (VerificationStatus::RevealComplete, 5),
        (VerificationStatus::FullyVerified, 6),
        (VerificationStatus::Failed, 7),
    ] {
        assert_eq!(s.code(), code);
    }
}

#[test]
fn commit_tx_rejects_bad_shapes() {
    let (base, _, _) = base_and_key();
    assert!(build_commit_tx(&base, Algorithm::Ecdsa, &[0; 32], 0, 0).is_err());
    // Carrier value exceeds first output.
    assert!(build_commit_tx(&base, Algorithm::Falcon512, &[0; 32], 6, CARRIER_VALUE).is_err());
    // Negative carrier value, empty base.
    assert!(build_commit_tx(&base, Algorithm::Falcon512, &[0; 32], 1, -1).is_err());
    let empty = TxTemplate::new(vec![TxIn::unsigned([0; 32], 0)], vec![]);
    assert!(build_commit_tx(&empty, Algorithm::Falcon512, &[0; 32], 0, 0).is_err());
    // Reveal: wrong outpoint count, bad fee math, ECDSA.
    let pk = vec![0x11u8; 897];
    let sig = vec![0x22u8; 655];
    assert!(build_reveal_tx(
        Algorithm::Falcon512,
        &[],
        &pk,
        &sig,
        vec![],
        CARRIER_VALUE,
        0
    )
    .is_err());
    assert!(build_reveal_tx(Algorithm::Ecdsa, &[([0; 32], 0)], &pk, &sig, vec![], 1, 0).is_err());
    assert!(build_reveal_tx(
        Algorithm::Falcon512,
        &[([0xAA; 32], 2)],
        &pk,
        &sig,
        vec![],
        100_000,
        200_000
    )
    .is_err());
}

#[test]
fn ecdsa_p2pkh_sign_verify_roundtrip_and_output_tamper() {
    use rust_dogecoin_wallet::transaction::sign::sign_p2pkh_input;
    let (mut tx, spk, sk) = base_and_key();
    let pk = sign_p2pkh_input(&mut tx, 0, &spk, &sk).unwrap();
    assert_eq!(pk.len(), 33);
    assert!(verify_p2pkh_input(&tx, 0, &spk));
    // Tampering with an output invalidates the signature.
    let mut evil = tx.clone();
    evil.vout[0].value_koinu += 1;
    assert!(!verify_p2pkh_input(&evil, 0, &spk));
    // Wrong script, wrong index, unsigned input all fail closed.
    assert!(!verify_p2pkh_input(&tx, 0, &p2pkh_script(&[0x99u8; 20])));
    assert!(!verify_p2pkh_input(&tx, 3, &spk));
    let (plain, _, _) = base_and_key();
    assert!(!verify_p2pkh_input(&plain, 0, &spk));
}

#[test]
fn broadcast_policy_needs_confirm_and_blocks_mainnet() {
    let (base, _, _) = base_and_key();
    let raw_hex = hex::encode(base.serialize());

    // Testnet mock: unconfirmed broadcast refused, confirmed recorded.
    let testnet = MockProvider::new(Network::Testnet, 100);
    assert!(testnet
        .broadcast(&raw_hex, BroadcastConfirm::none())
        .is_err());
    let txid = testnet
        .broadcast(&raw_hex, BroadcastConfirm::confirmed())
        .unwrap();
    assert_eq!(txid.len(), 64);
    assert_eq!(testnet.broadcast_log().len(), 1);
    // Garbage hex / non-tx bytes refused even when confirmed.
    assert!(testnet
        .broadcast("zzzz", BroadcastConfirm::confirmed())
        .is_err());
    assert!(testnet
        .broadcast("0102", BroadcastConfirm::confirmed())
        .is_err());

    // Mainnet: refused even WITH confirmation (kill-switch default false).
    let mainnet = MockProvider::new(Network::Mainnet, 6_000_000);
    assert!(mainnet
        .broadcast(&raw_hex, BroadcastConfirm::confirmed())
        .is_err());
    assert!(mainnet
        .broadcast(&raw_hex, BroadcastConfirm::none())
        .is_err());
    assert!(mainnet.broadcast_log().is_empty());

    // Policy unit checks mirror the provider behavior.
    let policy = BroadcastPolicy {
        network: Network::Mainnet,
        require_confirm: true,
        allow_mainnet_broadcast: false,
    };
    assert!(policy.check(BroadcastConfirm::confirmed()).is_err());
    let policy = BroadcastPolicy {
        network: Network::Testnet,
        require_confirm: true,
        allow_mainnet_broadcast: false,
    };
    assert!(policy.check(BroadcastConfirm::none()).is_err());
    assert!(policy.check(BroadcastConfirm::confirmed()).is_ok());
}
