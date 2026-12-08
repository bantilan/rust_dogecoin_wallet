//! Stage 5 integration tests: AEAD encryption / decryption, wallet
//! create / unlock, SQLite storage, and encrypted backup export / restore.
//! KDF uses minimal in-test params (fast); production defaults are separate.

use rust_dogecoin_wallet::config::Network;
use rust_dogecoin_wallet::storage::backup::{export_backup, import_backup, BackupWallet};
use rust_dogecoin_wallet::storage::{Storage, StoredTx, StoredUtxo};
use rust_dogecoin_wallet::wallet::{derive_key, random_salt, seal, KdfParams, Wallet, WalletError};

fn kdf() -> KdfParams {
    KdfParams::new(8, 1, 1).unwrap() // minimal, test-only params
}

#[test]
fn kdf_params_reject_degenerate_and_derive_deterministically() {
    assert!(KdfParams::new(7, 1, 1).is_err());
    assert!(KdfParams::new(8, 0, 1).is_err());
    assert!(KdfParams::new(8, 1, 0).is_err());
    let salt = random_salt();
    assert_eq!(salt.len(), 16);
    let a = derive_key(b"password", &salt, kdf()).unwrap();
    let b = derive_key(b"password", &salt, kdf()).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.len(), 32);
    // Wrong password / salt -> different key, empty password -> AuthFailed.
    assert_ne!(a, derive_key(b"other", &salt, kdf()).unwrap());
    assert_ne!(a, derive_key(b"password", &random_salt(), kdf()).unwrap());
    assert!(matches!(
        derive_key(b"", &salt, kdf()),
        Err(WalletError::AuthFailed)
    ));
}

#[test]
fn seal_unseal_roundtrip_and_tamper_rejection() {
    let salt = random_salt();
    let key = derive_key(b"pw", &salt, kdf()).unwrap();
    let plaintext = b"32-byte seed material..........\x00";
    assert_eq!(plaintext.len(), 32);
    let sealed = seal::seal(&key, plaintext).unwrap();
    // nonce (24 B) + ciphertext + 16 B Poly1305 tag.
    assert_eq!(sealed.len(), 24 + plaintext.len() + 16);
    assert_eq!(seal::unseal(&key, &sealed).unwrap(), plaintext);
    // Fresh seals use fresh nonces: same plaintext -> different bytes.
    assert_ne!(sealed, seal::seal(&key, plaintext).unwrap());
    // Any tamper fails closed as AuthFailed (no oracle detail).
    let mut bad = sealed.clone();
    bad[30] ^= 0x01;
    assert!(matches!(
        seal::unseal(&key, &bad),
        Err(WalletError::AuthFailed)
    ));
    // Truncation and wrong key also fail.
    assert!(matches!(
        seal::unseal(&key, &sealed[..sealed.len() - 1]),
        Err(WalletError::AuthFailed)
    ));
    assert!(matches!(
        seal::unseal(&key, &[]),
        Err(WalletError::AuthFailed)
    ));
    let other = derive_key(b"other", &salt, kdf()).unwrap();
    assert!(matches!(
        seal::unseal(&other, &sealed),
        Err(WalletError::AuthFailed)
    ));
}

#[test]
fn wallet_create_unlock_roundtrip() {
    let (w, seed) = Wallet::create("alice", Network::Testnet, b"correct", kdf()).unwrap();
    assert_eq!(w.name, "alice");
    assert_eq!(w.network, Network::Testnet);
    let back = w.unlock(b"correct").unwrap();
    assert_eq!(back.as_bytes(), seed.as_bytes());
    assert_eq!(back.len(), 32);
    // Debug output must not contain the seed.
    assert!(!format!("{w:?}").contains(&hex::encode(seed.as_bytes())));
    assert!(Wallet::create("", Network::Testnet, b"pw", kdf()).is_err());
}

#[test]
fn wallet_wrong_password_fails_without_oracle() {
    let (w, _) = Wallet::create("bob", Network::Testnet, b"right", kdf()).unwrap();
    assert!(matches!(w.unlock(b"wrong"), Err(WalletError::AuthFailed)));
    assert!(matches!(w.unlock(b""), Err(WalletError::AuthFailed)));
    assert!(matches!(w.unlock(b"right "), Err(WalletError::AuthFailed)));
    // Corrupt sealed blob is indistinguishable from a wrong password.
    let mut corrupt = w.clone();
    corrupt.sealed_seed[30] ^= 0xff;
    assert!(matches!(
        corrupt.unlock(b"right"),
        Err(WalletError::AuthFailed)
    ));
}

#[test]
fn wallet_addresses_deterministic_indexed_and_network_typed() {
    let (_, seed) = Wallet::create("c", Network::Testnet, b"pw", kdf()).unwrap();
    let a0 = Wallet::address_at(&seed, Network::Testnet, 0).unwrap();
    let a0b = Wallet::address_at(&seed, Network::Testnet, 0).unwrap();
    let a1 = Wallet::address_at(&seed, Network::Testnet, 1).unwrap();
    assert_eq!(a0.address, a0b.address);
    assert_ne!(a0.address, a1.address);
    assert_eq!(a0.pubkey_compressed.len(), 33);
    assert_eq!(a0.script_pubkey.len(), 25);
    // Network typing: testnet m/n, mainnet D, regtest distinct encoding.
    assert!(a0.address.starts_with('m') || a0.address.starts_with('n'));
    let main = Wallet::address_at(&seed, Network::Mainnet, 0).unwrap();
    assert!(main.address.starts_with('D'));
    let reg = Wallet::address_at(&seed, Network::Regtest, 0).unwrap();
    assert_ne!(reg.address, a0.address);
    assert_ne!(reg.address, main.address);
}

#[test]
fn storage_wallet_save_load_list() {
    let db = Storage::open(":memory:").unwrap();
    assert!(db.load_wallet("ghost").unwrap().is_none());
    let (w, _) = Wallet::create("w1", Network::Testnet, b"pw", kdf()).unwrap();
    db.save_wallet(&w).unwrap();
    assert!(matches!(
        db.save_wallet(&w),
        Err(WalletError::AlreadyExists(_))
    ));
    let back = db.load_wallet("w1").unwrap().unwrap();
    assert_eq!(back.name, "w1");
    assert_eq!(back.network, Network::Testnet);
    assert_eq!(back.salt, w.salt);
    assert_eq!(back.sealed_seed, w.sealed_seed);
    assert_eq!(back.unlock(b"pw").unwrap().len(), 32);
    assert_eq!(db.list_wallets().unwrap(), vec!["w1".to_string()]);
    db.record_address(
        "w1",
        rust_dogecoin_wallet::wallet::hd::AddressPurpose::Receive,
        0,
        "nAddr",
        &[0x02u8; 33],
        &[0x76u8; 25],
        0,
    )
    .unwrap();
}

#[test]
fn storage_utxo_tracking_and_balance() {
    let db = Storage::open(":memory:").unwrap();
    let mk = |vout: u32, addr: &str, value: i64| StoredUtxo {
        txid_hex: "ab".repeat(32),
        vout,
        address: addr.to_string(),
        spk: vec![0x76, 0xa9],
        value_koinu: value,
        height: Some(100),
    };
    db.upsert_utxo(&mk(0, "nA", 500_000)).unwrap();
    db.upsert_utxo(&mk(1, "nA", 300_000)).unwrap();
    db.upsert_utxo(&mk(2, "nB", 100_000)).unwrap();
    assert_eq!(db.list_utxos(None).unwrap().len(), 3);
    assert_eq!(db.list_utxos(Some("nA")).unwrap().len(), 2);
    assert_eq!(db.tracked_balance_koinu(None).unwrap(), 900_000);
    assert_eq!(db.tracked_balance_koinu(Some("nA")).unwrap(), 800_000);
    db.delete_utxo(&"ab".repeat(32), 1).unwrap();
    assert_eq!(db.tracked_balance_koinu(None).unwrap(), 600_000);
    // Negative values rejected (koinu integrity).
    assert!(db.upsert_utxo(&mk(9, "nA", -1)).is_err());
}

#[test]
fn storage_tx_tracking() {
    let db = Storage::open(":memory:").unwrap();
    let tx = StoredTx {
        txid_hex: "cd".repeat(32),
        mode: "falcon512-commit".to_string(),
        raw_hex: "01000000".to_string(),
        created_at: 1_700_000_000,
        confirmations: 0,
        block_height: None,
    };
    db.record_tx(&tx).unwrap();
    let back = db.get_tx(&"cd".repeat(32)).unwrap().unwrap();
    assert_eq!(back.mode, "falcon512-commit");
    assert_eq!(back.confirmations, 0);
    db.set_confirmations(&"cd".repeat(32), 6, Some(6_200_000))
        .unwrap();
    let back = db.get_tx(&"cd".repeat(32)).unwrap().unwrap();
    assert_eq!(
        (back.confirmations, back.block_height),
        (6, Some(6_200_000))
    );
    assert_eq!(db.list_txs(10).unwrap().len(), 1);
    assert!(db.get_tx(&"00".repeat(32)).unwrap().is_none());
}

fn sample_backup_wallet() -> BackupWallet {
    BackupWallet {
        name: "w".to_string(),
        network: "testnet".to_string(),
        salt_hex: hex::encode([0x01u8; 16]),
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
        sealed_seed_hex: hex::encode(vec![0x02u8; 56]),
        derivation: None,
        next_change_idx: None,
    }
}

#[test]
fn backup_export_import_roundtrip() {
    let wallets = vec![sample_backup_wallet()];
    let json = export_backup(b"envelope-pw", kdf(), &wallets, &[], &[]).unwrap();
    // Envelope must not leak wallet names in cleartext.
    assert!(!json.contains("\"name\": \"w\""));
    let back = import_backup(b"envelope-pw", &json).unwrap();
    assert_eq!(back.wallets, wallets);
    assert!(back.addresses.is_empty() && back.pairs.is_empty());
    assert!(export_backup(b"", kdf(), &wallets, &[], &[]).is_err());
}

#[test]
fn backup_rejects_wrong_password_version_tamper() {
    let json = export_backup(b"pw1", kdf(), &[sample_backup_wallet()], &[], &[]).unwrap();
    assert!(import_backup(b"pw2", &json).is_err());
    assert!(import_backup(b"", &json).is_err());
    assert!(import_backup(b"pw1", "not json").is_err());
    assert!(import_backup(b"pw1", "{}").is_err());
    let bad_version = json.replace("\"version\": 2", "\"version\": 99");
    assert_ne!(bad_version, json);
    assert!(import_backup(b"pw1", &bad_version).is_err());
    // Flipping a hex char in the sealed payload must fail AEAD (or parse).
    let start = json.find("\"sealed_hex\": \"").unwrap() + "\"sealed_hex\": \"".len();
    let mut tampered = json.clone();
    let replacement = if tampered.as_bytes()[start] == b'a' {
        b'b'
    } else {
        b'a'
    };
    tampered.replace_range(start..start + 1, &(replacement as char).to_string());
    assert!(import_backup(b"pw1", &tampered).is_err());
}

#[test]
fn backup_restore_into_fresh_db_unlocks_with_original_password() {
    // Full disaster-recovery path: create -> save -> export -> fresh db ->
    // import -> save -> load -> unlock. Mirrors the CLI export/import flow.
    let db = Storage::open(":memory:").unwrap();
    let (w, seed) = Wallet::create("recover-me", Network::Testnet, b"wallet-pw", kdf()).unwrap();
    db.save_wallet(&w).unwrap();
    let backup = BackupWallet {
        name: w.name.clone(),
        network: "testnet".to_string(),
        salt_hex: hex::encode(w.salt),
        m_cost_kib: w.kdf.m_cost_kib,
        t_cost: w.kdf.t_cost,
        p_cost: w.kdf.p_cost,
        sealed_seed_hex: hex::encode(&w.sealed_seed),
        derivation: Some("legacy".to_string()),
        next_change_idx: Some(3),
    };
    let json = export_backup(b"envelope-pw", kdf(), &[backup], &[], &[]).unwrap();

    let fresh = Storage::open(":memory:").unwrap();
    let restored = import_backup(b"envelope-pw", &json).unwrap();
    assert_eq!(restored.wallets.len(), 1);
    for b in &restored.wallets {
        let salt: [u8; 16] = hex::decode(&b.salt_hex).unwrap().try_into().unwrap();
        fresh
            .save_wallet(&Wallet {
                name: b.name.clone(),
                network: Network::Testnet,
                salt,
                kdf: KdfParams::new(b.m_cost_kib, b.t_cost, b.p_cost).unwrap(),
                sealed_seed: hex::decode(&b.sealed_seed_hex).unwrap(),
                derivation: rust_dogecoin_wallet::wallet::hd::Derivation::Legacy,
            })
            .unwrap();
    }
    let loaded = fresh.load_wallet("recover-me").unwrap().unwrap();
    assert_eq!(
        loaded.unlock(b"wallet-pw").unwrap().as_bytes(),
        seed.as_bytes()
    );
    assert!(loaded.unlock(b"wrong").is_err());
}
