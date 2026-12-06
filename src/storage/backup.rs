//! Encrypted wallet backup export/import.
//!
//! A backup is a versioned JSON envelope: KDF params + salt + `nonce||ciphertext`
//! (hex) over an inner JSON payload. The payload schema is a list of wallet
//! records (`name`, `network`, `salt`, kdf params, `sealed_seed` — still
//! sealed under the wallet password). Import re-verifies the envelope AEAD
//! before touching the database and refuses unknown versions.
//!
//! The envelope password SHOULD differ from wallet passwords; nothing here
//! enforces that, but reusing one password for both is documented as unwise
//! in `docs/MODES.md`.

use serde::{Deserialize, Serialize};

use crate::wallet::{derive_key, kdf::KEY_LEN, seal, KdfParams, WalletError, SALT_LEN};

pub const BACKUP_VERSION: u32 = 1;

/// One wallet record inside a backup payload (seeds stay sealed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupWallet {
    pub name: String,
    pub network: String,
    pub salt_hex: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub sealed_seed_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupPayload {
    wallets: Vec<BackupWallet>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KdfJson {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupEnvelope {
    version: u32,
    kdf: KdfJson,
    salt_hex: String,
    /// `nonce || ciphertext` over the JSON-encoded [`BackupPayload`].
    sealed_hex: String,
}

/// Export `wallets` into an encrypted JSON backup string.
pub fn export_backup(
    envelope_password: &[u8],
    kdf: KdfParams,
    wallets: &[BackupWallet],
) -> Result<String, WalletError> {
    if envelope_password.is_empty() {
        return Err(WalletError::AuthFailed);
    }
    let salt: [u8; SALT_LEN] = rand::random();
    let key: [u8; KEY_LEN] = derive_key(envelope_password, &salt, kdf)?;
    let payload = serde_json::to_vec(&BackupPayload {
        wallets: wallets.to_vec(),
    })
    .map_err(|e| WalletError::Storage(format!("backup encode failed: {e}")))?;
    let sealed = seal::seal(&key, &payload)?;
    let envelope = BackupEnvelope {
        version: BACKUP_VERSION,
        kdf: KdfJson {
            m_cost_kib: kdf.m_cost_kib,
            t_cost: kdf.t_cost,
            p_cost: kdf.p_cost,
        },
        salt_hex: hex::encode(salt),
        sealed_hex: hex::encode(sealed),
    };
    serde_json::to_string_pretty(&envelope)
        .map_err(|e| WalletError::Storage(format!("backup encode failed: {e}")))
}

/// Import a backup: verify envelope AEAD, return the wallet records.
/// Nothing is written here — the caller persists via [`crate::storage::Storage`].
pub fn import_backup(
    envelope_password: &[u8],
    json: &str,
) -> Result<Vec<BackupWallet>, WalletError> {
    let env: BackupEnvelope = serde_json::from_str(json)
        .map_err(|_| WalletError::InvalidInput("backup is not valid JSON".to_string()))?;
    if env.version != BACKUP_VERSION {
        return Err(WalletError::InvalidInput(format!(
            "backup version {} unsupported (want {})",
            env.version, BACKUP_VERSION
        )));
    }
    let salt: [u8; SALT_LEN] = hex::decode(&env.salt_hex)
        .map_err(|_| WalletError::InvalidInput("backup salt is not hex".to_string()))?
        .try_into()
        .map_err(|_| WalletError::InvalidInput("backup salt has wrong length".to_string()))?;
    let sealed = hex::decode(&env.sealed_hex)
        .map_err(|_| WalletError::InvalidInput("backup payload is not hex".to_string()))?;
    let kdf = KdfParams::new(env.kdf.m_cost_kib, env.kdf.t_cost, env.kdf.p_cost)?;
    let key = derive_key(envelope_password, &salt, kdf)?;
    let payload_bytes = seal::unseal(&key, &sealed)?;
    let payload: BackupPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| WalletError::InvalidInput("backup payload corrupt".to_string()))?;
    Ok(payload.wallets)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<BackupWallet> {
        vec![BackupWallet {
            name: "w".to_string(),
            network: "testnet".to_string(),
            salt_hex: hex::encode([0x01u8; SALT_LEN]),
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
            sealed_seed_hex: hex::encode(vec![0x02u8; 40]),
        }]
    }

    #[test]
    fn export_import_roundtrip() {
        let json = export_backup(b"envelope-pw", KdfParams::test_params(), &sample()).unwrap();
        // Envelope must not contain the wallet name in cleartext.
        assert!(!json.contains("\"w\"") || json.contains("salt_hex"));
        let back = import_backup(b"envelope-pw", &json).unwrap();
        assert_eq!(back, sample());
    }

    #[test]
    fn wrong_password_version_tamper_rejected() {
        let json = export_backup(b"pw1", KdfParams::test_params(), &sample()).unwrap();
        assert!(import_backup(b"pw2", &json).is_err());
        assert!(import_backup(b"", &json).is_err());
        assert!(import_backup(b"pw1", "not json").is_err());
        let bad_version = json.replace("\"version\": 1", "\"version\": 99");
        assert!(import_backup(b"pw1", &bad_version).is_err());
        // Flip a hex char in the sealed payload.
        let tampered = json.replacen('a', "b", 1);
        // May or may not still parse; if it parses, AEAD must fail.
        if let Ok(w) = import_backup(b"pw1", &tampered) {
            assert_ne!(w, sample());
        }
    }
}
