//! Dogechain public-API cross-check (`GET /api/v3/tx/{txid}`).
//!
//! The wallet NEVER depends on Dogechain for cryptographic validity — the
//! local verifier ([`crate::verification`]) is authoritative. This module
//! only fetches the explorer's *opinion* ([`DogechainPq`]) so the UI can show
//! `locally verified` vs `externally verified` separately and surface
//! discrepancies (e.g. explorer `commitment_only` while local says green
//! means TX_R never landed).
//!
//! Pure parsing ([`parse_tx_json`]) is unit-tested against captured mainnet
//! responses; only [`fetch_tx`] touches the network.

use std::time::Duration;

use super::ChainError;

/// Default public explorer base (override via `dogechain_url` config).
pub const DOGECHAIN_BASE: &str = "https://dogechain.com";

/// Explorer view of one transaction's post-quantum state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DogechainPq {
    /// `verified` | `commitment_only` | (future statuses pass through).
    pub status: String,
    pub role: Option<String>,
    pub algorithm: Option<String>,
    pub commitment_hex: Option<String>,
    pub sighash_hex: Option<String>,
    pub commitment_txid: Option<String>,
    pub reveal_txid: Option<String>,
    pub commitment_matched: Option<bool>,
    pub signature_verified: Option<bool>,
    pub pk_bytes: Option<u64>,
    pub sig_bytes: Option<u64>,
    pub parts_present: Option<u64>,
    pub parts_total: Option<u64>,
    pub opreturn_vout: Option<u64>,
    pub carrier_vouts: Vec<u64>,
    pub confirmations: Option<u64>,
}

impl DogechainPq {
    /// True only when the explorer reports a fully verified proof.
    pub fn is_verified(&self) -> bool {
        self.status == "verified"
            && self.commitment_matched == Some(true)
            && self.signature_verified == Some(true)
    }

    /// True when the explorer sees the commitment but no (valid) reveal.
    pub fn is_commitment_only(&self) -> bool {
        self.status == "commitment_only"
    }
}

/// Parse a Dogechain `/api/v3/tx/{txid}` body. Missing `post_quantum`
/// (plain tx) yields `Ok(None)`; malformed envelopes are errors.
pub fn parse_tx_json(body: &[u8]) -> Result<Option<DogechainPq>, ChainError> {
    let v: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| ChainError::Parse(format!("dogechain json: {e}")))?;
    let data = v
        .get("data")
        .ok_or_else(|| ChainError::Parse("dogechain body has no data".to_string()))?;
    let confirmations = data
        .get("transaction")
        .and_then(|t| t.get("confirmations"))
        .and_then(|c| c.as_u64());
    let Some(pq) = data.get("post_quantum") else {
        return Ok(None);
    };
    let status = pq
        .get("status")
        .and_then(|s| s.as_str())
        .ok_or_else(|| ChainError::Parse("dogechain post_quantum has no status".to_string()))?
        .to_string();
    let str_field = |name: &str| pq.get(name).and_then(|x| x.as_str()).map(str::to_string);
    let u64_field = |name: &str| pq.get(name).and_then(|x| x.as_u64());
    let bool_field = |name: &str| pq.get(name).and_then(|x| x.as_bool());
    let carrier_vouts = pq
        .get("carrier_vouts")
        .and_then(|x| x.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_default();
    Ok(Some(DogechainPq {
        status,
        role: str_field("role"),
        algorithm: str_field("algorithm"),
        commitment_hex: str_field("commitment_hex"),
        sighash_hex: str_field("sighash_hex"),
        commitment_txid: str_field("commitment_txid"),
        reveal_txid: str_field("reveal_txid"),
        commitment_matched: bool_field("commitment_matched"),
        signature_verified: bool_field("signature_verified"),
        pk_bytes: u64_field("pk_bytes"),
        sig_bytes: u64_field("sig_bytes"),
        parts_present: u64_field("parts_present"),
        parts_total: u64_field("parts_total"),
        opreturn_vout: u64_field("opreturn_vout"),
        carrier_vouts,
        confirmations,
    }))
}

/// Local view to compare against the explorer (all hex lowercase).
#[derive(Debug, Clone)]
pub struct LocalPqView {
    pub status_name: String,
    pub commitment_hex: String,
    pub sighash_hex: String,
    pub pk_len: usize,
    pub sig_len: usize,
}

/// Compare local verification against the explorer. Returns human-readable
/// discrepancy notes (empty = agreement). An explorer outage is NOT a
/// discrepancy — callers report `external verification unavailable`.
pub fn compare_local_vs_external(local: &LocalPqView, ext: &DogechainPq) -> Vec<String> {
    let mut notes = Vec::new();
    if ext.is_commitment_only() {
        notes.push(
            "explorer sees the commitment but no valid reveal (commitment_only); \
             if the local proof verifies, TX_R likely never landed on-chain"
                .to_string(),
        );
    }
    if let Some(hex) = &ext.commitment_hex {
        if !hex.eq_ignore_ascii_case(&local.commitment_hex) {
            notes.push(format!(
                "explorer commitment {} disagrees with local {}",
                hex, local.commitment_hex
            ));
        }
    }
    if let Some(hex) = &ext.sighash_hex {
        if !hex.eq_ignore_ascii_case(&local.sighash_hex) {
            notes.push(format!(
                "explorer sighash {} disagrees with local {}",
                hex, local.sighash_hex
            ));
        }
    }
    if ext.is_verified() && local.status_name != "fully-verified" {
        notes.push(format!(
            "explorer reports verified but local status is {}",
            local.status_name
        ));
    }
    if !ext.is_verified() && !ext.is_commitment_only() {
        notes.push(format!(
            "explorer reports unexpected status '{}'",
            ext.status
        ));
    }
    notes
}

/// Fetch + parse the explorer view (network I/O). `Ok(None)` when the
/// explorer has no such tx (HTTP 404) or no `post_quantum` section.
pub fn fetch_tx(
    base_url: &str,
    txid_hex: &str,
    timeout: Duration,
) -> Result<Option<DogechainPq>, ChainError> {
    let url = format!("{}/api/v3/tx/{txid_hex}", base_url.trim_end_matches('/'));
    let (code, body) =
        super::http::get(&url, timeout).map_err(|e| ChainError::Transport(e.to_string()))?;
    if code == 404 {
        return Ok(None);
    }
    if code != 200 {
        return Err(ChainError::Transport(format!("dogechain http {code}")));
    }
    parse_tx_json(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Captured (trimmed) mainnet responses — shapes observed 2026-12-07.
    const VERIFIED: &str = r#"{"status":"success","data":{
        "post_quantum":{"protocol":"libdogecoin_pqc_v1","role":"commitment",
        "algorithm":"falcon512","tag":"FLC1","status":"verified",
        "commitment_matched":true,"signature_verified":true,
        "commitment_hex":"cbc2aa285da340af98e55664786cbc9805fec091844009bf4a27aec402460e0e",
        "sighash_hex":"b394b655c6a7d220be614d333c1e3664363c637c010d2024ed03e8266c9c54ba",
        "commitment_txid":"8f8e1b1bf10926dc2f073922c45fc9b34777b2c98bfdce6b20c4e06881e941b4",
        "reveal_txid":"1b5411e82b7c985aee61f58b14d26c63f99e33fe5f28298e48d482b1cd6b66fe",
        "pk_bytes":897,"sig_bytes":655,"parts_present":1,"parts_total":1,
        "carrier_vouts":[3],"opreturn_vout":2},
        "transaction":{"hash":"8f8e1b1bf10926dc2f073922c45fc9b34777b2c98bfdce6b20c4e06881e941b4",
        "confirmations":81}}}"#;

    const COMMITMENT_ONLY: &str = r#"{"status":"success","data":{
        "post_quantum":{"protocol":"libdogecoin_pqc_v1","role":"commitment",
        "algorithm":"falcon512","tag":"FLC1","status":"commitment_only",
        "commitment_matched":false,"signature_verified":false,
        "commitment_hex":"c5042f6c9b124e019e893c1031a7e07868ca370c455451f1c3620e7a9a4f9592",
        "commitment_txid":"0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c",
        "carrier_vouts":[3],"opreturn_vout":2},
        "transaction":{"hash":"0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c",
        "confirmations":1986}}}"#;

    #[test]
    fn parses_verified_and_commitment_only_shapes() {
        let v = parse_tx_json(VERIFIED.as_bytes()).unwrap().unwrap();
        assert!(v.is_verified());
        assert!(!v.is_commitment_only());
        assert_eq!(v.algorithm.as_deref(), Some("falcon512"));
        assert_eq!((v.pk_bytes, v.sig_bytes), (Some(897), Some(655)));
        assert_eq!((v.parts_present, v.parts_total), (Some(1), Some(1)));
        assert_eq!(v.carrier_vouts, vec![3]);
        assert_eq!(v.confirmations, Some(81));
        let c = parse_tx_json(COMMITMENT_ONLY.as_bytes()).unwrap().unwrap();
        assert!(c.is_commitment_only());
        assert!(!c.is_verified());
        assert_eq!(c.sighash_hex, None);
        assert_eq!(c.confirmations, Some(1986));
    }

    #[test]
    fn plain_tx_yields_none_and_garbage_errors() {
        let plain =
            r#"{"status":"success","data":{"transaction":{"hash":"aa","confirmations":1}}}"#;
        assert!(parse_tx_json(plain.as_bytes()).unwrap().is_none());
        assert!(parse_tx_json(b"not json").is_err());
        assert!(parse_tx_json(b"{}").is_err());
    }

    #[test]
    fn comparison_flags_mismatches_only() {
        let v = parse_tx_json(VERIFIED.as_bytes()).unwrap().unwrap();
        let agree = LocalPqView {
            status_name: "fully-verified".to_string(),
            commitment_hex: "cbc2aa285da340af98e55664786cbc9805fec091844009bf4a27aec402460e0e"
                .to_string(),
            sighash_hex: "b394b655c6a7d220be614d333c1e3664363c637c010d2024ed03e8266c9c54ba"
                .to_string(),
            pk_len: 897,
            sig_len: 655,
        };
        assert!(compare_local_vs_external(&agree, &v).is_empty());
        let bad = LocalPqView {
            sighash_hex: "00".repeat(32),
            ..agree.clone()
        };
        assert_eq!(compare_local_vs_external(&bad, &v).len(), 1);
        let c = parse_tx_json(COMMITMENT_ONLY.as_bytes()).unwrap().unwrap();
        let notes = compare_local_vs_external(&agree, &c);
        assert!(notes.iter().any(|n| n.contains("commitment_only")));
        let _ = (agree.pk_len, agree.sig_len);
    }
}
