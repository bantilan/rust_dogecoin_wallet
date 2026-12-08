//! Session auth + CSRF for the wallet HTTP API.
//!
//! Model (loopback-only experimental build):
//! - `POST /api/auth/login {wallet, password}` verifies the password against
//!   the Argon2id-sealed seed and mints a session: an HttpOnly
//!   `SameSite=Strict session` cookie plus a CSRF token returned in the JSON
//!   body (the frontend keeps it in memory and sends `X-CSRF-Token`).
//! - Read-only wallet endpoints require the session cookie ([[AuthSession]]).
//! - Every mutating endpoint additionally requires the CSRF header ([[Authed]]).
//! - The unlocked seed lives ONLY in server memory inside the session; it is
//!   never serialized, logged, or sent to the frontend. PQ secret keys
//!   generated via the API likewise stay server-side, referenced by id.
//! - Sessions expire after 12h absolute; password attempts are rate-limited
//!   per wallet (5 failures → 60s lockout) to blunt guessing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, StatusCode};

use crate::api::{ApiError, ApiState};
use crate::crypto::{Algorithm, SecretBytes};

/// Absolute session lifetime (seconds).
pub const SESSION_TTL_SECS: i64 = 12 * 3600;
/// Password failures before a wallet locks out.
const MAX_FAILURES: u32 = 5;
/// Lockout duration (seconds).
const LOCKOUT_SECS: i64 = 60;
/// Session-id cookie name.
pub const SESSION_COOKIE: &str = "session";
/// CSRF header name.
pub const CSRF_HEADER: &str = "x-csrf-token";

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_token_hex() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

/// A server-side PQ key: secrets stay here, the frontend only sees `id`,
/// sizes, the public prefix and the fingerprint.
#[derive(Clone)]
pub struct StoredPqKey {
    pub id: String,
    pub algorithm: Algorithm,
    pub pk: Vec<u8>,
    pub sk: SecretBytes,
    pub fingerprint: String,
    pub created_at: i64,
}

/// Public fingerprint of a PQ public key (safe to show / export).
pub fn pq_fingerprint(algorithm: Algorithm, pk: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"dogecoin-pq-wallet/pq-fingerprint-v1");
    h.update(algorithm.name().as_bytes());
    h.update(pk);
    hex::encode(h.finalize())
}

#[derive(Clone)]
pub struct Session {
    pub id: String,
    pub csrf: String,
    pub wallet: String,
    /// Unlocked seed. Server memory only — never serialized or logged.
    pub seed: SecretBytes,
    /// Wallet's derivation scheme (fixed at creation; drives address math).
    pub derivation: crate::wallet::hd::Derivation,
    pub pq_keys: HashMap<String, StoredPqKey>,
    pub created_at: i64,
}

impl Session {
    pub fn expired(&self, now: i64) -> bool {
        now.saturating_sub(self.created_at) > SESSION_TTL_SECS
    }
}

#[derive(Default)]
struct LoginGuard {
    failures: u32,
    locked_until: i64,
}

/// Session store shared by all handlers.
#[derive(Clone, Default)]
pub struct SessionStore {
    inner: Arc<Mutex<SessionStoreInner>>,
}

#[derive(Default)]
struct SessionStoreInner {
    sessions: HashMap<String, Session>,
    guards: HashMap<String, LoginGuard>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(
        &self,
        wallet: &str,
        seed: SecretBytes,
        derivation: crate::wallet::hd::Derivation,
    ) -> Session {
        let session = Session {
            id: random_token_hex(),
            csrf: random_token_hex(),
            wallet: wallet.to_string(),
            seed,
            derivation,
            pq_keys: HashMap::new(),
            created_at: now_unix(),
        };
        self.inner
            .lock()
            .expect("session lock")
            .sessions
            .insert(session.id.clone(), session.clone());
        session
    }

    pub fn get(&self, id: &str) -> Option<Session> {
        let mut inner = self.inner.lock().expect("session lock");
        let s = inner.sessions.get(id)?.clone();
        if s.expired(now_unix()) {
            inner.sessions.remove(id);
            return None;
        }
        Some(s)
    }

    pub fn destroy(&self, id: &str) {
        self.inner.lock().expect("session lock").sessions.remove(id);
    }

    /// Insert a PQ key into a session; returns the stored record.
    pub fn insert_pq_key(
        &self,
        session_id: &str,
        algorithm: Algorithm,
        pk: Vec<u8>,
        sk: SecretBytes,
    ) -> Option<StoredPqKey> {
        let mut inner = self.inner.lock().expect("session lock");
        let s = inner.sessions.get_mut(session_id)?;
        let id = format!("pq-{}", &random_token_hex()[..12]);
        let key = StoredPqKey {
            id: id.clone(),
            algorithm,
            fingerprint: pq_fingerprint(algorithm, &pk),
            pk,
            sk,
            created_at: now_unix(),
        };
        s.pq_keys.insert(id, key.clone());
        Some(key)
    }

    pub fn pq_key(&self, session_id: &str, key_id: &str) -> Option<StoredPqKey> {
        self.get(session_id)?.pq_keys.get(key_id).cloned()
    }

    /// Rate-limit check. `Ok(())` allows the attempt; `Err(retry_after)` refuses.
    pub fn check_login_allowed(&self, wallet: &str) -> Result<(), i64> {
        let inner = self.inner.lock().expect("session lock");
        if let Some(g) = inner.guards.get(wallet) {
            let now = now_unix();
            if g.failures >= MAX_FAILURES && now < g.locked_until {
                return Err(g.locked_until - now);
            }
        }
        Ok(())
    }

    pub fn record_login_success(&self, wallet: &str) {
        self.inner
            .lock()
            .expect("session lock")
            .guards
            .remove(wallet);
    }

    pub fn record_login_failure(&self, wallet: &str) {
        let mut inner = self.inner.lock().expect("session lock");
        let g = inner.guards.entry(wallet.to_string()).or_default();
        g.failures = g.failures.saturating_add(1);
        if g.failures >= MAX_FAILURES {
            g.locked_until = now_unix() + LOCKOUT_SECS;
        }
    }
}

/// Read-only wallet access: valid session cookie. No CSRF needed (GETs).
pub struct AuthSession(pub Session);

/// Mutating access: valid session cookie AND matching `X-CSRF-Token` header.
pub struct Authed(pub Session);

fn session_id_from_headers(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for pair in cookie.split(';') {
        let pair = pair.trim();
        if let Some(v) = pair.strip_prefix(&format!("{SESSION_COOKIE}=")) {
            let v = v.trim().trim_matches('"');
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn extract_session(headers: &HeaderMap, state: &ApiState) -> Result<Session, ApiError> {
    let id = session_id_from_headers(headers)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "not logged in"))?;
    state
        .sessions
        .get(&id)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "session expired; log in again"))
}

impl AuthSession {
    /// Handler helper: `let session = AuthSession::require(&state, &headers)?.0;`
    pub fn require(state: &ApiState, headers: &HeaderMap) -> Result<Self, ApiError> {
        Ok(AuthSession(extract_session(headers, state)?))
    }
}

impl Authed {
    /// Handler helper (mutating endpoints): session cookie + CSRF header.
    pub fn require(state: &ApiState, headers: &HeaderMap) -> Result<Self, ApiError> {
        let session = extract_session(headers, state)?;
        let token = headers
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        // Constant-time compare (lengths equal by construction, but be strict).
        let ok = token.len() == session.csrf.len()
            && subtle_eq(token.as_bytes(), session.csrf.as_bytes());
        if !ok {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "missing or wrong X-CSRF-Token",
            ));
        }
        Ok(Authed(session))
    }
}

fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// `Set-Cookie` value for a fresh login.
pub fn login_cookie(session_id: &str) -> String {
    format!("{SESSION_COOKIE}={session_id}; Path=/; HttpOnly; SameSite=Strict")
}

/// `Set-Cookie` value that clears the session.
pub fn logout_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_lifecycle_and_expiry() {
        let store = SessionStore::new();
        let s = store.create(
            "w",
            SecretBytes::new(vec![1; 32]),
            crate::wallet::hd::Derivation::Legacy,
        );
        assert!(store.get(&s.id).is_some());
        assert_ne!(s.id, s.csrf);
        store.destroy(&s.id);
        assert!(store.get(&s.id).is_none());
    }

    #[test]
    fn expired_session_rejected() {
        let store = SessionStore::new();
        let mut s = store.create(
            "w",
            SecretBytes::new(vec![1; 32]),
            crate::wallet::hd::Derivation::Legacy,
        );
        s.created_at -= SESSION_TTL_SECS + 1;
        store
            .inner
            .lock()
            .unwrap()
            .sessions
            .insert(s.id.clone(), s.clone());
        assert!(store.get(&s.id).is_none());
    }

    #[test]
    fn login_lockout_after_failures() {
        let store = SessionStore::new();
        assert!(store.check_login_allowed("w").is_ok());
        for _ in 0..MAX_FAILURES {
            store.record_login_failure("w");
        }
        assert!(store.check_login_allowed("w").is_err());
        store.record_login_success("w");
        assert!(store.check_login_allowed("w").is_ok());
    }

    #[test]
    fn pq_key_roundtrip_and_fingerprint_stable() {
        let store = SessionStore::new();
        let s = store.create(
            "w",
            SecretBytes::new(vec![1; 32]),
            crate::wallet::hd::Derivation::Legacy,
        );
        let k = store
            .insert_pq_key(
                &s.id,
                Algorithm::Falcon512,
                vec![9; 897],
                SecretBytes::new(vec![8; 1281]),
            )
            .unwrap();
        assert_eq!(k.fingerprint.len(), 64);
        assert_eq!(
            k.fingerprint,
            pq_fingerprint(Algorithm::Falcon512, &vec![9u8; 897])
        );
        let back = store.pq_key(&s.id, &k.id).unwrap();
        assert_eq!(back.pk.len(), 897);
        assert!(store.pq_key(&s.id, "pq-nope").is_none());
        // Debug of the secret-carrying store value must not leak key bytes.
        let dbg = format!("{:?}", back.sk);
        assert!(!dbg.contains("0808"));
    }

    #[test]
    fn cookie_parse_and_csrf_compare() {
        assert!(subtle_eq(b"abc", b"abc"));
        assert!(!subtle_eq(b"abc", b"abd"));
        assert!(!subtle_eq(b"abc", b"abcd"));
        assert_eq!(
            login_cookie("SID"),
            "session=SID; Path=/; HttpOnly; SameSite=Strict"
        );
        assert!(logout_cookie().contains("Max-Age=0"));
    }
}
