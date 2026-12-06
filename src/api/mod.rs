//! Axum JSON API + static frontend for the experimental PQ Dogecoin wallet.
//!
//! Routes (loopback only):
//! - Public: `/health`, `/api/status`, `/api/algos`, `/api/estimate`,
//!   `/api/verify`, `/api/benchmark[.csv]`, `/api/tx/*`, `/api/qr`,
//!   `/api/auth/login|status`, `/api/wallet/create|list`, static `/` + assets.
//! - Session cookie: `/api/auth/logout`, `/api/wallet/balance|addresses`,
//!   `/api/pq/keys|export`, `/api/utxo/list`, `/api/address/lookup`,
//!   `/api/sweep/preview`, `/api/dashboard`, `/api/settings`.
//! - Session + CSRF: `/api/pq/keygen`, `/api/send/*`, `/api/utxo/add|remove|sync|sync-all`,
//!   `/api/sweep/build`, `/api/settings` (POST), `/api/backup/*`.
//!
//! Every JSON response carries `Cache-Control: no-store`; static assets carry
//! `X-Content-Type-Options: nosniff` and a `default-src 'self'` CSP.

pub mod auth;
pub mod qr;
pub mod routes;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Serialize;

use crate::config::{Config, Network};

pub const STAGE: &str = "stage4-api-frontend";

/// Phase-1 honesty banner: shown by the frontend on every page and returned
/// by the endpoints whose results could be misread as consensus guarantees.
pub const HONESTY: &str = "Phase-1 experiment: PQ proofs are supplementary, not consensus-enforced; never quantum-proof. Testnet default.";

/// Shared API state (cheap to clone; interior mutability where needed).
#[derive(Clone)]
pub struct ApiState {
    pub network: Network,
    pub db_path: String,
    pub config_path: String,
    config: Arc<Mutex<Config>>,
    pub sessions: auth::SessionStore,
    static_dir: PathBuf,
}

impl ApiState {
    pub fn new(config: Config, config_path: String, network: Network, static_dir: PathBuf) -> Self {
        let db_path = config.wallet.db_path.clone();
        Self {
            network,
            db_path,
            config_path,
            config: Arc::new(Mutex::new(config)),
            sessions: auth::SessionStore::new(),
            static_dir,
        }
    }

    pub fn config(&self) -> Config {
        self.config.lock().expect("config lock").clone()
    }

    pub fn set_config(&self, cfg: Config) {
        *self.config.lock().expect("config lock") = cfg;
    }

    #[cfg(test)]
    pub fn test_state() -> Self {
        Self::new(
            Config::default(),
            "config.toml".to_string(),
            Network::Testnet,
            PathBuf::from("static"),
        )
    }
}

/// JSON error with a status code. Messages are coarse and never include
/// secrets (lengths/counts only where relevant).
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: &str) -> Self {
        Self {
            status,
            message: message.to_string(),
        }
    }

    pub fn bad_request(message: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn unauthorized(message: &str) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    pub fn forbidden(message: &str) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn not_found(message: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn unavailable(message: &str) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }

    pub fn internal(message: &str) -> Self {
        // Never leak internals; log server-side, return a coarse message.
        tracing::warn!("api internal error: {message}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        api_json(self.status, &serde_json::json!({"error": self.message}))
    }
}

/// JSON response with `Cache-Control: no-store` (wallet data must not be cached).
pub fn api_json<T: Serialize>(status: StatusCode, value: &T) -> Response {
    let body = serde_json::to_string(value).unwrap_or_else(|_| r#"{"error":"encode"}"#.to_string());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(body.into())
        .expect("response build")
}

async fn fallback_404() -> Response {
    api_json(
        StatusCode::NOT_FOUND,
        &serde_json::json!({"error": "not found"}),
    )
}

// ---------------------------------------------------------------------------
// Static frontend (explicit file allowlist; no directory traversal)
// ---------------------------------------------------------------------------

/// Resolve the `static/` dir: `./static` next to the working dir first, then
/// the compile-time manifest path (covers `cargo run` from anywhere).
pub fn resolve_static_dir() -> PathBuf {
    let cwd = PathBuf::from("static");
    if cwd.join("index.html").exists() {
        return cwd;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static")
}

fn content_type(name: &str) -> &'static str {
    if name.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if name.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if name.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if name.ends_with(".svg") {
        "image/svg+xml"
    } else {
        "application/octet-stream"
    }
}

async fn serve_index(axum::extract::State(state): axum::extract::State<ApiState>) -> Response {
    match std::fs::read(state.static_dir.join("index.html")) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self'",
            )
            .body(bytes.into())
            .expect("response build"),
        Err(_) => ApiError::not_found("frontend not installed").into_response(),
    }
}

// ---------------------------------------------------------------------------
// Router + serve
// ---------------------------------------------------------------------------

pub fn router(state: ApiState) -> Router {
    Router::new()
        // Static frontend.
        .route("/", get(serve_index))
        .route("/index.html", get(serve_index))
        .route("/css/style.css", get(serve_static_css))
        .route("/js/app.js", get(serve_static_js))
        // Public API.
        .route("/health", get(routes::health))
        .route("/api/status", get(routes::status))
        .route("/api/algos", get(routes::algos))
        .route("/api/estimate", post(routes::estimate))
        .route("/api/verify", post(routes::verify))
        .route("/api/benchmark", get(routes::benchmark))
        .route("/api/benchmark.csv", get(routes::benchmark_csv))
        .route("/api/tx/list", get(routes::tx_list))
        .route("/api/tx/:txid", get(routes::tx_detail))
        .route("/api/qr", get(routes::qr_svg))
        .route("/api/auth/login", post(routes::login))
        .route("/api/auth/logout", post(routes::logout))
        .route("/api/auth/status", get(routes::auth_status))
        .route("/api/wallet/create", post(routes::wallet_create))
        .route("/api/wallet/list", get(routes::wallet_list))
        // Session cookie.
        .route("/api/wallet/balance", get(routes::wallet_balance))
        .route("/api/wallet/addresses", get(routes::wallet_addresses))
        .route("/api/pq/keys", get(routes::pq_keys))
        .route("/api/pq/export", get(routes::pq_export))
        .route("/api/utxo/list", get(routes::utxo_list))
        .route("/api/address/lookup", get(routes::address_lookup))
        .route("/api/dashboard", get(routes::dashboard))
        .route("/api/settings", get(routes::settings_get))
        // Session + CSRF (mutating).
        .route("/api/pq/keygen", post(routes::pq_keygen))
        .route("/api/send/preview", post(routes::send_preview))
        .route("/api/send/build", post(routes::send_build))
        .route("/api/send/broadcast", post(routes::send_broadcast))
        .route("/api/utxo/add", post(routes::utxo_add))
        .route("/api/utxo/remove", post(routes::utxo_remove))
        .route("/api/utxo/sync", post(routes::utxo_sync))
        .route("/api/utxo/sync-all", post(routes::utxo_sync_all))
        .route("/api/sweep/preview", post(routes::sweep_preview))
        .route("/api/sweep/build", post(routes::sweep_build))
        .route("/api/settings/update", post(routes::settings_update))
        .route("/api/backup/export", post(routes::backup_export))
        .route("/api/backup/import", post(routes::backup_import))
        .fallback(fallback_404)
        .with_state(state)
}

async fn serve_static_css(axum::extract::State(state): axum::extract::State<ApiState>) -> Response {
    serve_file(&state, "css/style.css").await
}

async fn serve_static_js(axum::extract::State(state): axum::extract::State<ApiState>) -> Response {
    serve_file(&state, "js/app.js").await
}

async fn serve_file(state: &ApiState, file: &str) -> Response {
    match std::fs::read(state.static_dir.join(file)) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type(file))
            .header(header::CACHE_CONTROL, "no-store")
            .header("X-Content-Type-Options", "nosniff")
            .header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self'",
            )
            .body(bytes.into())
            .expect("response build"),
        Err(_) => ApiError::not_found("asset missing on disk").into_response(),
    }
}

/// Serve the API + frontend on a loopback address (never public).
pub async fn serve(
    config: Config,
    config_path: String,
    network: Network,
    bind: String,
    port: u16,
) -> anyhow::Result<()> {
    if bind != "127.0.0.1" && bind != "::1" {
        anyhow::bail!("refusing non-loopback bind '{bind}' in this experimental build");
    }
    let static_dir = resolve_static_dir();
    if !static_dir.join("index.html").exists() {
        tracing::warn!(
            "frontend not found at {} (API still serves)",
            static_dir.display()
        );
    }
    let state = ApiState::new(config, config_path, network, static_dir);
    let app = router(state);
    let addr = format!("{bind}:{port}");
    tracing::info!("serving wallet UI + API on {addr} (network={network:?})");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
