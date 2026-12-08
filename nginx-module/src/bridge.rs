//! In-process wallet dispatch for the nginx module: plain request bytes in,
//! Axum response out.
//!
//! This module intentionally uses no nginx FFI, so it unit-tests without
//! nginx symbols. The whole API is reused unchanged: requests run through
//! the same [`rust_dogecoin_wallet::api::router`] the standalone server uses.
//!
//! Runtime/state lifecycle: nginx workers are forked processes, so the Tokio
//! runtime and the Axum `Router` are built lazily on the first request in
//! each worker (never at config-parse time in the master). Sessions live in
//! worker memory, exactly like the standalone server, which is why the
//! module requires `worker_processes 1;` (see `README.md`).

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use axum::body::Body;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use rust_dogecoin_wallet::api;
use rust_dogecoin_wallet::config::Config;
use tower::ServiceExt as _;

/// Largest response body collected from the Axum app (QR SVG, CSV, backups).
pub const MAX_RESPONSE_BYTES: usize = 8 << 20;

/// Module-level options, set by nginx directives at config-parse time and
/// consumed lazily by the first request in each worker.
#[derive(Debug, Clone, Default)]
pub struct GlobalOpts {
    /// None = binary default (`config.toml`, relative to the worker CWD).
    pub config_path: Option<String>,
    /// Acts as the CLI `--mainnet` flag in the dual mainnet gate.
    pub mainnet: bool,
    /// None = [`rust_dogecoin_wallet::api::resolve_static_dir`].
    pub static_dir: Option<String>,
    /// Forces the settings kill-switch on (OR-ed with the config file).
    pub disable_settings: bool,
    /// Forces the legacy open surface on (OR-ed with the config file).
    pub public_endpoints: bool,
}

static GLOBAL_OPTS: Mutex<GlobalOpts> = Mutex::new(GlobalOpts {
    config_path: None,
    mainnet: false,
    static_dir: None,
    disable_settings: false,
    public_endpoints: false,
});

fn opts_lock() -> std::sync::MutexGuard<'static, GlobalOpts> {
    GLOBAL_OPTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// `dogecoin_pq_wallet_config <path>;` (http context).
pub fn set_config_path(path: &str) {
    opts_lock().config_path = Some(path.to_string());
}

/// `dogecoin_pq_wallet_mainnet on|off;` (http context).
pub fn set_mainnet(on: bool) {
    opts_lock().mainnet = on;
}

/// `dogecoin_pq_wallet_static <path>;` (http context).
pub fn set_static_dir(path: &str) {
    opts_lock().static_dir = Some(path.to_string());
}

/// `dogecoin_pq_wallet_disable_settings on|off;` (http context).
pub fn set_disable_settings(on: bool) {
    opts_lock().disable_settings = on;
}

/// `dogecoin_pq_wallet_public_endpoints on|off;` (http context).
pub fn set_public_endpoints(on: bool) {
    opts_lock().public_endpoints = on;
}

struct App {
    router: axum::Router,
}

static APP: OnceLock<App> = OnceLock::new();
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

/// Plain response for the FFI layer to serialize into nginx.
#[derive(Debug, Clone)]
pub struct WalletResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl WalletResponse {
    pub fn err(status: u16, message: &str) -> Self {
        let body = serde_json::json!({"error": message})
            .to_string()
            .into_bytes();
        Self {
            status,
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("cache-control".to_string(), "no-store".to_string()),
            ],
            body,
        }
    }
}

/// Builds the Axum app from the directive-set options. Runs at most once per
/// worker, on the first request; every config error becomes a 500 JSON body
/// (never a worker crash, never a secret leak).
fn build_app() -> Result<axum::Router, String> {
    let opts = opts_lock().clone();
    let mut cfg =
        Config::load(opts.config_path.as_deref()).map_err(|e| format!("config: {e:#}"))?;
    // Fail-closed OR: either the config file or the directive disables settings.
    cfg.security.disable_settings |= opts.disable_settings;
    // Explicit opt-in OR: either side can open the legacy public surface.
    cfg.security.public_endpoints |= opts.public_endpoints;
    let network = cfg
        .effective_network(opts.mainnet)
        .map_err(|e| format!("network: {e:#}"))?;
    let static_dir = match opts.static_dir {
        Some(dir) => PathBuf::from(dir),
        None => api::resolve_static_dir(),
    };
    let state = api::ApiState::new(
        cfg,
        opts.config_path
            .unwrap_or_else(|| "config.toml".to_string()),
        network,
        static_dir,
    );
    Ok(api::router(state))
}

fn ensure_init() -> Result<(&'static App, &'static tokio::runtime::Runtime), String> {
    // Stable-only OnceLock dance (`get_or_try_init` is still unstable):
    // failures are retried on the next request instead of being cached.
    if RUNTIME.get().is_none() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;
        let _ = RUNTIME.set(rt);
    }
    if APP.get().is_none() {
        let app = build_app().map(|router| App { router })?;
        let _ = APP.set(app);
    }
    // Both cells were just populated (or already were).
    match (APP.get(), RUNTIME.get()) {
        (Some(app), Some(rt)) => Ok((app, rt)),
        _ => Err("init race: OnceLock empty after set".to_string()),
    }
}

/// Strips a location prefix (`/dogecoin`) from a raw origin-form URI, query
/// preserved. The prefix must land on a path-segment boundary: an exact hit
/// maps to `/`, a non-boundary hit (`/dogecoinfoo`) or a miss maps to `None`
/// (caller answers 404). Pure and total over string inputs, so it unit-tests
/// without globals.
fn apply_strip_prefix(uri: &str, prefix: &str) -> Option<String> {
    let (path, query) = match uri.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (uri, None),
    };
    let stripped = if path == prefix {
        "/"
    } else {
        match path.strip_prefix(prefix) {
            Some(rest) if rest.starts_with('/') => rest,
            _ => return None,
        }
    };
    match query {
        Some(query) => Some(format!("{stripped}?{query}")),
        None => Some(stripped.to_string()),
    }
}

fn build_http_request(
    method: &str,
    uri: &str,
    headers: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
    wallet_prefix: Option<&str>,
) -> Result<Request<Body>, u16> {
    let method = Method::from_bytes(method.as_bytes()).map_err(|_| 400u16)?;
    let uri: Uri = uri.parse().map_err(|_| 400u16)?;
    if uri.scheme().is_none() && !uri.path().starts_with('/') {
        return Err(400);
    }
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body.to_vec()))
        .map_err(|_| 400u16)?;
    // nginx already validated these; an unparseable straggler is skipped
    // rather than failing the whole request.
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) =
            (HeaderName::from_bytes(name), HeaderValue::from_bytes(value))
        {
            req.headers_mut().append(name, value);
        }
    }
    // Tells serve_index which prefix was stripped (for the <base> tag).
    // insert() overwrites any client-spoofed value of the same name.
    if let Some(prefix) = wallet_prefix {
        if let Ok(value) = HeaderValue::from_str(prefix) {
            req.headers_mut().insert("x-wallet-prefix", value);
        }
    }
    Ok(req)
}

fn dispatch(
    rt: &tokio::runtime::Runtime,
    router: axum::Router,
    req: Request<Body>,
) -> WalletResponse {
    // A panic must become a 500, never an unwind across the nginx C frames.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(async move {
            let res = match router.oneshot(req).await {
                Ok(res) => res,
                Err(e) => match e {},
            };
            let status = res.status().as_u16();
            let headers = res
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_owned(),
                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                    )
                })
                .collect();
            let body = axum::body::to_bytes(res.into_body(), MAX_RESPONSE_BYTES)
                .await
                .map_err(|_| "response too large")?;
            Ok::<_, &str>(WalletResponse {
                status,
                headers,
                body: body.to_vec(),
            })
        })
    }));
    match outcome {
        Ok(Ok(resp)) => resp,
        Ok(Err(message)) => WalletResponse::err(500, message),
        Err(_) => WalletResponse::err(500, "handler panic"),
    }
}

/// Handles one nginx request. Pure bytes in/out; the FFI layer owns all
/// nginx interaction. `strip_prefix` carries the location's
/// `dogecoin_pq_wallet_strip_prefix` value, if set.
pub fn handle_request(
    method: &str,
    uri: &str,
    headers: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
    strip_prefix: Option<&str>,
) -> WalletResponse {
    let (app, rt) = match ensure_init() {
        Ok(pair) => pair,
        Err(message) => return WalletResponse::err(500, &message),
    };
    let owned;
    let uri = match strip_prefix {
        Some(prefix) => match apply_strip_prefix(uri, prefix) {
            Some(stripped) => {
                owned = stripped;
                &owned
            }
            None => return WalletResponse::err(404, "not found"),
        },
        None => uri,
    };
    let req = match build_http_request(method, uri, headers, body, strip_prefix) {
        Ok(req) => req,
        Err(status) => return WalletResponse::err(status, "bad request"),
    };
    dispatch(rt, app.router.clone(), req)
}

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE: no test mutates `GLOBAL_OPTS`: dispatch tests share one
    // process-wide `APP`, and a parallel setter mutation would flake them.
    // The setters are thin wrappers, live-tested through real nginx.

    fn get(path: &str) -> WalletResponse {
        handle_request("GET", path, &[], &[], None)
    }

    fn get_prefixed(prefix: &str, path: &str) -> WalletResponse {
        handle_request("GET", path, &[], &[], Some(prefix))
    }

    fn body_text(resp: &WalletResponse) -> String {
        String::from_utf8_lossy(&resp.body).into_owned()
    }

    #[test]
    fn health_ok() {
        let resp = get("/health");
        assert_eq!(200, resp.status);
        assert!(body_text(&resp).contains("\"ok\""), "body: {resp:?}");
        assert!(
            resp.headers
                .iter()
                .any(|(n, v)| n == "content-type" && v.starts_with("application/json")),
            "headers: {resp:?}"
        );
    }

    #[test]
    fn status_names_testnet_default() {
        let resp = get("/api/status");
        assert_eq!(200, resp.status);
        assert!(body_text(&resp).contains("testnet"), "body: {resp:?}");
    }

    #[test]
    fn unknown_path_404() {
        assert_eq!(404, get("/nope-missing").status);
    }

    #[test]
    fn bad_method_400() {
        assert_eq!(
            400,
            handle_request("GE T", "/health", &[], &[], None).status
        );
    }

    #[test]
    fn bad_uri_400() {
        assert_eq!(400, handle_request("GET", "://[bad", &[], &[], None).status);
    }

    #[test]
    fn estimate_post_json() {
        let headers = vec![(b"content-type".to_vec(), b"application/json".to_vec())];
        let resp = handle_request(
            "POST",
            "/api/estimate",
            &headers,
            br#"{"mode":"falcon512-reveal"}"#,
            None,
        );
        assert_eq!(200, resp.status, "body: {}", body_text(&resp));
        assert!(body_text(&resp).contains("falcon512-reveal"));
    }

    #[test]
    fn query_string_reaches_handler() {
        // Unknown wallet + empty password shape: the handler runs (401), so
        // routing, method mapping, and JSON error rendering all work.
        let headers = vec![(b"content-type".to_vec(), b"application/json".to_vec())];
        let resp = handle_request(
            "POST",
            "/api/auth/login?wallet=x",
            &headers,
            br#"{"wallet":"nope-missing","password":"x"}"#,
            None,
        );
        assert_eq!(401, resp.status, "body: {}", body_text(&resp));
    }

    #[test]
    fn strip_prefix_shapes() {
        // (uri, prefix) -> stripped URI; None answers 404.
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("/dogecoin", "/dogecoin", Some("/")),
            ("/dogecoin/", "/dogecoin", Some("/")),
            ("/dogecoin/health", "/dogecoin", Some("/health")),
            (
                "/dogecoin/api/auth/login?wallet=x",
                "/dogecoin",
                Some("/api/auth/login?wallet=x"),
            ),
            ("/dogecoinfoo", "/dogecoin", None),
            ("/dogecoinfoo/bar", "/dogecoin", None),
            ("/health", "/dogecoin", None),
            ("/", "/dogecoin", None),
        ];
        for (uri, prefix, want) in cases {
            assert_eq!(
                want.map(str::to_string),
                apply_strip_prefix(uri, prefix),
                "uri={uri} prefix={prefix}"
            );
        }
    }

    #[test]
    fn prefixed_health_ok() {
        let resp = get_prefixed("/dogecoin", "/dogecoin/health");
        assert_eq!(200, resp.status, "body: {}", body_text(&resp));
        assert!(body_text(&resp).contains("\"ok\""));
    }

    #[test]
    fn prefixed_exact_root_serves_index() {
        let resp = get_prefixed("/dogecoin", "/dogecoin");
        assert_eq!(200, resp.status, "body: {}", body_text(&resp));
    }

    #[test]
    fn prefixed_boundary_rejects() {
        assert_eq!(404, get_prefixed("/dogecoin", "/dogecoinfoo").status);
        assert_eq!(404, get_prefixed("/dogecoin", "/health").status);
    }

    #[test]
    fn prefixed_index_carries_base_tag() {
        let resp = get_prefixed("/dogecoin", "/dogecoin/");
        assert_eq!(200, resp.status, "body: {}", body_text(&resp));
        assert!(
            body_text(&resp).contains("<base href=\"/dogecoin/\">"),
            "missing base tag"
        );
    }

    #[test]
    fn unprefixed_index_has_no_base_tag() {
        let resp = get("/");
        assert_eq!(200, resp.status);
        assert!(!body_text(&resp).contains("<base"), "unexpected base tag");
    }

    #[test]
    fn prefixed_post_json() {
        let headers = vec![(b"content-type".to_vec(), b"application/json".to_vec())];
        let resp = handle_request(
            "POST",
            "/dogecoin/api/estimate",
            &headers,
            br#"{"mode":"falcon512-reveal"}"#,
            Some("/dogecoin"),
        );
        assert_eq!(200, resp.status, "body: {}", body_text(&resp));
        assert!(body_text(&resp).contains("falcon512-reveal"));
    }
}
