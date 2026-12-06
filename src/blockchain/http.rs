//! Minimal blocking HTTP/1.1 client over `TcpStream`, with TLS for `https://`.
//!
//! Scope: talk to a loopback Dogecoin Core RPC (`http://127.0.0.1:44555`),
//! to public Core-RPC gateways over https (e.g. `https://dogecoin.drpc.org`),
//! and to optional third-party REST APIs. TLS uses rustls with the bundled
//! Mozilla root store (`webpki-roots`); certificates are always verified and
//! there is intentionally no knob to disable verification. Hostnames are
//! resolved via DNS; each resolved address is tried in order. Bodies arrive
//! via Content-Length or `Transfer-Encoding: chunked`; redirects are refused
//! with an explicit error rather than half-supported.

use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[derive(Debug)]
pub enum HttpError {
    UnsupportedScheme(String),
    BadUrl(String),
    Connect(String),
    Io(String),
    BadResponse(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme(s) => {
                write!(f, "unsupported URL scheme (http/https only): {s}")
            }
            Self::BadUrl(s) => write!(f, "bad URL: {s}"),
            Self::Connect(s) => write!(f, "connect failed: {s}"),
            Self::Io(s) => write!(f, "http io error: {s}"),
            Self::BadResponse(s) => write!(f, "bad http response: {s}"),
        }
    }
}

impl std::error::Error for HttpError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
    /// True for `https://` (TLS with verified certificates).
    pub tls: bool,
}

/// Parse `http://host[:port][/path]` or `https://host[:port][/path]`.
/// Anything else is an error. Default ports are 80 / 443.
pub fn parse_url(url: &str) -> Result<ParsedUrl, HttpError> {
    let (rest, tls, default_port) = match url.strip_prefix("https://") {
        Some(rest) => (rest, true, 443),
        None => match url.strip_prefix("http://") {
            Some(rest) => (rest, false, 80),
            None => return Err(HttpError::UnsupportedScheme(url.to_string())),
        },
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(HttpError::BadUrl("empty host".to_string()));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p
                .parse()
                .map_err(|_| HttpError::BadUrl(format!("bad port in {url}")))?;
            (h.to_string(), port)
        }
        None => (authority.to_string(), default_port),
    };
    if host.is_empty() {
        return Err(HttpError::BadUrl("empty host".to_string()));
    }
    Ok(ParsedUrl {
        host,
        port,
        path,
        tls,
    })
}

/// Base64 of `user:password` for the `Authorization` header (hand-rolled to
/// avoid a dependency; only used for Core RPC basic auth).
pub fn basic_auth(user: &str, password: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = format!("{user}:{password}").into_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut n = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            n |= (*b as u32) << (16 - 8 * i);
        }
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Build a full HTTP/1.1 request string (headers + body). Tested directly.
pub fn build_request(
    method: &str,
    url: &ParsedUrl,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        method,
        url.path,
        url.host,
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let mut req = head.into_bytes();
    req.extend_from_slice(body);
    req
}

/// Decode a `Transfer-Encoding: chunked` body (trailers are ignored).
fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| HttpError::BadResponse("truncated chunk header".to_string()))?;
        let size_line = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| HttpError::BadResponse("non-utf8 chunk header".to_string()))?;
        // Ignore chunk extensions after ';'.
        let size_str = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| HttpError::BadResponse("bad chunk size".to_string()))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        // Cap a single response at 64 MiB to bound memory on hostile input.
        if out.len().saturating_add(size) > 64 * 1024 * 1024 {
            return Err(HttpError::BadResponse("chunked body too large".to_string()));
        }
        if rest.len() < size + 2 {
            return Err(HttpError::BadResponse("truncated chunk data".to_string()));
        }
        out.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Err(HttpError::BadResponse("bad chunk terminator".to_string()));
        }
        rest = &rest[size + 2..];
    }
}

/// Split a raw response into `(status_code, body)` using Content-Length or
/// `Transfer-Encoding: chunked`. Redirects are not followed.
pub fn split_response(raw: &[u8]) -> Result<(u16, Vec<u8>), HttpError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| HttpError::BadResponse("no header/body split".to_string()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| HttpError::BadResponse("non-utf8 headers".to_string()))?;
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| HttpError::BadResponse("empty response".to_string()))?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| HttpError::BadResponse(format!("bad status line: {status_line}")))?;
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_len = Some(
                v.trim()
                    .parse()
                    .map_err(|_| HttpError::BadResponse("bad content-length".to_string()))?,
            );
        }
    }
    let header_len = split + 4;
    if chunked {
        return Ok((code, decode_chunked(&raw[header_len..])?));
    }
    let len = content_len.unwrap_or(raw.len().saturating_sub(header_len));
    if header_len + len > raw.len() {
        return Err(HttpError::BadResponse(
            "body shorter than content-length".to_string(),
        ));
    }
    Ok((code, raw[header_len..header_len + len].to_vec()))
}

/// Shared rustls client config: Mozilla roots, no client auth, SNI from URL.
/// Used by the HTTPS and Electrum (`ssl://`) clients alike.
pub(crate) fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

/// Write the request and read the full response over any stream.
fn exchange<S: Read + Write>(stream: &mut S, request: &[u8]) -> Result<(u16, Vec<u8>), HttpError> {
    stream
        .write_all(request)
        .map_err(|e| HttpError::Io(e.to_string()))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| HttpError::Io(e.to_string()))?;
    split_response(&raw)
}

/// Resolve `host:port` (DNS or IP literal) and connect, trying each
/// resolved address in order. Shared by the HTTP and Electrum clients.
pub(crate) fn connect_host(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, HttpError> {
    let addrs: Vec<_> = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| HttpError::Connect(format!("cannot resolve {host}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(HttpError::Connect(format!(
            "cannot resolve {host}: no addresses"
        )));
    }
    let mut last_err = String::from("unreachable");
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|e| HttpError::Io(e.to_string()))?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(|e| HttpError::Io(e.to_string()))?;
                return Ok(stream);
            }
            Err(e) => last_err = format!("{addr}: {e}"),
        }
    }
    Err(HttpError::Connect(last_err))
}

fn roundtrip(
    url: &ParsedUrl,
    request: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), HttpError> {
    let stream = connect_host(&url.host, url.port, timeout)?;
    exchange_for(url, stream, request)
}

/// Run the request over `stream`, wrapping it in TLS for `https://` URLs.
fn exchange_for(
    url: &ParsedUrl,
    mut stream: TcpStream,
    request: &[u8],
) -> Result<(u16, Vec<u8>), HttpError> {
    if !url.tls {
        return exchange(&mut stream, request);
    }
    let server_name = url
        .host
        .clone()
        .try_into()
        .map_err(|_| HttpError::BadUrl(format!("bad TLS server name: {}", url.host)))?;
    let mut conn = rustls::ClientConnection::new(tls_client_config(), server_name)
        .map_err(|e| HttpError::Connect(format!("tls setup: {e}")))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
    let out = exchange(&mut tls, request);
    // Best-effort close_notify; ignore errors (response already received).
    let _ = conn.send_close_notify();
    out
}

/// Blocking `POST` with a JSON body. Returns `(status, body)`.
pub fn post_json(
    url_str: &str,
    auth: Option<(&str, &str)>,
    body: &str,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), HttpError> {
    let url = parse_url(url_str)?;
    let mut headers = vec![("Content-Type", "application/json")];
    let auth_value;
    if let Some((u, p)) = auth {
        auth_value = format!("Basic {}", basic_auth(u, p));
        headers.push(("Authorization", auth_value.as_str()));
    }
    let req = build_request("POST", &url, &headers, body.as_bytes());
    roundtrip(&url, &req, timeout)
}

/// Blocking `GET`. Returns `(status, body)`.
pub fn get(url_str: &str, timeout: Duration) -> Result<(u16, Vec<u8>), HttpError> {
    let url = parse_url(url_str)?;
    let req = build_request("GET", &url, &[], &[]);
    roundtrip(&url, &req, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn url_parsing_and_scheme_gate() {
        let u = parse_url("http://127.0.0.1:44555/").unwrap();
        assert_eq!(
            u,
            ParsedUrl {
                host: "127.0.0.1".to_string(),
                port: 44555,
                path: "/".to_string(),
                tls: false,
            }
        );
        assert_eq!(parse_url("http://host/path").unwrap().port, 80);
        let t = parse_url("https://dogecoin.drpc.org").unwrap();
        assert_eq!(t.host, "dogecoin.drpc.org");
        assert_eq!(t.port, 443);
        assert_eq!(t.path, "/");
        assert!(t.tls);
        let c = parse_url("https://127.0.0.1:22555/rpc").unwrap();
        assert_eq!(c.port, 22555);
        assert!(c.tls);
        assert!(parse_url("http:///").is_err());
        assert!(parse_url("https:///").is_err());
        assert!(parse_url("ftp://host/").is_err());
    }

    #[test]
    fn basic_auth_vector() {
        // `echo -n 'user:pass' | base64` == dXNlcjpwYXNz.
        assert_eq!(basic_auth("user", "pass"), "dXNlcjpwYXNz");
        assert_eq!(
            basic_auth("aladdin", "opensesame"),
            "YWxhZGRpbjpvcGVuc2VzYW1l"
        );
    }

    #[test]
    fn response_splitting() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{ok}";
        assert_eq!(split_response(raw).unwrap(), (200, b"{ok}".to_vec()));
        let raw = b"HTTP/1.1 500 Fail\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(split_response(raw).unwrap(), (500, Vec::new()));
        // Chunked body with an extension and a trailer: decodes to one body.
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\n{ok}\r\n2\r\n!!\r\n0\r\nX-Trailer: 1\r\n\r\n";
        assert_eq!(split_response(raw).unwrap(), (200, b"{ok}!!".to_vec()));
        // Malformed chunked bodies are rejected, not partially returned.
        assert!(split_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nxx\r\n0\r\n\r\n"
        )
        .is_err());
        assert!(
            split_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc")
                .is_err()
        );
        assert!(split_response(b"garbage").is_err());
    }

    /// Real socket roundtrip against a loopback stub server (no external net).
    #[test]
    fn loopback_post_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req.starts_with("POST /rpc HTTP/1.1"));
            assert!(req.contains("Authorization: Basic"));
            let body = r#"{"result":1}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        let (code, body) = post_json(
            &format!("http://{addr}/rpc"),
            Some(("u", "p")),
            r#"{"method":"getblockcount"}"#,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, br#"{"result":1}"#.to_vec());
        server.join().unwrap();
    }
}
