//! nginx FFI glue: directives, content handler, response writer.
//!
//! Excluded from `cargo test` (needs nginx symbols); live-tested through a
//! real nginx (`test-live.sh`). Request processing itself lives in
//! [`crate::bridge`], which this layer feeds with plain bytes.
//!
//! Layout: one content-phase handler (declines unless `dogecoin_pq_wallet
//! on;` is set for the location), seven directives, and an in-memory
//! response writer. Error paths log one line to the nginx error log and
//! answer with a JSON error body, matching the standalone server.

use std::ffi::{c_char, c_void};
use std::ptr;
use std::slice;

use ngx::core::{NGX_CONF_ERROR, NGX_CONF_OK};
use ngx::ffi::{
    nginx_version, ngx_alloc_chain_link, ngx_array_push, ngx_buf_t, ngx_chain_t, ngx_command_t,
    ngx_conf_t, ngx_http_conf_ctx_t, ngx_http_core_main_conf_t, ngx_http_finalize_request,
    ngx_http_handler_pt, ngx_http_module_t, ngx_http_output_filter,
    ngx_http_phases_NGX_HTTP_CONTENT_PHASE, ngx_http_read_client_request_body, ngx_http_request_t,
    ngx_http_send_header, ngx_int_t, ngx_list_part_t, ngx_list_push, ngx_module_t, ngx_palloc,
    ngx_pcalloc, ngx_pool_t, ngx_read_file, ngx_str_t, ngx_table_elt_t, ngx_uint_t, off_t,
    NGX_CONF_TAKE1, NGX_CONF_UNSET, NGX_DECLINED, NGX_DONE, NGX_ERROR, NGX_HTTP_LIF_CONF,
    NGX_HTTP_LOC_CONF, NGX_HTTP_MAIN_CONF, NGX_HTTP_MODULE, NGX_HTTP_SPECIAL_RESPONSE,
    NGX_LOG_WARN, NGX_OK,
};

use crate::bridge;

/// Largest client request body buffered (memory or spooled temp file).
const MAX_REQUEST_BODY: usize = 1 << 20;

/// Module signature for the bound nginx tree (`NGX_MODULE_SIGNATURE`):
/// probed from that tree's headers by `build.rs`.
pub const MODULE_SIGNATURE: &std::ffi::CStr = {
    const BYTES: &[u8] = concat!(env!("DOGE_NGINX_MODULE_SIGNATURE"), "\0").as_bytes();
    match std::ffi::CStr::from_bytes_with_nul(BYTES) {
        Ok(signature) => signature,
        Err(_) => panic!("probed signature is not a C string"),
    }
};

/// `NGX_MODULE_UNSET_INDEX` (`(ngx_uint_t) -1`, cast macro).
pub const MODULE_UNSET_INDEX: ngx_uint_t = ngx_uint_t::MAX;

static DOGE_ENABLE: &[u8; 19] = b"dogecoin_pq_wallet\0";
static DOGE_CONFIG: &[u8; 26] = b"dogecoin_pq_wallet_config\0";
static DOGE_MAINNET: &[u8; 27] = b"dogecoin_pq_wallet_mainnet\0";
static DOGE_STATIC: &[u8; 26] = b"dogecoin_pq_wallet_static\0";
static DOGE_STRIP: &[u8; 32] = b"dogecoin_pq_wallet_strip_prefix\0";
static DOGE_NOSETTINGS: &[u8; 36] = b"dogecoin_pq_wallet_disable_settings\0";
static DOGE_PUBLIC: &[u8; 36] = b"dogecoin_pq_wallet_public_endpoints\0";

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Reads an `ngx_str_t` as lossy text (null-safe).
///
/// # Safety
///
/// `s` must point at a readable string.
unsafe fn ngx_str_text(s: *const ngx_str_t) -> String {
    // SAFETY: caller guarantees a readable string.
    unsafe {
        if (*s).data.is_null() {
            return String::new();
        }
        let bytes = slice::from_raw_parts((*s).data, (*s).len);
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// Copies an `ngx_str_t` (null-safe).
///
/// # Safety
///
/// `s` must point at a readable string.
unsafe fn ngx_str_bytes(s: *const ngx_str_t) -> Vec<u8> {
    // SAFETY: caller guarantees a readable string.
    unsafe {
        if (*s).data.is_null() {
            return Vec::new();
        }
        slice::from_raw_parts((*s).data, (*s).len).to_vec()
    }
}

/// Copies `data` plus a NUL into the pool (null on allocation failure).
///
/// # Safety
///
/// `pool` must point at a live pool.
unsafe fn pool_bytes(pool: *mut ngx_pool_t, data: &[u8]) -> *mut u8 {
    // SAFETY: caller guarantees a live pool.
    unsafe {
        let out = ngx_palloc(pool, data.len() + 1) as *mut u8;
        if out.is_null() {
            return ptr::null_mut();
        }
        if !data.is_empty() {
            ptr::copy_nonoverlapping(data.as_ptr(), out, data.len());
        }
        *out.add(data.len()) = 0;
        out
    }
}

/// Directive arguments as text (argument 0 is the directive name).
///
/// # Safety
///
/// `cf` must point at a live conf during config parsing.
unsafe fn conf_args(cf: *mut ngx_conf_t) -> Vec<String> {
    // SAFETY: caller guarantees a live conf.
    unsafe {
        let args = (*cf).args;
        if args.is_null() {
            return Vec::new();
        }
        let elts = (*args).elts as *mut ngx_str_t;
        (0..(*args).nelts)
            .map(|i| ngx_str_text(&*elts.add(i)))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Location conf (enable flag + strip prefix; other wallet options global)
// ---------------------------------------------------------------------------

/// Per-location conf: whether this location serves the wallet, plus the
/// optional URI prefix stripped before dispatch (`strip_prefix`, null when
/// unset; pool-allocated at config time, read-only in workers).
#[repr(C)]
pub struct LocConf {
    pub enabled: ngx_int_t,
    pub strip_prefix: *mut c_char,
}

/// # Safety
///
/// `cf` must point at a live conf.
pub unsafe extern "C" fn create_loc_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    // SAFETY: caller guarantees a live conf.
    unsafe {
        let conf = ngx_pcalloc((*cf).pool, std::mem::size_of::<LocConf>()) as *mut LocConf;
        if conf.is_null() {
            return ptr::null_mut();
        }
        (*conf).enabled = NGX_CONF_UNSET as ngx_int_t;
        conf as *mut c_void
    }
}

/// # Safety
///
/// `parent`/`child` must point at live confs from `create_loc_conf`.
pub unsafe extern "C" fn merge_loc_conf(
    _cf: *mut ngx_conf_t,
    parent: *mut c_void,
    child: *mut c_void,
) -> *mut c_char {
    // SAFETY: caller guarantees live confs.
    unsafe {
        let parent = &*(parent as *mut LocConf);
        let child = &mut *(child as *mut LocConf);
        if child.enabled == NGX_CONF_UNSET as ngx_int_t {
            child.enabled = parent.enabled;
        }
        if child.strip_prefix.is_null() {
            child.strip_prefix = parent.strip_prefix;
        }
    }
    NGX_CONF_OK
}

/// Reads our location conf for a request.
///
/// # Safety
///
/// `r` must point at a live request; the module must be loaded (so
/// `ctx_index` was assigned).
unsafe fn loc_conf_of_request(r: *mut ngx_http_request_t) -> *mut LocConf {
    // SAFETY: caller guarantees as documented.
    unsafe {
        let index = NGX_HTTP_DOGECOIN.ctx_index;
        *(*r).loc_conf.add(index) as *mut LocConf
    }
}

// ---------------------------------------------------------------------------
// Directive setters (run at config-parse time, in the master)
// ---------------------------------------------------------------------------

/// `dogecoin_pq_wallet on|off;` (location context).
///
/// # Safety
///
/// Standard directive-setter contract: live `cf`, `conf` from
/// `create_loc_conf`.
pub unsafe extern "C" fn set_enable(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: caller guarantees the contract.
    unsafe {
        if conf.is_null() {
            return NGX_CONF_ERROR;
        }
        let args = conf_args(cf);
        let enabled = match args.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("on") => 1,
            Some("off") => 0,
            _ => return NGX_CONF_ERROR,
        };
        (*(conf as *mut LocConf)).enabled = enabled;
        NGX_CONF_OK
    }
}

/// `dogecoin_pq_wallet_config <path>;` (http context).
///
/// # Safety
///
/// Standard directive-setter contract.
pub unsafe extern "C" fn set_config_path(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    _conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: caller guarantees the contract.
    unsafe {
        match conf_args(cf).get(1) {
            Some(path) if !path.is_empty() => bridge::set_config_path(path),
            _ => return NGX_CONF_ERROR,
        }
        NGX_CONF_OK
    }
}

/// `dogecoin_pq_wallet_mainnet on|off;` (http context).
///
/// # Safety
///
/// Standard directive-setter contract.
pub unsafe extern "C" fn set_mainnet(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    _conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: caller guarantees the contract.
    unsafe {
        match conf_args(cf)
            .get(1)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("on") => bridge::set_mainnet(true),
            Some("off") => bridge::set_mainnet(false),
            _ => return NGX_CONF_ERROR,
        }
        NGX_CONF_OK
    }
}

/// `dogecoin_pq_wallet_disable_settings on|off;` (http context).
///
/// # Safety
///
/// Standard directive-setter contract.
pub unsafe extern "C" fn set_disable_settings(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    _conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: caller guarantees the contract.
    unsafe {
        match conf_args(cf)
            .get(1)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("on") => bridge::set_disable_settings(true),
            Some("off") => bridge::set_disable_settings(false),
            _ => return NGX_CONF_ERROR,
        }
        NGX_CONF_OK
    }
}

/// `dogecoin_pq_wallet_public_endpoints on|off;` (http context).
///
/// # Safety
///
/// Standard directive-setter contract.
pub unsafe extern "C" fn set_public_endpoints(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    _conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: caller guarantees the contract.
    unsafe {
        match conf_args(cf)
            .get(1)
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("on") => bridge::set_public_endpoints(true),
            Some("off") => bridge::set_public_endpoints(false),
            _ => return NGX_CONF_ERROR,
        }
        NGX_CONF_OK
    }
}

/// `dogecoin_pq_wallet_static <path>;` (http context).
///
/// # Safety
///
/// Standard directive-setter contract.
pub unsafe extern "C" fn set_static_dir(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    _conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: caller guarantees the contract.
    unsafe {
        match conf_args(cf).get(1) {
            Some(path) if !path.is_empty() => bridge::set_static_dir(path),
            _ => return NGX_CONF_ERROR,
        }
        NGX_CONF_OK
    }
}

/// `dogecoin_pq_wallet_strip_prefix <prefix>;` (location context).
///
/// Serves the wallet under a sub-path: `/dogecoin/health` dispatches as
/// `/health`. The prefix must start with `/`, be longer than `/`, and not
/// end with `/`; anything else is a config error.
///
/// # Safety
///
/// Standard directive-setter contract: live `cf`, `conf` from
/// `create_loc_conf`.
pub unsafe extern "C" fn set_strip_prefix(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: caller guarantees the contract.
    unsafe {
        if conf.is_null() {
            return NGX_CONF_ERROR;
        }
        let args = conf_args(cf);
        let prefix = match args.get(1) {
            Some(prefix)
                if prefix.len() >= 2 && prefix.starts_with('/') && !prefix.ends_with('/') =>
            {
                prefix
            }
            _ => return NGX_CONF_ERROR,
        };
        let stored = pool_bytes((*cf).pool, prefix.as_bytes());
        if stored.is_null() {
            return NGX_CONF_ERROR;
        }
        (*(conf as *mut LocConf)).strip_prefix = stored as *mut c_char;
        NGX_CONF_OK
    }
}

// ---------------------------------------------------------------------------
// Content handler
// ---------------------------------------------------------------------------

/// Installs the content-phase handler.
///
/// # Safety
///
/// `cf` must point at a live conf in postconfiguration.
pub unsafe extern "C" fn postconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
    // SAFETY: caller guarantees a live conf.
    unsafe {
        let ctx = (*cf).ctx as *mut ngx_http_conf_ctx_t;
        // Core module index 0 is stable: `ngx_http_core_module` is always
        // the first http module.
        let cmcf = *(*ctx).main_conf as *mut ngx_http_core_main_conf_t;
        let slot = ngx_array_push(
            &raw mut (*cmcf).phases[ngx_http_phases_NGX_HTTP_CONTENT_PHASE as usize].handlers,
        ) as *mut ngx_http_handler_pt;
        if slot.is_null() {
            return NGX_ERROR as ngx_int_t;
        }
        *slot = Some(content_handler);
    }
    NGX_OK as ngx_int_t
}

/// Serves the wallet: declines unless enabled for this location, otherwise
/// asks nginx to read the body and parks (`NGX_DONE`, resuming in
/// [`request_body_handler`]).
///
/// # Safety
///
/// `r` must point at a live request.
unsafe extern "C" fn content_handler(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: caller guarantees a live request.
    unsafe {
        let lcf = loc_conf_of_request(r);
        if lcf.is_null() || (*lcf).enabled != 1 {
            return NGX_DECLINED as ngx_int_t;
        }
        let rc = ngx_http_read_client_request_body(r, Some(request_body_handler));
        if rc >= NGX_HTTP_SPECIAL_RESPONSE as ngx_int_t {
            return rc;
        }
        NGX_DONE as ngx_int_t
    }
}

/// Runs the wallet once the body arrived, answers, and finalizes.
///
/// # Safety
///
/// `r` must point at a live request whose body read finished.
unsafe extern "C" fn request_body_handler(r: *mut ngx_http_request_t) {
    // SAFETY: nginx guarantees a live post-read request.
    unsafe {
        // Location prefix for this request (absent = serve at root).
        // Re-read here: content_handler already authorized via the same conf.
        let lcf = loc_conf_of_request(r);
        let prefix_owned = if lcf.is_null() || (*lcf).strip_prefix.is_null() {
            None
        } else {
            Some(std::ffi::CStr::from_ptr((*lcf).strip_prefix).to_string_lossy())
        };
        let prefix = prefix_owned.as_deref();
        let (resp, head_only) = match collect_request(r) {
            Ok((method, uri, headers, body)) => {
                let head_only = method.eq_ignore_ascii_case("HEAD");
                let resp = bridge::handle_request(&method, &uri, &headers, &body, prefix);
                (resp, head_only)
            }
            Err(status) => {
                ngx::ngx_log_error!(
                    NGX_LOG_WARN,
                    (*(*r).connection).log,
                    "dogecoin_pq_wallet: request body unreadable, answering error"
                );
                (
                    bridge::WalletResponse::err(status, "request body unreadable"),
                    false,
                )
            }
        };
        let rc = serve_response(r, &resp, head_only);
        ngx_http_finalize_request(r, rc);
    }
}

/// Plain request parts handed from nginx to the bridge: method, raw URI,
/// raw headers, and body bytes.
type PlainRequest = (String, String, Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

/// Gathers method, URI, headers, and body. `Err(status)` is the error to
/// answer with (413 over the byte budget, 500 on a read failure).
///
/// # Safety
///
/// `r` must point at a live request whose body read finished.
unsafe fn collect_request(r: *mut ngx_http_request_t) -> Result<PlainRequest, u16> {
    // SAFETY: caller guarantees a live post-read request.
    unsafe {
        let method = ngx_str_text(&(*r).method_name);
        // Raw URI (path + query, still percent-encoded): Axum decodes it,
        // exactly like the standalone server sees it from Hyper.
        let uri = ngx_str_text(&(*r).unparsed_uri);
        let mut headers = Vec::new();
        let mut part = &(*r).headers_in.headers.part as *const ngx_list_part_t;
        loop {
            let p = &*part;
            let elts = p.elts as *mut ngx_table_elt_t;
            for i in 0..p.nelts {
                let e = &*elts.add(i);
                headers.push((ngx_str_bytes(&e.key), ngx_str_bytes(&e.value)));
            }
            if p.next.is_null() {
                break;
            }
            part = p.next;
        }
        let body = request_body_bytes(r)?;
        Ok((method, uri, headers, body))
    }
}

/// Loads the request body: a spooled temp file is authoritative when present,
/// otherwise the in-memory chain is concatenated. Bodies over
/// [`MAX_REQUEST_BODY`] fail with 413, read errors with 500.
///
/// # Safety
///
/// `r` must point at a live request whose body read finished.
unsafe fn request_body_bytes(r: *mut ngx_http_request_t) -> Result<Vec<u8>, u16> {
    // SAFETY: caller guarantees a live post-read request.
    unsafe {
        // Empty POSTs may carry no buffers (or a null-pos sentinel): valid.
        if (*r).headers_in.content_length_n == 0 {
            return Ok(Vec::new());
        }
        let body = (*r).request_body;
        if body.is_null() || (*body).bufs.is_null() {
            if (*r).headers_in.content_length_n <= 0 {
                return Ok(Vec::new());
            }
            return Err(500);
        }
        if !(*body).temp_file.is_null() {
            let file = &raw mut (*(*body).temp_file).file;
            let mut out = Vec::new();
            let mut buf = [0u8; 65536];
            let mut offset: i64 = 0;
            loop {
                let n = ngx_read_file(file, buf.as_mut_ptr(), buf.len(), offset as off_t) as i64;
                if n <= 0 {
                    if n < 0 {
                        return Err(500);
                    }
                    return Ok(out);
                }
                if out.len() + n as usize > MAX_REQUEST_BODY {
                    return Err(413);
                }
                out.extend_from_slice(&buf[..n as usize]);
                offset += n;
            }
        }
        let mut out = Vec::new();
        let mut link = (*body).bufs;
        while !link.is_null() {
            let buffer = (*link).buf;
            if !buffer.is_null() && (*buffer).in_file() == 0 {
                let (pos, last) = ((*buffer).pos, (*buffer).last);
                if !pos.is_null() && !last.is_null() && (last as usize) >= pos as usize {
                    let n = last as usize - pos as usize;
                    if out.len() + n > MAX_REQUEST_BODY {
                        return Err(413);
                    }
                    out.extend_from_slice(slice::from_raw_parts(pos, n));
                }
            }
            link = (*link).next;
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Response writer
// ---------------------------------------------------------------------------

/// Pushes one output header (null on allocation failure).
///
/// # Safety
///
/// `r` must point at a live request.
unsafe fn push_response_header(
    r: *mut ngx_http_request_t,
    name: &str,
    value: &str,
) -> *mut ngx_table_elt_t {
    // SAFETY: caller guarantees a live request.
    unsafe {
        let pushed = ngx_list_push(&mut (*r).headers_out.headers);
        if pushed.is_null() {
            return ptr::null_mut();
        }
        let key = pool_bytes((*r).pool, name.as_bytes());
        let val = pool_bytes((*r).pool, value.as_bytes());
        if key.is_null() || val.is_null() {
            return ptr::null_mut();
        }
        let header = &mut *pushed.cast::<ngx_table_elt_t>();
        header.hash = 1;
        header.key = ngx_str_t {
            len: name.len(),
            data: key,
        };
        header.value = ngx_str_t {
            len: value.len(),
            data: val,
        };
        header
    }
}

/// Wraps `data` in a single-buffer chain (null on allocation failure).
///
/// # Safety
///
/// `pool` must point at a live pool.
unsafe fn buf_chain(pool: *mut ngx_pool_t, data: &[u8]) -> *mut ngx_chain_t {
    // SAFETY: caller guarantees a live pool.
    unsafe {
        let buffer = ngx_pcalloc(pool, std::mem::size_of::<ngx_buf_t>()) as *mut ngx_buf_t;
        if buffer.is_null() {
            return ptr::null_mut();
        }
        let start = ngx_palloc(pool, data.len() + 1) as *mut u8;
        if start.is_null() {
            return ptr::null_mut();
        }
        if !data.is_empty() {
            ptr::copy_nonoverlapping(data.as_ptr(), start, data.len());
        }
        *start.add(data.len()) = 0;
        (*buffer).pos = start;
        (*buffer).last = start.add(data.len());
        (*buffer).set_last_buf(1);
        (*buffer).set_temporary(1);
        let link = ngx_alloc_chain_link(pool);
        if link.is_null() {
            return ptr::null_mut();
        }
        (*link).buf = buffer;
        (*link).next = ptr::null_mut();
        link
    }
}

/// Serves an in-memory response. `head_only` comes from the request method,
/// NOT from `r.header_only()`: the pinned bindings mis-index that bitfield
/// (bindgen skipped `cacheable`, so every request bit from `pipeline` on is
/// off by one and `header_only()` actually reads `chunked`).
///
/// # Safety
///
/// `r` must point at a live request.
unsafe fn serve_response(
    r: *mut ngx_http_request_t,
    resp: &bridge::WalletResponse,
    head_only: bool,
) -> ngx_int_t {
    // SAFETY: caller guarantees a live request.
    unsafe {
        (*r).headers_out.status = resp.status as ngx_uint_t;
        // Axum strips HEAD bodies but keeps the GET-equivalent Content-Length,
        // so for HEAD that header carries the true length (for anything else
        // the real body length below wins).
        let mut content_length = resp.body.len() as i64;
        for (name, value) in &resp.headers {
            // Content-Length comes from `content_length_n` below; pushing it
            // too would emit a duplicate.
            if name.eq_ignore_ascii_case("content-length") {
                if head_only {
                    if let Ok(n) = value.parse::<i64>() {
                        if n >= 0 {
                            content_length = n;
                        }
                    }
                }
                continue;
            }
            if push_response_header(r, name, value).is_null() {
                return NGX_ERROR as ngx_int_t;
            }
        }
        (*r).headers_out.content_length = ptr::null_mut();
        (*r).headers_out.content_length_n = content_length;
        let rc = ngx_http_send_header(r);
        // No body chain for HEAD, and none for an empty body either: a
        // zero-size temporary buf trips the write filter's "zero size buf"
        // alert even with last_buf set (last_buf is not "special" for an
        // in-memory buf), and finalize() completes the response either way.
        if rc == NGX_ERROR as ngx_int_t
            || rc > NGX_OK as ngx_int_t
            || head_only
            || resp.body.is_empty()
        {
            return rc;
        }
        let chain = buf_chain((*r).pool, &resp.body);
        if chain.is_null() {
            return NGX_ERROR as ngx_int_t;
        }
        ngx_http_output_filter(r, chain)
    }
}

// ---------------------------------------------------------------------------
// Module statics (FFI roots; live-tested through real nginx)
// ---------------------------------------------------------------------------

/// Directive table (7 directives + null).
pub static mut DOGE_COMMANDS: [ngx_command_t; 8] = [
    ngx_command_t {
        name: ngx_str_t {
            len: 18,
            data: DOGE_ENABLE.as_ptr() as *mut u8,
        },
        type_: NGX_HTTP_LOC_CONF as ngx_uint_t
            | NGX_HTTP_LIF_CONF as ngx_uint_t
            | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_enable),
        // NGX_HTTP_LOC_CONF_OFFSET: without this nginx hands the setter a
        // NULL conf (it reads main_conf[ctx_index] instead of loc_conf[...]).
        conf: std::mem::offset_of!(ngx_http_conf_ctx_t, loc_conf) as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_str_t {
            len: 25,
            data: DOGE_CONFIG.as_ptr() as *mut u8,
        },
        type_: NGX_HTTP_MAIN_CONF as ngx_uint_t | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_config_path),
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_str_t {
            len: 26,
            data: DOGE_MAINNET.as_ptr() as *mut u8,
        },
        type_: NGX_HTTP_MAIN_CONF as ngx_uint_t | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_mainnet),
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_str_t {
            len: 25,
            data: DOGE_STATIC.as_ptr() as *mut u8,
        },
        type_: NGX_HTTP_MAIN_CONF as ngx_uint_t | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_static_dir),
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_str_t {
            len: 35,
            data: DOGE_PUBLIC.as_ptr() as *mut u8,
        },
        type_: NGX_HTTP_MAIN_CONF as ngx_uint_t | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_public_endpoints),
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_str_t {
            len: 35,
            data: DOGE_NOSETTINGS.as_ptr() as *mut u8,
        },
        type_: NGX_HTTP_MAIN_CONF as ngx_uint_t | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_disable_settings),
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_str_t {
            len: 31,
            data: DOGE_STRIP.as_ptr() as *mut u8,
        },
        type_: NGX_HTTP_LOC_CONF as ngx_uint_t
            | NGX_HTTP_LIF_CONF as ngx_uint_t
            | NGX_CONF_TAKE1 as ngx_uint_t,
        set: Some(set_strip_prefix),
        // Same NGX_HTTP_LOC_CONF_OFFSET requirement as `set_enable`.
        conf: std::mem::offset_of!(ngx_http_conf_ctx_t, loc_conf) as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    // `ngx_null_command`.
    ngx_command_t {
        name: ngx_str_t {
            len: 0,
            data: ptr::null_mut(),
        },
        type_: 0,
        set: None,
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
];

/// HTTP module context.
pub static mut DOGE_HTTP_MODULE: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: None,
    postconfiguration: Some(postconfiguration),
    create_main_conf: None,
    init_main_conf: None,
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: Some(create_loc_conf),
    merge_loc_conf: Some(merge_loc_conf),
};

/// The module. No lifecycle hooks: the Tokio runtime and the Axum app are
/// built lazily on the first request in each worker, never in the master.
pub static mut NGX_HTTP_DOGECOIN: ngx_module_t = ngx_module_t {
    ctx_index: MODULE_UNSET_INDEX,
    index: MODULE_UNSET_INDEX,
    name: ptr::null_mut(),
    spare0: 0,
    spare1: 0,
    version: nginx_version as ngx_uint_t,
    signature: MODULE_SIGNATURE.as_ptr(),
    ctx: &raw mut DOGE_HTTP_MODULE as *mut c_void,
    commands: &raw mut DOGE_COMMANDS as *mut ngx_command_t,
    type_: NGX_HTTP_MODULE as ngx_uint_t,
    init_master: None,
    init_module: None,
    init_process: None,
    init_thread: None,
    exit_thread: None,
    exit_process: None,
    exit_master: None,
    spare_hook0: 0,
    spare_hook1: 0,
    spare_hook2: 0,
    spare_hook3: 0,
    spare_hook4: 0,
    spare_hook5: 0,
    spare_hook6: 0,
    spare_hook7: 0,
};

// ---------------------------------------------------------------------------
// Dynamic-module export table (hand-written `ngx_modules!`)
// ---------------------------------------------------------------------------

/// Exported module pointers, null-terminated.
#[no_mangle]
#[allow(non_upper_case_globals)]
pub static mut ngx_modules: [*const ngx_module_t; 2] = [&raw const NGX_HTTP_DOGECOIN, ptr::null()];

/// Exported module names, null-terminated.
#[no_mangle]
#[allow(non_upper_case_globals)]
pub static mut ngx_module_names: [*const c_char; 2] =
    [c"ngx_http_dogecoin_module".as_ptr(), ptr::null()];

/// Exported module order (empty).
#[no_mangle]
#[allow(non_upper_case_globals)]
pub static mut ngx_module_order: [*const c_char; 1] = [ptr::null()];
