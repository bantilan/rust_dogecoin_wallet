# ngx_dogecoin — nginx dynamic module

Serves the experimental PQ Dogecoin wallet (same API + UI as `./run.sh`)
from inside nginx: requests run through the unchanged
`rust_dogecoin_wallet::api::router` in-process, so behavior matches the
standalone server exactly.

> Same Phase-1 honesty applies: testnet default, PQ proofs supplementary,
> never quantum-proof. Serve it on loopback only.

## Layout

```text
src/bridge.rs   plain-bytes Axum dispatch (no nginx FFI; unit-tested)
src/module.rs   nginx FFI: directives, content handler, response writer
                (live-tested through real nginx, see test-live.sh)
build.rs        NGX_MODULE_SIGNATURE probe against the configured tree
ngx_module/     nginx addon glue (dynamic-only; cargo owns the binary)
build.sh        configure scratch tree + unit tests + make modules
test-live.sh    boot real nginx, 11 HTTP checks, clean-log assertion
```

## Requirements

- `nginx` on `PATH`, plus its exact source tree (`NGINX_SRC`, default
  `.../nginx-build/nginx-1.31.10`): the module must be built against the
  installed nginx's configure arguments or it will not load ("is not
  binary compatible").
- A C compiler (signature probe) and a libclang gcc-header dir for bindgen
  (`build.sh` finds `/usr/lib/gcc/.../include` itself).
- **`worker_processes 1;`** — sessions live in worker memory (as in the
  standalone server) and forked workers do not share them.

## Build / test

```bash
./build.sh       # unit tests + objs/ngx_http_dogecoin_module.so
./test-live.sh   # boots nginx on 127.0.0.1:18081, 11 checks (PORT=… to move)
```

`cargo test -p ngx_dogecoin` needs `NGINX_SOURCE_DIR` /
`NGINX_BUILD_DIR` exported (build.sh does this); plain `cargo test` skips
this package (not a default workspace member).

## Enabling it in your nginx config

Build first (`./build.sh`), then add this — typically to
`/etc/nginx/nginx.conf` or a site file. Adjust the repo path to yours:

```nginx
load_module /home/gamingph/Projects/DogecoinRustWallet/nginx-module/.nginx-build/objs/ngx_http_dogecoin_module.so;
worker_processes 1;   # REQUIRED: sessions live in worker memory

http {
    # All three optional, but use absolute paths: relative ones resolve
    # against the worker CWD (inherited from wherever nginx started).
    dogecoin_pq_wallet_config /home/gamingph/Projects/DogecoinRustWallet/config.toml;
    dogecoin_pq_wallet_mainnet off;   # acts as the CLI --mainnet flag
    dogecoin_pq_wallet_static /home/gamingph/Projects/DogecoinRustWallet/static;

    server {
        listen 127.0.0.1:8080;   # loopback only: this is a wallet with keys
        location / {
            dogecoin_pq_wallet on;   # default off; unset locations DECLINE to other handlers
        }
    }
}
```

Then `nginx -t` to check the syntax and `nginx -s reload` (or restart) to
apply. `GET /health` should return `{"status":"ok"}`.

Tip: for a permanent install, copy the `.so` somewhere stable such as
`/usr/lib/nginx/modules/` and point `load_module` there instead of at the
scratch-tree copy (which `./build.sh` wipes and rebuilds).

Mainnet needs the same dual opt-in as the CLI: `mainnet_explicit = true`
in the wallet config **and** `dogecoin_pq_wallet_mainnet on;`.

## Behavior notes

- Init is lazy per worker: the Tokio runtime and Axum app build on the
  first request, never in the master. Config errors become 500 JSON, never
  a crash; panics become 500s, never unwinds across nginx frames.
- Request bodies cap at 1 MiB (413 beyond); responses cap at 8 MiB.
  Bodies larger than `client_body_buffer_size` spool to a temp file and
  are read back — exercised by the 256 KiB live check.
- HEAD returns the GET-equivalent `Content-Length` with no body.
- Dir
...[truncated 1046 chars]