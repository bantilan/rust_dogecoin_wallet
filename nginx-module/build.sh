#!/usr/bin/env bash
# Build the dogecoin-pq-wallet nginx dynamic module against the INSTALLED
# nginx's exact configure arguments (plus our --add-dynamic-module), so the
# module signature matches and the .so loads.
#
#   ./build.sh            # unit tests + objs/ngx_http_dogecoin_pq_wallet_module.so
#   NGINX_SRC=/path/to/nginx-1.31.10 ./build.sh
#
# The nginx source is copied to a scratch dir (never built in place); the
# only outputs are the .so and the usual cargo target/ tree.
set -euo pipefail

MOD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NGINX_SRC="${NGINX_SRC:-/home/gamingph/Projects/Rust/nginx-build/nginx-1.31.10}"
SCRATCH="$MOD_DIR/.nginx-build"

command -v nginx >/dev/null || { echo "build.sh: nginx not on PATH" >&2; exit 1; }
[ -x "$NGINX_SRC/configure" ] || { echo "build.sh: no nginx source at $NGINX_SRC (set NGINX_SRC)" >&2; exit 1; }

echo "build.sh: staging $NGINX_SRC -> $SCRATCH"
rm -rf "$SCRATCH"
cp -r "$NGINX_SRC" "$SCRATCH"
chmod -R u+w "$SCRATCH"

# Reuse the installed nginx's exact configure arguments (trusted local output).
ARGS_LINE="$(nginx -V 2>&1 | sed -n 's/^configure arguments: //p')"
[ -n "$ARGS_LINE" ] || { echo "build.sh: cannot read configure arguments from nginx -V" >&2; exit 1; }
eval "CFG_ARGS=($ARGS_LINE)"

echo "build.sh: configuring scratch tree"
cd "$SCRATCH"
./configure "${CFG_ARGS[@]}" --add-dynamic-module="$MOD_DIR/ngx_module" >/tmp/doge-ngx-configure.log 2>&1
echo "build.sh: configured (log: /tmp/doge-ngx-configure.log)"

export NGINX_SOURCE_DIR="$SCRATCH"
export NGINX_BUILD_DIR="$SCRATCH/objs"
if [ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]; then
    # Only the libclang runtime ships here (no lib/clang/*/include), so hand
    # bindgen the gcc builtin-header dir, whichever gcc version owns it.
    for d in /usr/lib/gcc/x86_64-linux-gnu/*/include; do
        if [ -f "$d/stddef.h" ]; then
            export BINDGEN_EXTRA_CLANG_ARGS="-I$d"
            break
        fi
    done
fi

echo "build.sh: unit tests (bridge, no nginx symbols)"
cargo test --manifest-path "$MOD_DIR/../Cargo.toml" -p ngx-dogecoin-pq-wallet

echo "build.sh: make modules"
make -C "$SCRATCH" modules -j"$(nproc)"

SO="$SCRATCH/objs/ngx_http_dogecoin_pq_wallet_module.so"
ls -la "$SO"
echo "build.sh: OK: $SO"
echo "load with:  load_module $SO;"
