#!/usr/bin/env bash
# Live test: load the built .so into a real nginx and exercise it over HTTP.
#
#   ./test-live.sh            # full live test on 127.0.0.1:18081
#   PORT=18082 ./test-live.sh # custom port
#   KEEP=1 ./test-live.sh     # keep the temp dir for inspection
#
# Requires ./build.sh to have produced objs/ngx_http_dogecoin_module.so.
# Nothing here touches mainnet, real wallets, or the system nginx config:
# everything (config, DB path, prefix) lives in a mktemp dir.
set -euo pipefail

MOD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$MOD_DIR/.." && pwd)"
SO="$MOD_DIR/.nginx-build/objs/ngx_http_dogecoin_module.so"
PORT="${PORT:-18081}"
KEEP="${KEEP:-0}"

[ -f "$SO" ] || { echo "test-live.sh: no $SO (run ./build.sh first)" >&2; exit 1; }
command -v nginx >/dev/null || { echo "test-live.sh: nginx not on PATH" >&2; exit 1; }
command -v curl >/dev/null || { echo "test-live.sh: curl not on PATH" >&2; exit 1; }

TMP="$(mktemp -d /tmp/doge-ngx-live.XXXXXX)"
cleanup() {
    if [ -f "$TMP/nginx.pid" ]; then
        nginx -s stop -c "$TMP/nginx.conf" -p "$TMP/" 2>/dev/null || true
        for _ in $(seq 1 50); do
            [ -f "$TMP/nginx.pid" ] || break
            sleep 0.1
        done
    fi
    if [ "$KEEP" = 1 ]; then
        echo "test-live.sh: kept $TMP"
    else
        rm -rf "$TMP"
    fi
}
trap cleanup EXIT

# Minimal testnet config: the DB path stays inside TMP so no wallet file can
# ever be created elsewhere, whatever the test hits.
cat > "$TMP/wallet.toml" <<EOF
[network]
network = "testnet"

[wallet]
db_path = "$TMP/live-test.db"
EOF

mkdir -p "$TMP"/{client_temp,proxy_temp,fastcgi_temp,uwsgi_temp,scgi_temp,logs}
cat > "$TMP/nginx.conf" <<EOF
load_module $SO;
worker_processes 1;
error_log $TMP/error.log warn;
pid $TMP/nginx.pid;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $TMP/client_temp;
    proxy_temp_path $TMP/proxy_temp;
    fastcgi_temp_path $TMP/fastcgi_temp;
    uwsgi_temp_path $TMP/uwsgi_temp;
    scgi_temp_path $TMP/scgi_temp;

    dogecoin_pq_wallet_config $TMP/wallet.toml;
    dogecoin_pq_wallet_mainnet off;
    dogecoin_pq_wallet_static $REPO_DIR/static;

    server {
        listen 127.0.0.1:$PORT;
        # Enabled location: served by the wallet module.
        location / {
            dogecoin_pq_wallet on;
        }
        # Prefixed location: /dogecoin/health dispatches as /health.
        # The nested block inherits the prefix (merge path); the exact
        # /dogecoin hit exercises the outer block directly.
        location /dogecoin {
            dogecoin_pq_wallet on;
            dogecoin_pq_wallet_strip_prefix /dogecoin;
            location /dogecoin/ {
                dogecoin_pq_wallet on;
            }
        }
        # No directive here: the module must DECLINE and let nginx handle it.
        location /plain/ {
            return 200 'bypass-ok';
        }
    }
}
EOF

echo "test-live.sh: config test"
nginx -t -c "$TMP/nginx.conf" -p "$TMP/" 2>&1 | grep -v "could not open error log" || true

echo "test-live.sh: starting nginx on 127.0.0.1:$PORT"
nginx -c "$TMP/nginx.conf" -p "$TMP/"
for _ in $(seq 1 100); do
    curl --max-time 2 -s -o /dev/null "http://127.0.0.1:$PORT/health" 2>/dev/null && break
    sleep 0.1
done

PASS=0
FAIL=0
# Every curl carries --max-time: a hung transfer must FAIL the suite, never
# hang it (a body-waiting curl against a keepalive HEAD otherwise stalls
# until nginx's 75s keepalive_timeout and mis-reports as a partial file).
CURL="curl --max-time 20"
check() { # <name> <expected-code> <url> [curl-args...] ; body match in $MATCH
    local name="$1" want="$2" url="$3"; shift 3
    local body="$TMP/body.$PASS.$FAIL"
    local code
    code="$($CURL -s -o "$body" -w '%{http_code}' "$@" "$url" || echo CURLFAIL)"
    if [ "$code" != "$want" ]; then
        echo "FAIL: $name: want HTTP $want, got $code"
        echo "--- body ---"; head -c 500 "$body" 2>/dev/null; echo; echo "---"
        FAIL=$((FAIL + 1)); return 0
    fi
    if [ -n "${MATCH:-}" ] && ! grep -q "$MATCH" "$body"; then
        echo "FAIL: $name: HTTP $code but body lacks '$MATCH'"
        echo "--- body ---"; head -c 500 "$body" 2>/dev/null; echo; echo "---"
        FAIL=$((FAIL + 1)); return 0
    fi
    echo "ok: $name (HTTP $code)"
    PASS=$((PASS + 1))
}

MATCH='"ok"'            check "GET /health" 200 "http://127.0.0.1:$PORT/health"
MATCH='testnet'         check "GET /api/status (testnet)" 200 "http://127.0.0.1:$PORT/api/status"
MATCH='falcon512'       check "GET /api/algos" 200 "http://127.0.0.1:$PORT/api/algos"
MATCH=''                check "GET /nope-missing (404)" 404 "http://127.0.0.1:$PORT/nope-missing"
MATCH='bypass-ok'       check "GET /plain/ (module declines)" 200 "http://127.0.0.1:$PORT/plain/"
MATCH='honesty\|Honesty\|PQ' check "GET / (static index)" 200 "http://127.0.0.1:$PORT/"
MATCH='falcon512-reveal' check "POST /api/estimate" 200 "http://127.0.0.1:$PORT/api/estimate" \
    -H 'content-type: application/json' -d '{"mode":"falcon512-reveal"}'
MATCH=''                check "POST /api/auth/login unknown wallet (401)" 401 "http://127.0.0.1:$PORT/api/auth/login?wallet=x" \
    -H 'content-type: application/json' -d '{"wallet":"nope-missing","password":"x"}'
MATCH='"ok"'            check "GET /dogecoin/health (inherited strip)" 200 "http://127.0.0.1:$PORT/dogecoin/health"
MATCH='testnet'         check "GET /dogecoin/api/status (inherited strip)" 200 "http://127.0.0.1:$PORT/dogecoin/api/status"
MATCH='honesty\|Honesty\|PQ' check "GET /dogecoin (exact hit, direct strip)" 200 "http://127.0.0.1:$PORT/dogecoin"
MATCH='honesty\|Honesty\|PQ' check "GET /dogecoin/ (trailing slash)" 200 "http://127.0.0.1:$PORT/dogecoin/"
MATCH='<base href="/dogecoin/">' check "GET /dogecoin/ injects base tag" 200 "http://127.0.0.1:$PORT/dogecoin/"
MATCH='honesty\|Honesty\|PQ' check "GET /dogecoin/index.html" 200 "http://127.0.0.1:$PORT/dogecoin/index.html"
MATCH=''                check "GET /dogecoinfoo (boundary reject)" 404 "http://127.0.0.1:$PORT/dogecoinfoo"
MATCH='falcon512-reveal' check "POST /dogecoin/api/estimate" 200 "http://127.0.0.1:$PORT/dogecoin/api/estimate" \
    -H 'content-type: application/json' -d '{"mode":"falcon512-reveal"}'

# 256 KB body: exceeds client_body_buffer_size, so nginx spools it to a temp
# file and the module must take its file-read path (not the memory chain).
python3 -c 'print("{\"mode\":\"falcon512-reveal\",\"pad\":\"" + "x" * 262144 + "\"}")' > "$TMP/large.json"
MATCH='falcon512-reveal' check "POST /api/estimate 256KB spooled body" 200 "http://127.0.0.1:$PORT/api/estimate" \
    -H 'content-type: application/json' --data-binary "@$TMP/large.json"

# HEAD via -I (true HEAD semantics: headers only, no body wait). -X HEAD is
# NOT used: curl then waits for a body per Content-Length and stalls till
# keepalive_timeout. Asserts: 200, GET-equivalent Content-Length, and a
# keep-alive decision (clean finalize, reusable connection).
HEAD_OUT="$TMP/head.out"
GET_LEN="$($CURL -s "http://127.0.0.1:$PORT/health" | wc -c)"
if $CURL -s -D "$HEAD_OUT" -o /dev/null -I "http://127.0.0.1:$PORT/health"; then
    HEAD_CL="$(grep -i '^content-length:' "$HEAD_OUT" | tr -d '\r' | awk '{print $2}')"
    HEAD_CONN="$(grep -i '^connection:' "$HEAD_OUT" | tr -d '\r' | awk '{print $2}')"
    if [ "$HEAD_CL" = "$GET_LEN" ] && [ "$HEAD_CONN" = "keep-alive" ]; then
        echo "ok: HEAD /health (HTTP 200, content-length $HEAD_CL, keep-alive)"; PASS=$((PASS + 1))
    else
        echo "FAIL: HEAD /health: content-length=$HEAD_CL (GET len $GET_LEN) connection=$HEAD_CONN"; FAIL=$((FAIL + 1))
    fi
else
    echo "FAIL: HEAD /health: curl error"; FAIL=$((FAIL + 1))
fi
# Control: HEAD against a pure-nginx location (module declines).
$CURL -s -o /dev/null -I "http://127.0.0.1:$PORT/plain/" || { echo "FAIL: HEAD /plain/ control"; FAIL=$((FAIL + 1)); }

# Bad prefixes must fail config time, not serve surprising paths.
for BAD in '/dogecoin/' 'dogecoin' '/'; do
    sed "s|dogecoin_pq_wallet_strip_prefix /dogecoin;|dogecoin_pq_wallet_strip_prefix $BAD;|" "$TMP/nginx.conf" > "$TMP/bad.conf"
    if nginx -t -c "$TMP/bad.conf" -p "$TMP/" >/dev/null 2>&1; then
        echo "FAIL: strip_prefix '$BAD' accepted (want config error)"; FAIL=$((FAIL + 1))
    else
        echo "ok: strip_prefix '$BAD' rejected at config time"; PASS=$((PASS + 1))
    fi
done

# QR endpoints: validated wallet flow, generic text, PNG download, rejects.
QR_ADDR="nkFKr3zX66HmoLb38BdPGTV1Fx7BZsVExd"
MATCH='<svg' check "GET /api/qr?address= (svg)" 200 "http://127.0.0.1:$PORT/api/qr?address=$QR_ADDR"
MATCH='<svg' check "GET /api/qr?address=&format=uri&amount=10" 200 "http://127.0.0.1:$PORT/api/qr?address=$QR_ADDR&format=uri&amount=10"
MATCH='<svg' check "GET /api/qr?text= (generic)" 200 "http://127.0.0.1:$PORT/api/qr?text=hello-qr"
MATCH='' check "GET /api/qr?address=bogus (400)" 400 "http://127.0.0.1:$PORT/api/qr?address=bogus!!"
MATCH='' check "GET /api/qr empty (400)" 400 "http://127.0.0.1:$PORT/api/qr"
MATCH='' check "GET /api/qr?format=bogus (400)" 400 "http://127.0.0.1:$PORT/api/qr?address=$QR_ADDR&format=bogus"
MATCH='' check "GET /api/qr?amount=xx (400)" 400 "http://127.0.0.1:$PORT/api/qr?address=$QR_ADDR&format=uri&amount=xx"
QR_PNG="$TMP/qr.png"
QR_CODE="$($CURL -s -o "$QR_PNG" -w '%{http_code}:%{content_type}' "http://127.0.0.1:$PORT/api/qr.png?address=$QR_ADDR")"
if [ "$QR_CODE" = "200:image/png" ] && [ -s "$QR_PNG" ]; then
    echo "ok: GET /api/qr.png (HTTP 200, image/png, non-empty)"; PASS=$((PASS + 1))
else
    echo "FAIL: GET /api/qr.png: $QR_CODE"; FAIL=$((FAIL + 1))
fi
QR_MODS="$($CURL -s -D - -o /dev/null "http://127.0.0.1:$PORT/api/qr?address=$QR_ADDR" | grep -i '^x-qr-modules:' | tr -d '\r' | awk '{print $2}')"
if [ "$QR_MODS" = "37" ]; then
    echo "ok: x-qr-modules header (37 for V3 address)"; PASS=$((PASS + 1))
else
    echo "FAIL: x-qr-modules header: '$QR_MODS' (want 37)"; FAIL=$((FAIL + 1))
fi

# Root index must NOT carry a base tag (standalone shape unchanged).
if $CURL -s "http://127.0.0.1:$PORT/" | grep -q '<base'; then
    echo "FAIL: GET / unexpectedly contains a base tag"; FAIL=$((FAIL + 1))
else
    echo "ok: GET / has no base tag"; PASS=$((PASS + 1))
fi

# Prefixed CSS resolves (the sub-path asset case).
CSS_PFX="$TMP/css-prefix"
if $CURL -s -o "$CSS_PFX" -w '%{http_code}' "http://127.0.0.1:$PORT/dogecoin/css/style.css" | grep -q 200 && [ -s "$CSS_PFX" ]; then
    echo "ok: GET /dogecoin/css/style.css (HTTP 200, non-empty)"; PASS=$((PASS + 1))
else
    echo "FAIL: GET /dogecoin/css/style.css"; FAIL=$((FAIL + 1))
fi

# Static asset content-type must survive the nginx response path.
CSS_TYPE="$($CURL -s -o /dev/null -w '%{content_type}' "http://127.0.0.1:$PORT/css/style.css")"
if [[ "$CSS_TYPE" == text/css* ]]; then
    echo "ok: GET /css/style.css content-type ($CSS_TYPE)"; PASS=$((PASS + 1))
else
    echo "FAIL: /css/style.css content-type: $CSS_TYPE"; FAIL=$((FAIL + 1))
fi

echo "---"
echo "test-live.sh: $PASS passed, $FAIL failed"
if grep -Ei '\[(emerg|alert|crit)' "$TMP/error.log" 2>/dev/null; then
    echo "FAIL: nginx error log has emerg/alert/crit entries (above)"
    FAIL=$((FAIL + 1))
else
    echo "ok: nginx error log clean of emerg/alert/crit"
fi

[ "$FAIL" = 0 ]
