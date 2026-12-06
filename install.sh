#!/usr/bin/env bash
# install.sh — reproducible native dependencies for rust-dogecoin-wallet.
#
# Pins (per synthesis ref prior-result-5, verified against source 2026-12-06):
#   libdogecoin: dogecoinfoundation/libdogecoin branch 0.1.5-dev @ bf3f9df
#                (Merge PR #422, 2026-08-28; configure.ac 0.1.5-pre)
#   liboqs:      0.15.0 via libdogecoin depends (LIBOQS=1 minimal build:
#                falcon_512/1024, ml_dsa_44/65/87, sphincs shake128s/f)
#   raccoon:     GMP 6.3.0 + MPFR 4.2.1 via depends (RACCOON_G=1)
#   nasm >= 2.14 required for AVX2/SSE assembly paths.
#
# Configure flags: --enable-liboqs --enable-raccoon-g (both default NO
# upstream). --enable-zk-carrier stays OFF (source default NO; doc claim of
# default-ON is wrong). No dogecoind JSON-RPC client exists; broadcast is P2P.
#
# Layout: everything lands in .deps/ inside this repo (override with $PREFIX).
# Idempotent: re-running skips clones/builds that already match the pins.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPS="${DEPS_DIR:-$ROOT/.deps}"
PREFIX="${PREFIX:-$HOME/.local/dogecoin-pq-wallet}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

LIBDOGECOIN_REPO="${LIBDOGECOIN_REPO:-https://github.com/dogecoinfoundation/libdogecoin.git}"
LIBDOGECOIN_BRANCH="0.1.5-dev"
LIBDOGECOIN_PIN="bf3f9df41263a67bf54e6ca6329fa74432c05067"

mkdir -p "$DEPS" "$PREFIX"

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing required tool: $1" >&2; exit 1; }; }
need git; need make; need gcc; need autoconf; need automake; need libtool; need pkg-config
need cmake; need ninja || true

echo "==> [1/4] system packages (Debian/Ubuntu; skip with SKIP_APT=1)"
if [ "${SKIP_APT:-0}" != "1" ] && command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends \
    git build-essential autoconf automake libtool pkg-config cmake ninja-build \
    nasm libevent-dev libssl-dev python3
else
  echo "    skipped apt step"
fi

echo "==> [2/4] libdogecoin @ $LIBDOGECOIN_PIN ($LIBDOGECOIN_BRANCH)"
if [ -d "$DEPS/libdogecoin/.git" ]; then
  git -C "$DEPS/libdogecoin" fetch --depth 1 origin "$LIBDOGECOIN_BRANCH"
else
  git clone --depth 1 --branch "$LIBDOGECOIN_BRANCH" "$LIBDOGECOIN_REPO" "$DEPS/libdogecoin"
fi
git -C "$DEPS/libdogecoin" fetch --depth 1 origin "$LIBDOGECOIN_PIN" || true
git -C "$DEPS/libdogecoin" checkout --quiet "$LIBDOGECOIN_PIN"
git -C "$DEPS/libdogecoin" submodule update --init --depth 1 || true
echo "    checked out: $(git -C "$DEPS/libdogecoin" rev-parse HEAD)"

echo "==> [3/4] depends: liboqs 0.15.0 (minimal) + GMP 6.3.0 + MPFR 4.2.1"
if [ ! -f "$DEPS/libdogecoin/depends/built.stamp" ]; then
  (cd "$DEPS/libdogecoin/depends" && make LIBOQS=1 RACCOON_G=1 -j"$JOBS")
  date -u +%FT%TZ > "$DEPS/libdogecoin/depends/built.stamp"
else
  echo "    depends already built ($(cat "$DEPS/libdogecoin/depends/built.stamp"))"
fi

echo "==> [4/4] configure + build libdogecoin (--enable-liboqs --enable-raccoon-g)"
cd "$DEPS/libdogecoin"
if [ ! -f configure ]; then ./autogen.sh; fi
if [ ! -f config.status ]; then
  ./configure \
    --prefix="$PREFIX" \
    --enable-liboqs \
    --enable-raccoon-g \
    --disable-bench \
    --disable-tests \
    --disable-net-tests
fi
make -j"$JOBS"
make install

echo ""
echo "OK. Installed to $PREFIX"
echo "  lib:  $PREFIX/lib/libdogecoin.*"
echo "  tools: such, sendtx, spvnode (also at $DEPS/libdogecoin/src/cli/)"
echo ""
echo "Next: export LIBDOGECOIN_DIR=$PREFIX && ./build.sh"
