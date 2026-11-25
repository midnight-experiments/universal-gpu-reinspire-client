#!/usr/bin/env bash
# Builds the C-ABI wasm into dist/web/pss-ipir.wasm, with the proof of concept's flags and path remaps (reproducible),
# and compares it with reference/pss-ipir.wasm.sha256 (the proof of concept's committed digest). Exit 1 if it differs.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
REMAP="--remap-path-prefix=$HERE=/pss-ipir --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=/crates"
REMAP="$REMAP --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup"
RUSTFLAGS="--cfg getrandom_backend=\"custom\" $REMAP" nice -n 10 cargo build -j "${JOBS:-4}" --locked --profile wasm \
  --target wasm32-unknown-unknown -p pss-ipir-wasm
mkdir -p dist/web
cp target/wasm32-unknown-unknown/wasm/pss_ipir_wasm.wasm dist/web/pss-ipir.wasm
built="$(shasum -a 256 dist/web/pss-ipir.wasm | cut -d' ' -f1)"
reference="$(cut -d' ' -f1 reference/pss-ipir.wasm.sha256)"
echo "dist/web/pss-ipir.wasm $(wc -c < dist/web/pss-ipir.wasm | tr -d ' ') bytes, sha256 $built"
[[ "$built" == "$reference" ]] || { echo "differs from reference/pss-ipir.wasm.sha256 ($reference)" >&2; exit 1; }
echo "equals the reference digest"
