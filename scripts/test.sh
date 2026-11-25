#!/usr/bin/env bash
# The repository's own checks: format, the round trips through ps-client (server table in process), the core crate's
# tests, and the reproducible wasm build against the reference digest.
set -euo pipefail
cd "$(dirname "$0")/.."
J="${JOBS:-4}"
cargo fmt --check -p ps-client -p ps-server -p ps-wasm-host
nice -n 10 cargo test -j "$J" --locked --release -p ps-client -p pss-ipir-core
scripts/build-web.sh
