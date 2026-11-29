#!/usr/bin/env bash
# The repository's own checks: format, the client's tests (requests, errors, round trips and the committed vectors,
# answered by upstream's server), the round trips through ps-client, the WebAssembly's crate graph, and the
# reproducible wasm build against the reference digest. With KERNEL=1 the scan kernel is also rebuilt in Docker and
# compared with the committed one.
set -euo pipefail
cd "$(dirname "$0")/.."
J="${JOBS:-4}"
cargo fmt --check -p ps-client -p ps-server -p ps-wasm-host
nice -n 10 cargo test -j "$J" --locked --release -p ipir-sp-client -p ps-client
nice -n 10 cargo test -j "$J" --locked --release -p ipir-sp-wasm
scripts/build-web.sh
if [[ "${KERNEL:-0}" == "1" ]]; then scan/kernel/build.sh --check; fi
