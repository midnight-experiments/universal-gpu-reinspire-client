#!/usr/bin/env bash
# Builds the test server the platform round trips use: target/release/ps-server.
set -euo pipefail
cd "$(dirname "$0")/.."
nice -n 10 cargo build -j "${JOBS:-4}" --locked --release -p ps-server
echo "target/release/ps-server"
