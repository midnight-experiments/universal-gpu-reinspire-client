#!/usr/bin/env bash
# Builds the iOS library (`mobile/`: the IPIR+SP client, the wallet's keys, the scan and the ledger's functions; library
# `ps_client`) for the iPhone, the simulator and the Mac, generates its Swift bindings, and writes
#   dist/ios/ps_clientFFI.xcframework   static libraries (ios-arm64, ios-arm64-simulator, macos-arm64) + C header +
#                                       modulemap (module ps_clientFFI)
#   dist/ios/ps_client.swift            the UniFFI Swift bindings
#   dist/ios/rust-commit.txt            the commit built, `-dirty` when the tree had changes
# Each static library is built alone (`cargo rustc --crate-type staticlib`), which gives it the `mobile` profile's
# full link-time optimization; cargo runs none when `lib` is listed beside `staticlib`. The toolchain is
# `mobile/rust-toolchain.toml`'s (1.98.1). Fails if a library exports one of the scan kernel's WebAssembly names.
# `FEATURES` names the library's features to build with (e.g. `FEATURES=prover`, the ledger's prover); `DIST` is the
# folder to write, `dist/ios` by default.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
export IPHONEOS_DEPLOYMENT_TARGET=16.0
export MACOSX_DEPLOYMENT_TARGET=13.0
J="${JOBS:-4}"
DIST="${DIST:-dist/ios}"
features=()
if [ -n "${FEATURES:-}" ]; then features=(--features "$FEATURES"); fi
TARGETS=(aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin)
COMMIT="$(git rev-parse HEAD)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then COMMIT="$COMMIT-dirty"; fi
cd mobile
for t in "${TARGETS[@]}"; do
  nice -n 10 cargo rustc -j "$J" --locked --profile mobile --target "$t" ${features[@]+"${features[@]}"} --lib --crate-type staticlib
done
# The bindings are read from the metadata a host dynamic library exports.
nice -n 10 cargo rustc -j "$J" --locked --profile mobile ${features[@]+"${features[@]}"} --lib --crate-type cdylib
nice -n 10 cargo build -j "$J" --locked --release --features bindgen --bin uniffi-bindgen
for t in "${TARGETS[@]}"; do
  if nm -gU "target/$t/mobile/libps_client.a" 2>/dev/null |
    grep -E ' _(scan|scan_values|alloc|dealloc|pads|hash2_raw|decrypt_coin|leaf|commitment|public_key)$'; then
    echo "$t: the library exports a name of the scan kernel's WebAssembly" >&2
    exit 1
  fi
done
rm -rf "$ROOT/build/swift" "$ROOT/build/headers" "$ROOT/$DIST" && mkdir -p "$ROOT/build/headers" "$ROOT/$DIST"
target/release/uniffi-bindgen generate --library target/mobile/libps_client.dylib --language swift --out-dir "$ROOT/build/swift"
cp "$ROOT/build/swift/ps_clientFFI.h" "$ROOT/build/headers/"
cp "$ROOT/build/swift/ps_clientFFI.modulemap" "$ROOT/build/headers/module.modulemap"
cp "$ROOT/build/swift/ps_client.swift" "$ROOT/$DIST/"
printf '%s\n' "$COMMIT" > "$ROOT/$DIST/rust-commit.txt"
libraries=()
for t in "${TARGETS[@]}"; do libraries+=(-library "target/$t/mobile/libps_client.a" -headers "$ROOT/build/headers"); done
xcodebuild -create-xcframework "${libraries[@]}" -output "$ROOT/$DIST/ps_clientFFI.xcframework" >/dev/null
for t in "${TARGETS[@]}"; do
  echo "$t: libps_client.a $(wc -c < "target/$t/mobile/libps_client.a" | tr -d ' ') bytes"
done
echo "$DIST: ps_clientFFI.xcframework (iOS, simulator, macOS), ps_client.swift; commit $COMMIT${FEATURES:+ (features: $FEATURES)}"
