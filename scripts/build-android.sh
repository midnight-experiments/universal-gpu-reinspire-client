#!/usr/bin/env bash
# Builds the Android library (`mobile/`: the IPIR+SP client, the wallet's keys, the scan, the ledger's functions, the
# transfer and, with the feature `prover`, the ledger's prover; library `ps_client`) for arm64-v8a and x86_64 with
# cargo-ndk (NDK at $ANDROID_NDK_HOME; r27c used), generates its Kotlin bindings from the host library built the same
# way, and writes
#   dist/android/jniLibs/{arm64-v8a,x86_64}/libps_client.so   the libraries the app packages
#   dist/android/kotlin/uniffi/ps_client/ps_client.kt          the UniFFI Kotlin bindings (JNA)
#   dist/android/host/darwin-aarch64/libps_client.dylib       the host library, for tests on the JVM (JNA's resource
#                                                             path)
#   dist/android/rust-commit.txt                               the commit built, `-dirty` when the tree had changes
# Each library is built alone (`cargo rustc --crate-type cdylib`), which gives it the `mobile` profile's full link-time
# optimization; cargo runs none when `lib` is listed beside it. The toolchain is `mobile/rust-toolchain.toml`'s (1.98.1,
# with the two Android targets), the lock file and the patch are `mobile/`'s. `FEATURES` names the library's features
# (default `prover`, which the wallet needs; empty for none); `DIST` is the folder to write, one under `dist/` (`dist/android` by default).
# Fails if a library exports one of the scan kernel's WebAssembly names.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an Android NDK (r27c was used)}"
J="${JOBS:-4}"
DIST="${DIST:-dist/android}"
# The folder is deleted and written again whole: one under dist/ only, with no `.` or `..` part.
case "$DIST" in dist/?*) ;; *) echo "DIST must be a folder under dist/: $DIST" >&2; exit 1 ;; esac
case "/$DIST/" in */./*|*/../*|*//*) echo "DIST must have no ., .. or empty part: $DIST" >&2; exit 1 ;; esac
FEATURES="${FEATURES-prover}"
features=()
if [ -n "$FEATURES" ]; then features=(--features "$FEATURES"); fi
ABIS=(arm64-v8a x86_64)
triple() { case "$1" in arm64-v8a) echo aarch64-linux-android ;; x86_64) echo x86_64-linux-android ;; esac; }
COMMIT="$(git rev-parse HEAD)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then COMMIT="$COMMIT-dirty"; fi
cd mobile
for abi in "${ABIS[@]}"; do
  nice -n 10 cargo ndk -t "$abi" -P 26 rustc -j "$J" --locked --profile mobile ${features[@]+"${features[@]}"} \
    --lib --crate-type cdylib
done
# The bindings are read from the metadata a host dynamic library exports; the JVM tests load the same library.
nice -n 10 cargo rustc -j "$J" --locked --profile mobile ${features[@]+"${features[@]}"} --lib --crate-type cdylib
nice -n 10 cargo build -j "$J" --locked --release --features bindgen --bin uniffi-bindgen
NM="$(ls -d "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin | head -1)/llvm-nm"
for abi in "${ABIS[@]}"; do
  # Listed first: a failing llvm-nm stops the build here instead of passing the check below.
  exports="$("$NM" -D --defined-only "target/$(triple "$abi")/mobile/libps_client.so")"
  if grep -E ' (scan|scan_values|alloc|dealloc|pads|hash2_raw|decrypt_coin|leaf|commitment|public_key)$' <<< "$exports"; then
    echo "$abi: the library exports a name of the scan kernel's WebAssembly" >&2
    exit 1
  fi
done
rm -rf "$ROOT/$DIST" && mkdir -p "$ROOT/$DIST/kotlin" "$ROOT/$DIST/host/darwin-aarch64"
for abi in "${ABIS[@]}"; do
  mkdir -p "$ROOT/$DIST/jniLibs/$abi"
  cp "target/$(triple "$abi")/mobile/libps_client.so" "$ROOT/$DIST/jniLibs/$abi/"
done
target/release/uniffi-bindgen generate --library target/mobile/libps_client.dylib --language kotlin --no-format \
  --out-dir "$ROOT/$DIST/kotlin"
cp target/mobile/libps_client.dylib "$ROOT/$DIST/host/darwin-aarch64/"
printf '%s\n' "$COMMIT" > "$ROOT/$DIST/rust-commit.txt"
for abi in "${ABIS[@]}"; do
  echo "$abi: libps_client.so $(wc -c < "$ROOT/$DIST/jniLibs/$abi/libps_client.so" | tr -d ' ') bytes"
done
echo "$DIST: jniLibs (arm64-v8a, x86_64), kotlin/uniffi/ps_client/ps_client.kt, host library; commit $COMMIT${FEATURES:+ (features: $FEATURES)}"
