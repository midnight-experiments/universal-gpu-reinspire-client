#!/usr/bin/env bash
# Builds libps_client.so with cargo-ndk (NDK at $ANDROID_NDK_HOME; r27c used) and generates the Kotlin bindings:
#   dist/android/jniLibs/{arm64-v8a,x86_64}/libps_client.so
#   dist/android/kotlin/uniffi/ps_client/ps_client.kt
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an Android NDK (r27c was used)}"
J="${JOBS:-4}"
rm -rf dist/android && mkdir -p dist/android
nice -n 10 cargo ndk -t arm64-v8a -t x86_64 -P 26 -o dist/android/jniLibs build -j "$J" --locked --profile mobile -p ps-client --lib
nice -n 10 cargo build -j "$J" --locked --profile mobile -p ps-client --lib
nice -n 10 cargo build -j "$J" --locked --release -p ps-client --features bindgen --bin uniffi-bindgen
target/release/uniffi-bindgen generate --library target/mobile/libps_client.dylib --language kotlin --no-format \
  --out-dir dist/android/kotlin
echo "dist/android: jniLibs (arm64-v8a, x86_64), kotlin/uniffi/ps_client/ps_client.kt"
