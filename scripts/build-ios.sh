#!/usr/bin/env bash
# Builds ps-client for iOS (device + simulator), generates the Swift bindings, and writes
#   dist/ios/ps_clientFFI.xcframework   static libraries + C header + modulemap (module ps_clientFFI)
#   dist/ios/ps_client.swift            the UniFFI Swift bindings
set -euo pipefail
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=16.0
J="${JOBS:-4}"
for t in aarch64-apple-ios aarch64-apple-ios-sim; do
  nice -n 10 cargo build -j "$J" --locked --profile mobile --target "$t" -p ps-client --lib
done
nice -n 10 cargo build -j "$J" --locked --profile mobile -p ps-client --lib
nice -n 10 cargo build -j "$J" --locked --release -p ps-client --features bindgen --bin uniffi-bindgen
rm -rf build/swift build/headers dist/ios && mkdir -p build/headers dist/ios
target/release/uniffi-bindgen generate --library target/mobile/libps_client.dylib --language swift --out-dir build/swift
cp build/swift/ps_clientFFI.h build/headers/
cp build/swift/ps_clientFFI.modulemap build/headers/module.modulemap
cp build/swift/ps_client.swift dist/ios/
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/mobile/libps_client.a -headers build/headers \
  -library target/aarch64-apple-ios-sim/mobile/libps_client.a -headers build/headers \
  -output dist/ios/ps_clientFFI.xcframework >/dev/null
echo "dist/ios: ps_clientFFI.xcframework, ps_client.swift"
