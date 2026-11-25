# Platform results, 2026-11-25

This is the experiment log that led to these four repositories: [universal-gpu-reinspire-client](https://github.com/midnight-experiments/universal-gpu-reinspire-client),
[umbra-web-client](https://github.com/midnight-experiments/umbra-web-client), [umbra-ios-client](https://github.com/midnight-experiments/umbra-ios-client)
and [umbra-android-client](https://github.com/midnight-experiments/umbra-android-client). It was written in the
experiment's single repository before the split, so its paths (`web/`, `ios/`, `android/`, `scripts/`) are that
layout's. They are now the three platform repositories and this repository's `scripts/`. Every report the clients
posted is in [`platform-reports-2026-11-25.jsonl`](platform-reports-2026-11-25.jsonl).

After the split, each repository's `scripts/test.sh` was run from a fresh clone of all four, in order: Rust, Web,
iOS, Android. All passed, and every decoded row equalled the table's row.

---


Feasibility experiment for question 6 of `plans/00065-private-sync-modules-questions.md`: can the IPIR+SP **client**
(load a table's masks, build the query for one row, decode the answer) run on iOS, Android and the Web (WebAssembly),
built from one Rust source?

**Answer: yes on all three, measured here**: the Web (browser and Node), the iOS simulator and the Android emulator.
(Android was added later the same day, once the SDK, NDK and an emulator image were installed with the owner's
agreement.) One source tree, `pss-ipir-core` (the proof of concept's client, unchanged, over upstream
`ipir-sp` at `791b528`, unchanged), has two thin shells: the C-ABI wasm (`wasm/`, 263 lines, the proof of concept's)
and a UniFFI crate (`client/`, 98 lines) whose generated Swift and Kotlin bindings call it.

## Summary per platform

| Platform | Status | Round trip (decoded row = table row, byte for byte) |
|---|---|---|
| Web, browser (C-ABI wasm, Chromium-based pane of the Claude desktop app) | **works** | 3/3 tables, 7 requests each, page title `PASS` |
| Web, Node v24.9.0 (same wasm, same JS) | **works** | 3/3 tables, 7 requests each |
| iOS simulator (UniFFI Swift, XCTest, iPhone 17, iOS 26.3) | **works** | 3/3 tables, 7 requests each, `** TEST SUCCEEDED **` |
| iOS device (`aarch64-apple-ios`) | builds, not run | no device attached; the static library and a dylib link |
| Android emulator (UniFFI Kotlin + JNA, instrumentation test, AVD API 35 arm64-v8a, Android 15) | **works** | 3/3 tables, 7 requests each, `connectedDebugAndroidTest` BUILD SUCCESSFUL |
| Host baseline (macOS, native Rust through the UniFFI-facing API) | works | 3/3 tables |
| Same wasm in wasmtime 36 on the host: Cranelift JIT / Pulley interpreter | works (both) | 3/3 tables, 5 requests each |

The server side is native Rust (`server/`, `ServerTable` from `pss-ipir-core` with the `server` feature) answering
over plain HTTP. Every client fetches `/tables`, the masks, posts each request to `/t/{table}/answer`, decodes, and
compares the decoded row with `/t/{table}/row/{n}` (the table's row as the server holds it).

## Measurements

Machine: Apple M4 Max, 48 GB, shared with other sessions (load average about 5). Medians of 7 requests per table (5
for wasmtime). Times are the client's own work: the HTTP round trip is not included. The server answered each request
in 1–3 ms.

The three tables: 2,048 × 2,048 (the smallest shape), 8,192 × 4,096, and 32,768 × 2,048 (the row cap,
`MAX_ROWS`: the longest request).

### Query build (key generation + query for one row; ms)

| Table | Native macOS | iOS simulator | Android emulator | Browser wasm | Node wasm | wasmtime JIT | wasmtime Pulley |
|---|---|---|---|---|---|---|---|
| 2048 × 2048 | 5.71 | 4.51 | 6.20 | 7.3 | 7.40 | 9.99 | 229.75 |
| 8192 × 4096 | 7.47 | 7.73 | 9.33 | 12.1 | 12.38 | 17.34 | 401.26 |
| 32768 × 2048 | 18.87 | 19.09 | 26.09 | 30.3 | 30.67 | 43.44 | 1,045.16 |

### Answer decode (ms)

| Table | Native macOS | iOS simulator | Android emulator | Browser wasm | Node wasm | wasmtime JIT | wasmtime Pulley |
|---|---|---|---|---|---|---|---|
| 2048 × 2048 | 0.03 | 0.04 | 0.76 | ≤ 0.1 | 0.06 | 0.02 | 0.57 |
| 8192 × 4096 | 0.04 | 0.07 | 0.91 | ≤ 0.1 | 0.06 | 0.04 | 1.10 |
| 32768 × 2048 | 0.02 | 0.04 | 1.35 | ≤ 0.1 | 0.03 | 0.02 | 0.58 |

The browser's `performance.now()` is clamped to 0.1 ms, so its decode shows 0.1. On Android the decode time is mostly
the Kotlin side: UniFFI's Kotlin bindings go through JNA and copy each `ByteArray` in and out (answer and row), and
ART had not warmed that path after 7 calls.

### Masks load (expand the setup, load and transform the masks, once per table; ms)

| Table | Native macOS | iOS simulator | Android emulator | Browser wasm | Node wasm | wasmtime JIT | wasmtime Pulley |
|---|---|---|---|---|---|---|---|
| 2048 × 2048 | 2.04 | 1.46 | 20.99 (first JNA load) | 7.1 | 5.72 | 2.55 | 48.07 |
| 8192 × 4096 | 1.49 | 1.49 | 2.95 | 2.7 | 2.79 | 3.19 | 64.17 |
| 32768 × 2048 | 1.44 | 1.48 | 4.82 | 2.5 | 2.60 | 3.21 | 63.26 |

The first wasm load includes the warm-up of the engine. Wasm instantiation took 0.45 ms (Node) and 1.5 ms (browser).
Wasmtime's compile of the module took 101–112 ms, in both modes; an app would precompile it.

### Sizes (bytes, the same on every platform)

| Table | Masks (once per table) | Request (header 36 + key 27,648 + query 49·rows/8) | Answer | Decoded row |
|---|---|---|---|---|
| 2048 × 2048 | 14,884 | 40,228 | 5,700 | 4,096 |
| 8192 × 4096 | 29,732 | 77,860 | 11,332 | 8,192 |
| 32768 × 2048 | 14,884 | 228,388 | 5,700 | 4,096 |

The client key (two key digits × 2,048 coefficients × 54 bits = 27,648 bytes) is fresh in every request; there is no
long-lived client key to store.

### Binary size

| Artefact | Bytes |
|---|---|
| `pss-ipir.wasm` (C-ABI, wasm profile) | 157,625. **Bit-identical to the proof of concept's** committed file: sha256 `826610cd…49e6` |
| iOS arm64 `libps_client.dylib` (mobile profile: full LTO, stripped, UniFFI scaffolding included) | 503,444 |
| iOS simulator arm64 dylib | 490,944 |
| Static libraries (`.a`; carry LTO objects, not what an app ships) | iOS 23.2 MB each; Android 8.2 MB each; XCFramework (2 slices) 44 MB |
| Android `libps_client.so` (mobile profile, cargo-ndk, NDK r27c, API 26) | arm64-v8a 566,840; x86_64 619,800 |
| Android test APK (both ABIs, JNA with its own native libraries, test code) | 4,050,552 |
| Embedded runtime: the host runner with wasmtime 36 (Cranelift + Pulley), before the module | 7,501,744 |
| Generated bindings | Swift 949 lines (+ C header and modulemap), Kotlin 1,870 lines |

### Memory

| Platform | Measure | 2048 × 2048 | 8192 × 4096 | 32768 × 2048 |
|---|---|---|---|---|
| Native macOS | peak RSS of the whole process (cumulative) | 2.6 MB | 5.0 MB | 10.1 MB |
| iOS simulator | `phys_footprint` of the test process; 32.3 MB before the test (XCTest runner) | 38.0 MB | 40.3 MB | 44.0 MB (peak) |
| Browser wasm | wasm linear memory (only grows, so it is the peak) | 2.2 MB | 2.4 MB | 3.5 MB |
| Browser | JS heap (`performance.memory`) | 1.3 MB | 2.2 MB | 4.0 MB |
| Node wasm | wasm linear memory / peak RSS of Node | 2.2 / 109 MB | 2.4 / 113 MB | 3.5 / 122 MB |
| wasmtime | wasm linear memory | 2.2 MB | 2.9 MB | 4.6 MB |
| Android emulator | native heap allocated, whole test process (`Debug.getNativeHeapAllocatedSize`) | 7.0 MB | 8.4 MB | 7.8 MB |

On iOS the increase over the test's start is at most 11.7 MB, and that includes URLSession and the response buffers.
The client itself holds a few MB.

### Caveats

- **The iOS simulator on Apple silicon runs the arm64 code natively on the M4 Max**, so its times equal the Mac's. A
  real iPhone, especially an older one, will be slower. No device was attached, so that was not measured.
- **The Android emulator is an arm64 guest under the macOS hypervisor on the same M4 Max** (4 cores, 4 GB): close
  to native speed, not a phone's. No device was attached.
- The machine was shared with the main 00065 work; builds ran with `nice -n 10` and `-j 4`.
- Small samples (7 or 5 requests): enough to compare options, not a benchmark.

## The embedded-runtime alternative (option B), measured on the host

The same `pss-ipir.wasm`, run by wasmtime 36 embedded in a Rust host (`wasm-host/`):

- **Cranelift (JIT)**: correct, query about 1.7–2.3× native. Allowed on Android. **Not allowed on iOS**: an App
  Store app may not map writable memory as executable, so there is no JIT on the phone.
- **Pulley (wasmtime's interpreter, the way to run wasm in an iOS app)**: correct, but query **40–55× native**: 230
  ms for the smallest table, **1.05 s at 32,768 rows**. Masks load 48–64 ms, decode 0.6–1.1 ms. The runtime also adds
  several MB to the app (the host runner is 7.5 MB with both backends; a runtime-only Pulley build would be smaller,
  not measured).
- Not tried: JavaScriptCore's WebAssembly from a `JSContext` on iOS (the system JIT is not available to a
  third-party `JSContext`; a hidden `WKWebView` would run it at browser speed, at the cost of a web view and async
  messaging; not measured).

## Recommendation for question 6

**A Rust crate with UniFFI bindings (option A)**, sharing `pss-ipir-core` with the Web's C-ABI wasm:

1. One implementation of the lattice code. The Web wasm and the mobile libraries are thin shells over the same
   crate: 263 and 98 lines. The second build is three cargo targets and a bindgen call (`scripts/build-ios.sh`), not
   a second implementation. On iOS it worked on the first run, with native speed (5–19 ms per query) and a 0.5 MB
   library; on Android too (6–26 ms per query, 0.57 MB `.so`), after one fix: UniFFI's Kotlin output cannot have an
   error field named `message` (it clashes with `Throwable.message`), so the field is `reason`.
2. Option B runs the one artefact everywhere, but on iOS only through an interpreter: 40–55× slower (a second per
   query at the row cap) plus a runtime of several MB. On Android it would run at JIT speed, but then the iOS and
   Android paths differ anyway.
3. Option C (each platform implements it from the documents) means three implementations of the NTT, the key
   switching and the packing to keep bit-exact. That is a test of the documents, not a way to ship. The documents can
   still be checked by an external client against the same server and the `/row` check used here.

What option A leaves to do, if the owner takes it:

- Packaging: an XCFramework as a SwiftPM `binaryTarget(url:checksum:)`, zipped, since the static slices are 44 MB
  unzipped. An AAR with `jniLibs` and the Kotlin bindings, which depend on JNA.
- Device runs on a real iPhone and a real Android phone, for the timings.
- On Android, look at the JNA copy cost if decode time matters (about 1 ms per call here).
- Keep the wasm reproducible as now. The rebuilt wasm here is bit-identical to the proof of concept's even with
  `ps-client` in the same workspace and lock file.

## Build steps

Toolchain: `rust-toolchain.toml` pins 1.92.0 and the targets `wasm32-unknown-unknown`, `aarch64-apple-ios`,
`aarch64-apple-ios-sim`, `aarch64-linux-android`, `x86_64-linux-android`.

```sh
# Server (builds the three tables, ~1 s each) and the native baseline
cargo build -j 4 --release -p ps-server -p ps-client --features ps-client/bench
target/release/ps-server --port 8787 --web web --reports results/reports.jsonl \
  --table 2048x2048 --table 8192x4096 --table 32768x2048 &
target/release/ps-native-bench http://127.0.0.1:8787 7

# Web: the C-ABI wasm, exactly as the proof of concept builds it, then Node and the browser page
scripts/build-web.sh                      # prints the built and the reference sha256
node web/node-run.mjs http://127.0.0.1:8787
open http://localhost:8787/               # the page runs the round trip; its title becomes PASS or FAIL

# iOS: static libraries for device + simulator, Swift bindings, XCFramework, then the XCTest on a simulator
scripts/build-ios.sh
cd ios && xcodebuild test -scheme PsClient -destination 'platform=iOS Simulator,name=iPhone 17'

# Android: JDK 17, Android command-line tools (Homebrew), then
#   sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0" "ndk;27.2.12479018" "emulator" \
#     "system-images;android-35;google_apis;arm64-v8a"
#   cargo install cargo-ndk; avdmanager create avd -n ps-api35 -k "system-images;android-35;google_apis;arm64-v8a"
#   emulator -avd ps-api35 -no-window -no-audio -no-snapshot &
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools ANDROID_NDK_HOME=$ANDROID_HOME/ndk/27.2.12479018
export JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home
scripts/build-android.sh                  # .so for arm64-v8a and x86_64 into jniLibs, Kotlin bindings into src/main/kotlin
cd android && ./gradlew connectedDebugAndroidTest

# Embedded runtime (option B) on the host
cargo build -j 4 --release -p ps-wasm-host
target/release/ps-wasm-host web/pss-ipir.wasm cranelift http://127.0.0.1:8787 5
target/release/ps-wasm-host web/pss-ipir.wasm pulley    http://127.0.0.1:8787 5
```

Every report the clients posted is in [`platform-reports-2026-11-25.jsonl`](platform-reports-2026-11-25.jsonl).

## Layout

| Path | What |
|---|---|
| `vendor/ipir-sp/` | upstream crates at `791b528`, unchanged (`vendor/ORIGIN.md`) |
| `core/`, `wasm/` | the proof of concept's `pss-ipir-core` and C-ABI `pss-ipir-wasm`, unchanged (`diff -r` clean) |
| `reference/` | the proof of concept's `pss-ipir.wasm` and its sha256 |
| `client/` | `ps-client`: UniFFI layer (`PsClient`, `PsRequest`), `uniffi-bindgen` and `ps-native-bench` binaries |
| `server/` | `ps-server`: tables, answers, expected rows, reports, static files |
| `web/` | `ps-wasm.mjs` (C-ABI glue + round trip), `index.html`, `node-run.mjs` |
| `ios/` | Swift package: XCFramework binary target, generated bindings, XCTest round trip |
| `android/` | Gradle library project (AGP 8.7.3, Kotlin 2.0.21, wrapper Gradle 8.10.2) and its instrumentation test |
| `wasm-host/` | wasmtime host runner (Cranelift / Pulley) |
