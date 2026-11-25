# universal-gpu-reinspire-client

The client side of IPIR+SP (the ReInSpiring private information retrieval of `valargroup/ipir-sp`): load a table's
published masks, build the query for one row, and decode the server's answer. It is written once in Rust and built
for every platform:

| Platform | Shell | Output (`dist/`) | Consumer |
|---|---|---|---|
| Web (browser, Node) | `wasm/`: C-ABI exports, one host import for randomness, no wasm-bindgen | `web/pss-ipir.wasm` | [`umbra-web-client`](https://github.com/midnight-experiments/umbra-web-client) |
| iOS | `client/`: UniFFI bindings for Swift | `ios/ps_clientFFI.xcframework`, `ios/ps_client.swift` | [`umbra-ios-client`](https://github.com/midnight-experiments/umbra-ios-client) |
| Android | `client/`: UniFFI bindings for Kotlin (JNA) | `android/jniLibs/<abi>/libps_client.so`, `android/kotlin/…/ps_client.kt` | [`umbra-android-client`](https://github.com/midnight-experiments/umbra-android-client) |

Both shells are thin: `wasm/src/lib.rs` and `client/src/lib.rs` call `core/` (`pss-ipir-core`), which wraps the
upstream crates in `vendor/ipir-sp/` (at `791b528`, unchanged; see `vendor/ORIGIN.md`). `core/` and `wasm/` come
unchanged from the private shielded sync proof of concept (`poc-dust-sync`, `examples/private-shielded-sync/ipir/`).
The wasm built here is bit-identical to that proof of concept's (`reference/pss-ipir.wasm.sha256`).

The profile is fixed: ring 2,048, q = 2^54, 16-bit cells, tables of `rows × cols` cells (multiples of 2,048, at most
32,768 rows). One request reads one whole row. Each request carries a fresh secret and key from the platform's
cryptographic source.

## The API the bindings expose (`client/src/lib.rs`)

```text
PsClient(rows, cols, seed: 32 bytes, snapshot: 32 bytes, masks)    expand the setup, load the masks
PsClient.setupId() -> 32 bytes
PsClient.request(row) -> PsRequest                                  fresh secret; PsRequest.bytes() is sent
PsClient.decode(request, answer) -> bytes                           the row, u16 little-endian (2 × cols bytes)
requestBytes(rows), responseBytes(cols), masksBytes(cols)
errors: PsError.Failed(reason)
```

## Build

Rust 1.92.0 with the targets in `rust-toolchain.toml` (rustup installs them). Builds use `nice -n 10` and `-j 4`; set
`JOBS` to change the job count.

```sh
scripts/test.sh            # cargo fmt --check, the round-trip tests (server table in process), the wasm digest check
scripts/build-web.sh       # dist/web/pss-ipir.wasm, checked against reference/pss-ipir.wasm.sha256
scripts/build-ios.sh       # dist/ios/ (needs Xcode)
scripts/build-android.sh   # dist/android/ (needs cargo-ndk and ANDROID_NDK_HOME; NDK r27c used)
scripts/build-server.sh    # target/release/ps-server, which the platform round trips answer with
```

## The test server (`server/`)

`ps-server` builds tables of random cells (fixed seeds) with the native server code and answers over plain HTTP:

```text
ps-server [--port 8787] [--web DIR] [--reports FILE] [--table ROWSxCOLS]...
GET /tables, GET /t/{ROWSxCOLS}/masks, GET /t/{ROWSxCOLS}/row/{n} (the expected row), POST /t/{ROWSxCOLS}/answer,
POST /report (one JSON line, appended to the reports file), GET /{file} (from --web)
```

It is a test harness only: no TLS, one connection at a time. The platform repositories start it, run their round
trip against it, and check that every decoded row equals `/row/{n}` byte for byte.

## Also here

- `ps-native-bench` (`cargo build --release -p ps-client --features bench`): the same round trip on the host, natively.
- `ps-wasm-host` (`cargo build --release -p ps-wasm-host`): the C-ABI wasm run by wasmtime 36, with Cranelift (JIT)
  or Pulley (interpreter, as an iOS app would have to). It was measured at 40–55× native for Pulley, which is why the
  mobile platforms use UniFFI rather than an embedded wasm runtime.

<!-- common: start (the same section in all four repositories) -->
## The four repositories

| Repository | What it holds |
|---|---|
| [universal-gpu-reinspire-client](https://github.com/midnight-experiments/universal-gpu-reinspire-client) | The Rust code: the shared client over upstream `ipir-sp`, the C-ABI wasm for the Web, the UniFFI crate for Swift and Kotlin, and the test server. It builds `dist/` for the three below. |
| [umbra-web-client](https://github.com/midnight-experiments/umbra-web-client) | Web: the wasm in the browser and in Node |
| [umbra-ios-client](https://github.com/midnight-experiments/umbra-ios-client) | iOS: Swift package over the XCFramework, XCTest on the simulator |
| [umbra-android-client](https://github.com/midnight-experiments/umbra-android-client) | Android: Gradle library over `libps_client.so`, instrumentation test on the emulator |

The platform repositories expect `universal-gpu-reinspire-client` to be cloned next to them (or at `RUST_CLIENT`).
Each one's `scripts/test.sh` builds what it needs there, starts the test server and runs the round trip.

## Results (2026-11-25)

Every platform ran the same round trip against the same native server. For each of three tables (2,048 × 2,048,
8,192 × 4,096, and 32,768 × 2,048, the row cap), the client loaded the masks and made 7 requests (5 for wasmtime). The
server answered each one, the client decoded it, and the decoded row equalled the table's row byte for byte on every
platform.

| Platform | Code | Round trip | Query build, ms (2048² / 8192×4096 / 32768×2048) | Decode, ms | Masks load, ms | Client binary | Memory |
|---|---|---|---|---|---|---|---|
| iOS simulator (iPhone 17, iOS 26.3) | UniFFI Swift | 3/3 match | 4.5 / 7.7 / 19.1 | 0.04–0.07 | 1.5 | 0.50 MB (arm64 dylib) | +5.7 to +11.7 MB footprint |
| Android emulator (API 35, arm64-v8a) | UniFFI Kotlin + JNA | 3/3 match | 6.2 / 9.3 / 26.1 | 0.76–1.35 | 2.9–21.0 ¹ | 0.57 MB (arm64 `.so`) | 7.0–8.4 MB native heap ² |
| Browser (Chromium) | C-ABI wasm | 3/3 match | 7.3 / 12.1 / 30.3 | ≤ 0.1 ³ | 2.5–7.1 | 157,625 B (wasm) | 2.2–3.5 MB wasm memory |
| Node 24.9 | C-ABI wasm | 3/3 match | 7.4 / 12.4 / 30.7 | 0.03–0.06 | 2.6–5.7 | same wasm | 2.2–3.5 MB wasm memory |
| macOS, native Rust (baseline) | Rust | 3/3 match | 5.7 / 7.5 / 18.9 | 0.02–0.04 | 1.4–2.0 | — | 2.6–10.1 MB peak RSS ² |
| wasmtime 36, Cranelift JIT (on macOS) | same wasm | 3/3 match | 10.0 / 17.3 / 43.4 | 0.02–0.04 | 2.6–3.2 | wasm + 7.5 MB runtime | 2.2–4.6 MB wasm memory |
| wasmtime 36, Pulley interpreter (on macOS; what iOS would need, no JIT) | same wasm | 3/3 match | 230 / 401 / 1,045 | 0.57–1.10 | 48–64 | wasm + 7.5 MB runtime | 2.2–4.6 MB wasm memory |

¹ The first load includes loading the library through JNA. ² The whole process. ³ The browser clamps
`performance.now()` to 0.1 ms.

The sizes on the wire are the same on every platform:

| Table | Masks (once per table) | Request (fresh key in each) | Answer | Decoded row |
|---|---|---|---|---|
| 2,048 × 2,048 | 14,884 B | 40,228 B | 5,700 B | 4,096 B |
| 8,192 × 4,096 | 29,732 B | 77,860 B | 11,332 B | 8,192 B |
| 32,768 × 2,048 | 14,884 B | 228,388 B | 5,700 B | 4,096 B |

How it was run:

- One Apple M4 Max (48 GB), shared with other work. Times are medians of the client's own work, without the
  network. The server answered each request in 1–3 ms.
- The iOS simulator and the Android emulator (an arm64 guest under the macOS hypervisor) run at close to the Mac's
  speed, not a phone's. No real device was measured.
- The wasm is bit-identical to the private shielded sync proof of concept's: sha256 `826610cd…49e6`.

**Conclusion.** UniFFI for iOS and Android and the C-ABI wasm for the Web, all over one Rust crate. Both bindings ran
at native speed from the same source as the wasm. Running the wasm in an embedded runtime on iOS would mean an
interpreter (no JIT is allowed there), 40–55× slower: a second per query at the row cap.

Every report, the timings of each run and the build steps are in
[`docs/platform-results-2026-11-25.md`](https://github.com/midnight-experiments/universal-gpu-reinspire-client/blob/main/docs/platform-results-2026-11-25.md).
<!-- common: end -->

## Licence

The upstream crates are `MIT OR Apache-2.0` (`vendor/LICENSE-MIT`, `vendor/LICENSE-APACHE`). The rest is Apache-2.0,
as each crate's `Cargo.toml` declares.
