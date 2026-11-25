# universal-gpu-reinspire-client

The client side of IPIR+SP (the ReInSpiring private information retrieval of `valargroup/ipir-sp`): load a table's
published masks, build the query for one row, and decode the server's answer. It is written once in Rust and built
for every platform:

| Platform | Shell | Output (`dist/`) | Consumer |
|---|---|---|---|
| Web (browser, Node) | `wasm/`: C-ABI exports, one host import for randomness, no wasm-bindgen | `web/pss-ipir.wasm` | `umbra-web-client` |
| iOS | `client/`: UniFFI bindings for Swift | `ios/ps_clientFFI.xcframework`, `ios/ps_client.swift` | `umbra-ios-client` |
| Android | `client/`: UniFFI bindings for Kotlin (JNA) | `android/jniLibs/<abi>/libps_client.so`, `android/kotlin/…/ps_client.kt` | `umbra-android-client` |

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

The measurements and the platform comparison that led to this layout are in the experiment repository
`ps-client-platforms` (`RESULTS.md`).

## Licence

The upstream crates are `MIT OR Apache-2.0` (`vendor/LICENSE-MIT`, `vendor/LICENSE-APACHE`). The rest is Apache-2.0,
as each crate's `Cargo.toml` declares.
