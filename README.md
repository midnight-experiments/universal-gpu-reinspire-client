# universal-gpu-reinspire-client

The wallet's side of UmbraDB's private sync, written once in Rust and built for every platform:

- **The IPIR+SP client** (the ReInSpiring private information retrieval of `valargroup/ipir-sp`, profile
  `ipir-sp-1`): load a table's published masks, build the request for one row, and decode the server's answer.
- **The scan**: the test of every entry of the public commitments file against the wallet's key, on the CPU (the
  ledger's own Rust as WebAssembly) and on the GPU (WebGPU). See [`scan/`](scan/README.md).
- **For iOS, one static library** ([`mobile/`](mobile/)) with the IPIR+SP client, the wallet's keys, the scan built
  natively, the ledger's functions the sync needs and the unproved transaction of a shielded transfer
  (`midnight-ledger-v9` 1.0.2), so that the iOS wallet's own logic can be Swift.

| Platform | Shell | Output (`dist/`) | Consumer |
|---|---|---|---|
| Web (browser, Node) | `wasm/`: C-ABI exports, one host import for randomness, no wasm-bindgen | `web/ipir-sp-client.wasm` | [`umbra-web-client`](https://github.com/midnight-experiments/umbra-web-client) |
| Web, the scan | `scan/`: the kernel's WebAssembly, its wrapper and the WebGPU scan | `web/pss-kernel.wasm`, `web/scan/web/`, `web/scan/webgpu/` | [`umbra-web-client`](https://github.com/midnight-experiments/umbra-web-client) |
| iOS (and macOS, for command-line tools and `swift test`) | `mobile/`: UniFFI bindings for Swift over the PIR client, the keys, the scan, the ledger's functions and the transfer | `ios/ps_clientFFI.xcframework` (iPhone, simulator, Mac), `ios/ps_client.swift` | [`umbra-ios-client`](https://github.com/midnight-experiments/umbra-ios-client) |
| Android | `mobile/`, the same library as iOS's, with the feature `prover`: UniFFI bindings for Kotlin (JNA) | `android/jniLibs/<abi>/libps_client.so` (arm64-v8a, x86_64), `android/kotlin/uniffi/ps_client/ps_client.kt`, `android/host/darwin-aarch64/libps_client.dylib` (for tests on the JVM), `android/rust-commit.txt` | [`umbra-android-client`](https://github.com/midnight-experiments/umbra-android-client) |

The PIR shells are thin: `wasm/src/lib.rs` and `uniffi/src/pir.rs` call `client/` (`ipir-sp-client`), which wraps the
upstream crates in `vendor/ipir-sp/` (at `791b528`, with the patches of `patches/`). `client/`, `wasm/`, `patches/`
and `vendor/` are UmbraDB's own, unchanged, and the WebAssembly built here has the bytes of UmbraDB's
(`reference/ipir-sp-client.wasm.sha256`). [`ORIGIN.md`](ORIGIN.md) says where each file comes from.

`mobile/` is a workspace of its own, as `scan/` is: the ledger's crates need Rust 1.95 or later, and it builds with
1.98.1 (`mobile/rust-toolchain.toml`), while the root workspace keeps 1.92.0 and the `Cargo.lock` on which the
WebAssembly's bytes depend. It includes `uniffi/src/pir.rs` as it is, and its library keeps the name `ps_client`, so the
Swift module is still `ps_clientFFI` and the bindings `ps_client.swift`.

## The profile `ipir-sp-1`

- Ring 2,048, q = 2^54, 16-bit cells. A table is `rows × cols` cells, both multiples of 2,048, at most 32,768 rows and
  2^30 cells. One request reads one whole row.
- **A table's setup depends on its rows alone** (zero seed and snapshot, no column count), so the request for a row
  has the same bytes whatever the table's width. Decoding needs the width.
- Each request carries a fresh secret and key from the platform's cryptographic source.
- An answer is decoded only when it names the table's setup and carries the SHA-256 of the request it answers.
  Nothing authenticates its body: the caller checks the decoded cells against something it trusts.
- The wire formats and the WebAssembly's interface are in [`docs/ipir-sp/`](docs/ipir-sp/): `request-and-answer.md`,
  `setup-identifier.md`, `wasm-client.md`.

**Changed from the first version of this repository** (the proof of concept's `pss-ipir-core`): a setup took a seed
and a snapshot digest and depended on the column count; the WebAssembly was `pss-ipir.wasm` and gave out pointers,
where `ipir-sp-client.wasm` gives opaque handles and checks every draw of randomness. Both platform shells call the
constructor below.

## The API the bindings expose

The Swift names, as UniFFI writes them. Bytes are `Data`; a field element (a Dust public key, a Dust nonce, commitment
or nullifier, a tree node) is its 32 bytes little-endian, as the web wallet's `bigIntToLe(x, 32)`; a value that can
pass 2^64 (a coin's value, a Dust value, a fee, a Night value) is a decimal `String`; a time is seconds since 1970 as
`UInt64`. Every refusal is `PsError.Failed(reason)`, and no reason holds a secret. Android's Kotlin bindings are
generated from the same library: `ByteArray` for `Data`, `UInt`/`ULong` for the unsigned integers, and
`PsException.Failed(reason)` for the refusal.

**The PIR client** (`uniffi/src/pir.rs`; iOS and Android)

```text
PsClient(rows:cols:masks:)                                   expand the setup, load the masks
PsClient.setupId() -> 32 bytes
PsClient.request(row:) -> PsRequest                          fresh secret; PsRequest.bytes() is sent
PsClient.decode(request:answer:) -> bytes                    the row, u16 little-endian (2 × cols bytes)
requestBytes(rows:), responseBytes(cols:), masksBytes(cols:)
```

**The keys** (`mobile/src/keys.rs`), derived as the web wallet's `src/keys.ts` derives them: BIP-39 (no passphrase),
BIP-32 at `m/44'/2400'/0'/role/0` (role 3 Zswap, 2 Dust, 0 Night), the ledger's `ZswapSecretKeys.fromSeed` and
`DustSecretKey.fromSeed`. The secret keys stay in the `WalletKeys` object and are zeroed when it is released; the
functions that need one take the object. One secret is given out: `gpuScanSecret()`, the encryption secret key's
scalar, which a scan on the GPU needs and this library cannot run (the iOS app's Metal scan). It finds and reads the
wallet's shielded coins; it cannot spend them (that takes the coin secret key) and gives nothing of the Dust or
unshielded keys. The caller keeps it for one scan and zeroes its copy; the copy the bindings make is not zeroed when
they free it.

```text
WalletKeys.fromSecret(secret:)          a mnemonic, or 64 hex digits (with or without 0x) read as a Zswap seed
WalletKeys.fromMnemonic(mnemonic:)      12 to 24 words, trimmed, lower-cased, joined by single spaces; else refused
WalletKeys.fromZswapSeed(seed:)         32 bytes: shielded only (no Dust key, no unshielded address)
.coinPublicKey(), .encryptionPublicKey() -> 32 bytes
.dustPublicKey() -> 32 bytes?, .unshieldedAddress() -> 32 bytes?, .hasDust() -> Bool
.walletId() -> String                   first 24 hex digits of SHA-256("<coin pk>/<encryption pk>/<Dust pk in hex>")
.addresses(network:) -> WalletAddresses { shielded, unshielded?, dust? }   bech32m, mn_<kind>[_<network>]
.gpuScanSecret() -> 32 bytes            the encryption secret key's scalar, for a scan on the GPU (below)
newMnemonic() -> String                 24 words from the system's random source
mnemonicIsValid(mnemonic:) -> Bool
```

**The scan** (`mobile/src/scan.rs`, the scan kernel built natively; the same results as `scan/web/kernel.ts`)

```text
scanEntryBytes() -> 36
scan(entries:keys:) -> [UInt32]         positions of the 36-byte entries that pass the ownership test (one thread)
pads(point:keys:) -> 192 bytes?         the six pads Poseidon(k, i) of a ciphertext's point; nil if the ledger refuses it
```

**The ledger's functions** (`mobile/src/ledger.rs`, `midnight-ledger-v9` 1.0.2, the release of the prover's
`@midnightntwrk/ledger-v9` 1.0.2; each is the package's function of the same name. The web wallet's package, 1.0.1,
differs from it only in how contract calls are partitioned, which none of these functions reaches)

```text
coinCommitment(coin:coinPublicKey:) -> 32 bytes          ShieldedCoin { nonce, tokenType, value }; the kernel's commitment
coinNullifier(coin:keys:) -> 32 bytes
dustFirstNonce(backingNight:owner:) -> 32 bytes
dustCommitment(output:) -> 32 bytes                      QualifiedDustOutput { initialValue, owner, nonce, seq, ctime,
dustNullifier(output:keys:) -> 32 bytes                                        backingNight, mtIndex }
successorDustUtxo(output:now:subtractFee:newCommitmentIndex:generationInfo:keys:dustParameters:) -> QualifiedDustOutput
updatedValue(ctime:initialValue:generationInfo:now:dustParameters:) -> String
                                         DustGenerationInfo { value, owner, nonce, dtime? }  (dtime nil: unspent)
                                         DustParameters { nightDustRatio, generationDecayRate, dustGracePeriodSeconds }
treeLeaf(value:) -> 32 bytes             the leaf of a stored value in the Zswap, Dust commitment or generation tree
treeNode(left:right:) -> 32 bytes        the node above two nodes (Poseidon of two elements, the kernel's hash2)
dustGenerationValue(generationInfo:) -> 32 bytes   what a generation tree's position stores (UmbraDB's generationValue)
```

`mobile/tests/` checks them against UmbraDB's client vectors (`mobile/tests/vectors/`, copied from UmbraDB `a7bcd41e`
by `scripts/vendor-umbradb-vectors.sh`) and against the web wallet's values for fixed test secrets
(`mobile/tests/web-wallet-reference.json`). The library exports none of the scan kernel's WebAssembly names (`scan`,
`alloc`, …): `scripts/build-ios.sh` fails if it does. `mobile/tests/node/cross-version.mjs` (Node; `npm ci
--ignore-scripts` there first) checks that the ledger package's two releases read each other's transactions and states
byte for byte: the web wallet's 1.0.1 and the prover's 1.0.2, the release this library is on.

**The transfer** (`mobile/src/transfer.rs`): the unproved transaction of a shielded transfer with its fee paid by a Dust
coin, as the web wallet's `draftTransfer` (`src/send/` of `umbra-web-client`) builds it up to the point where it is
proved, calling the same ledger functions in the same order.

```text
draftTransfer(keys:shielded:dust:networkId:request:ledgerParameters:now:) -> TransferDraft
  shielded   ShieldedSpend { coins: [SpendableCoin { coin: ShieldedCoin, position, siblings: [32 × 32 bytes] }],
                             root: 32 bytes, height }        the coins to spend, in order, and the sync's Zswap root
  dust       DustFee { coin: QualifiedDustOutput, generationInfo, generationIndex, commitmentSiblings,
                       generationSiblings, commitmentRoot, generationRoot, height, blockTime, parameters }
                                                             the Dust coin that pays, its two paths and the sync's roots
  request    TransferRequest { tokenType: 32 bytes, amount: String, to: String }   to: a shielded address (bech32m)
  ledgerParameters                                           the ledger parameters in force, serialized
  now                                                        seconds since 1970; the intent is valid for 30 minutes
  -> TransferDraft { transaction: bytes, review: TransferReview }
     TransferReview { tokenType, amount, to, inputs: [TransferInput { position, value, nullifier }],
                      paymentCommitment, change?, changeCommitment?, rootHeight, root, fee, feeRounds, feeChain,
                      dustHeight, dustTime, goodUntil, ttl }
```

- **What it takes is public**: the coins and their Merkle paths (32 siblings each, 32 bytes little-endian, from the
  leaf's level up), the roots, the Dust coin and its paths, the recipient's address, the amount, the parameters and the
  time. Each path must lead to its root, or the transfer is refused; so must a coin of another token type, an amount
  not between 1 and the coins' total, an address of another network, Dust paths with less than a minute left of the
  grace period, and a wallet without a Dust key. Choosing the coins and the Dust coin is the caller's (the web wallet's
  `chooseCoins` and `feeChains`); integers that can pass 2^64 are decimal strings, as elsewhere.
- **What stays secret**: the coin secret key and the Dust secret key stay in `WalletKeys`. **The unproved
  transaction's bytes are a secret too**: its proofs' inputs hold both secret keys, which the prover needs. They go to
  the prover and nowhere else: never to a log, a file, a screenshot, or a server other than the wallet owner's prover.
  The review holds public values only (what a block explorer shows once the transfer is on chain, and the change).
- **Randomness**: the binding draws from the system's random source. The `check` feature's `StreamRng` gives a fixed
  stream instead, which the tests use; it is not in the iOS build.

`mobile/tests/transfer.rs` checks the binding against the web wallet: `mobile/tests/transfer/reference.json` holds a
synthetic chain's public data for a made-up wallet and three transfers the web wallet made from it, each with the seed
of the randomness its ledger drew, and `state.bin` the synthetic ledger state. With the same stream, the library's
transaction equals the web wallet's byte for byte; with the system's randomness, every figure that does not depend on
it is equal; both read back in the ledger crate and are well formed against the state; and what the web wallet refuses
is refused. `mobile/tests/node/transfer-reference.mts` makes the reference from the web wallet's own functions in Node,
compares the `transfer-check` binary with it, reads the library's transactions with `@midnightntwrk/ledger-v9` 1.0.2,
and with `--prove` has a local proof server prove them and a native ledger verifier accept them (its header says how to
run it). Its transactions come from made-up keys only.

**The prover** (`mobile/src/prove.rs`, feature `prover`, not in the default build): the ledger's own prover, the code
the proof server runs, called natively.

```text
provingMaterialFiles() -> [ExpectedMaterialFile { name, sha256, size, what }]
                                                          the 12 files a shielded transfer with its Dust fee needs
                                                          (29,947,618 bytes), for an app to download and check
ProvingMaterial(files: [MaterialFile { name, bytes }])   the data provider's files under their names
                                                          (zswap/10/spend.prover, …, bls_midnight_2p15), each checked
                                                          against the SHA-256 the ledger expects
prove(unproven:material:threads:) -> Data                 the proved, bound transaction; blocks until it is made
transactionHash(proved:) -> String                        (any build) the proved transaction's hash, as the ledger
                                                          package's transactionHash(), which the web wallet marks a
                                                          transfer's spent coins with
```

- `unproven` is an unproved transaction's bytes (`draftTransfer`'s, or the package's `UnprovenTransaction`); the result
  is what `tx.prove(…).bind().serialize()` gives. A Zswap transfer needs the Zswap spend and output files and
  `bls_midnight_2p14` and `2p15` (26.2 MB), a Dust spend the Dust files and `bls_midnight_2p13` (3.8 MB).
- `threads` sizes both pools the prover runs on: `rayon`'s, and the one `blst` keeps for its multi-scalar
  multiplications, which `mobile/vendor/threadpool` (`threadpool` 1.8.1 with `set_default_pool_threads` added; its
  `ORIGIN.md`) makes settable. That pool is one for the whole process.
- **The bytes handed in are zeroed**: `prove` takes them as `SecretBytes` (`Vec<u8>`'s wire form and type metadata, so
  Swift passes a `Data`), whose UniFFI buffer is zeroed as soon as they are read and whose copy is zeroed once the
  ledger has read the transaction, before the proofs start. The copy the generated Swift writes before the call and
  the ledger's own structures are freed without being zeroed.
- The files of `provingMaterialFiles` are named from the ledger's own lists (`ZSWAP_EXPECTED_FILES`,
  `DUST_EXPECTED_FILES`), so their generation is the ledger's; the sizes are those the data provider
  (`https://srs.midnight.network/`) served on 2026-12-01. The Zswap signing circuit's files are not among them: a
  shielded transfer makes no Zswap signature.
- It adds no crate: the prover's crates are in the build already through the ledger's proof verification.
- `prove-bench` (feature `bench`) measures it: `cargo build --profile mobile --features bench --bin prove-bench`, then
  `prove-bench --material <folder> --transaction <file> --threads <n> [--repeat 2] [--out <folder>]` prints one JSON
  line a proof (time, CPU time, peak footprint, load). `FEATURES=prover scripts/build-ios.sh` builds the XCFramework
  with it; `DIST` names another output folder.
- `mobile/tests/prove.rs` reads two synthetic unproved transactions (made-up keys) and checks the refusal without
  material; proving them with the material is measured and verified outside this repository.
  `mobile/tests/transaction_hash.rs` checks `transactionHash` on the same two transactions proved by `prove`
  (`tests/prove/*.proved.bin`, verified outside this repository) against the hashes the ledger package
  `@midnightntwrk/ledger-v9` 1.0.2 gives (`tests/prove/transaction-hashes.json`, written by
  `mobile/tests/node/transaction-hash.mjs`).

## Build

Rust 1.92.0 with the targets in `rust-toolchain.toml` (rustup installs them); the iOS library, Rust 1.98.1 with the
targets in `mobile/rust-toolchain.toml`. Builds use `nice -n 10` and `-j 4`; set `JOBS` to change the job count.

```sh
scripts/test.sh            # cargo fmt --check, the client's tests and vectors, the round trips, the wasm digest check,
                           # the iOS library's tests
scripts/build-web.sh       # dist/web/: ipir-sp-client.wasm (checked against reference/), the scan kernel and sources
scripts/build-ios.sh       # dist/ios/: the XCFramework (iPhone, simulator, Mac) and ps_client.swift (needs Xcode)
scripts/vendor-umbradb-vectors.sh <UmbraDB clone> <commit>   # mobile/tests/vectors/ from that commit
scripts/build-android.sh   # dist/android/: mobile/ for arm64-v8a and x86_64 with the prover, the Kotlin bindings,
                           # the host library (needs cargo-ndk and ANDROID_NDK_HOME; NDK r27c used; DIST: another
                           # folder under dist/)
scripts/build-server.sh    # target/release/ps-server, which the platform round trips answer with
scan/kernel/build.sh --check   # rebuilds the scan kernel in Docker and compares it with the committed one
```

## The test server (`server/`)

`ps-server` builds tables of random cells (fixed seeds) with upstream's server over the profile's setup, and answers
over plain HTTP:

```text
ps-server [--port 8787] [--listen 127.0.0.1] [--web DIR] [--reports FILE] [--table ROWSxCOLS]...
GET /tables, GET /t/{ROWSxCOLS}/masks, GET /t/{ROWSxCOLS}/row/{n} (the expected row), POST /t/{ROWSxCOLS}/answer,
POST /report (one JSON line, appended to the reports file), GET /{file} (from --web)
```

It is a test harness only: no TLS, one connection at a time. It listens on `127.0.0.1` unless `--listen` gives
another address (a phone on the network needs the machine's local address there). The platform repositories start it, run their round
trip against it, and check that every decoded row equals `/row/{n}` byte for byte. It is not UmbraDB's server, which
answers tables by capacity and height and is not in this repository.

## Also here

- `ps-native-bench` (`cargo build --release -p ps-client --features bench`): the same round trip on the host, natively.
- `ps-wasm-host` (`cargo build --release -p ps-wasm-host`): the C-ABI wasm run by wasmtime 36, with Cranelift (JIT)
  or Pulley (interpreter, as an iOS app would have to). It was measured at 40–55× native for Pulley, which is why the
  mobile platforms use UniFFI rather than an embedded wasm runtime.

The results below are of 2026-11-25, measured with the first version of the client (`pss-ipir.wasm`). They have not
been measured again with this one.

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

The upstream crates are `MIT OR Apache-2.0` (`vendor/LICENSE-MIT`, `vendor/LICENSE-APACHE`). The rest is Apache-2.0
(`LICENSE`), as each crate's `Cargo.toml` declares; `NOTICE` names what comes from UmbraDB, from upstream and from
the Midnight ledger's crates.
