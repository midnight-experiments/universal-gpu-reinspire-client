# Where the files come from

## The IPIR+SP client: UmbraDB, commit `ea2d629b`

The client of UmbraDB's private sync, from `native/ipir-sp/` of `midnightntwrk/umbradb` at commit `ea2d629b` (the
private-sync modules; Apache-2.0).

| Here | There | Changed |
|---|---|---|
| `client/` | `native/ipir-sp/client/` | Two lines: the folder its tests read their vectors from (`tests/common/mod.rs`, `tests/requests.rs`) |
| `wasm/` | `native/ipir-sp/wasm/`, without the committed WebAssembly | No |
| `reference/ipir-sp-client.wasm`, `.sha256` | `native/ipir-sp/wasm/ipir-sp-client.wasm`, `.sha256` | No |
| `patches/` | `native/ipir-sp/patches/` | No |
| `vendor/` | `native/ipir-sp/vendor/` (upstream's five crates with the patches applied; `vendor/ORIGIN.md`) | No |
| `test-vectors/ipir-sp-client/` | `test/private-sync/vectors/ipir-sp-client/` | No |
| `test-vectors/setup-identifier/identifiers.json` | `test/private-sync/vectors/setup-identifier/identifiers.json` | No |
| `docs/ipir-sp/` | `docs/private-sync/ipir-sp/`: `wasm-client.md`, `request-and-answer.md`, `setup-identifier.md` | No |
| `scripts/build-web.sh` | The WebAssembly build of `native/ipir-sp/build.sh` | Rewritten for this repository's layout |

- `client/`, `wasm/` and `vendor/` are at the same paths from the workspace's root as in UmbraDB, and
  `scripts/build-web.sh` remaps this folder to the name UmbraDB's build gives its own, so the WebAssembly built here
  has the bytes of UmbraDB's: `scripts/build-web.sh` fails when its SHA-256 is not the one in `reference/`.
- UmbraDB's server half (`native/ipir-sp/core/`, `node/`, `checks/`) is not here. The patches `0002` to `0005` change
  server code only; they are applied because `vendor/` is UmbraDB's copy as it is. The faster block compile of patch
  `0002` is a feature nothing here turns on.
- The comments and documents keep UmbraDB's paths (`native/ipir-sp/…`, `docs/private-sync/…`,
  `src/private-sync/…`), and the documents' links to other UmbraDB documents lead nowhere here.

## The scan: UmbraDB's private shielded sync example, commit `4f362386`

From `examples/private-shielded-sync/` on the branch `poc-dust-sync` of `midnightntwrk/umbradb` (Apache-2.0).

| Here | There | Changed |
|---|---|---|
| `scan/kernel/` | `kernel/`: `Cargo.toml`, `Cargo.lock`, `build.sh`, `src/`, `pss-kernel.wasm`, `pss-kernel.wasm.sha256` | `src/lib.rs`: the exports are unmangled on wasm32 only (`cfg_attr`), so a native library that links the kernel has no global `scan`, `alloc`, … ; no line moved, and `build.sh --check` rebuilds the committed WebAssembly byte for byte |
| `scan/webgpu/device.ts`, `field.ts`, `scan-wgsl.ts`, `scan.ts`, `scanner.ts` | `gpu/`, the same names | No |
| `scan/webgpu/poseidon-constants.json` | `test/fixtures/poseidon-constants.json` | No |
| `scan/web/secret-key.ts` | `kernel/secret-key.ts` | No |
| `scan/web/kernel.ts` | `kernel/kernel.ts` | The loading: Web APIs only (no `node:` module), the digest compiled in |

`scan/webgpu/self-test.ts` is a known scan made from the vectors of UmbraDB's client documents (commit `ea2d629b`,
`test/private-sync/vectors/commitments-file/`): a commitments file of 15 entries, a wallet's secret and the entries
that are its.

## The iOS library's test vectors: UmbraDB, commit `a7bcd41e`

From `test/private-sync/vectors/` of `midnightntwrk/umbradb` at `a7bcd41e01bb09620d0d320d8707024945befea7` (Apache-2.0),
copied unchanged by `scripts/vendor-umbradb-vectors.sh`, which reads them from the commit itself and writes the commit
into `mobile/tests/vectors/COMMIT`.

| Here | There | Changed |
|---|---|---|
| `mobile/tests/vectors/<folder>/*.json` | `test/private-sync/vectors/<folder>/*.json`, for the folders `commitments-file`, `read-record`, `first-coins`, `poseidon`, `output-ciphertext`, `merkle-path`, `shielded-path`, `dust-commitment-path`, `dust-generation-path` | No |

`mobile/tests/web-wallet-reference.json` is not copied: it holds test secrets (fixed patterns) and the values the web
wallet (`umbra-web-client` at `912f19c`: `keysFromSecret`, `addressesOf` and `@midnightntwrk/ledger-v9` 1.0.1) gives
for them, written in Node by the cross-check of the iOS wallet's plan.

## Upstream

`vendor/ORIGIN.md` gives the upstream repository (`valargroup/ipir-sp` at `791b528`), each crate's licence and how
the copy was checked.
