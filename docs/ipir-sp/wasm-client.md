# IPIR+SP: the wallet's WebAssembly client

A wallet reads one row of an IPIR+SP table without the server learning which: it builds a request for the row with
fresh randomness, sends it, and decodes the server's answer to the row's cells. On the Web this client is a
WebAssembly module, `native/ipir-sp/wasm/ipir-sp-client.wasm`, built from the Rust crate `native/ipir-sp/client/`
(the client half of the profile `ipir-sp-1`, over the repository's copy of `ipir-native-client`) and committed with
its SHA-256. This document gives its interface function by function, how to build a request and decode an answer
with it, and how to rebuild it byte for byte. The setup it expands is the one of `setup-identifier.md`.

| | |
|---|---|
| File | `native/ipir-sp/wasm/ipir-sp-client.wasm`, 184,031 bytes |
| SHA-256 | `1d01ff7e4462e3d6feeef9040d848e7d16a9c58e2195034b83efe416eb102f39` (`ipir-sp-client.wasm.sha256` beside it) |
| Imports | `env.fill_random` only |
| Exports | `memory`, the twelve functions below, and four names the toolchain adds ("Everything the module exports") |
| Built by | `native/ipir-sp/build.sh wasm`, checked by `native/ipir-sp/build.sh --check` |
| Digest in the layer | `src/private-sync/ipir-sp/client/wasm-digest.ts` (`IPIR_CLIENT_WASM_SHA256`), written by `build.sh wasm` |

## An example

In TypeScript, through the layer `src/private-sync/ipir-sp/client/` (web APIs only; `node.ts` reads the file in Node):

```ts
import { instantiateIpirClient } from "./src/private-sync/ipir-sp/client/index.js";

// The bytes are checked against the digest compiled into the layer (IPIR_CLIENT_WASM_SHA256), not one fetched
// with them.
const bytes = await (await fetch("/ipir-sp-client.wasm")).arrayBuffer();
const ipir = await instantiateIpirClient(bytes);

// The table's shape and masks come from the manifest of the height being read, each block's masks fetched at
// that height (GET …/<height>/masks/…, with no If-Match: the route has no ETag; below, "What decoding checks").
const table = ipir.client({ rows: 2048, cols: 4096, masks });
const { bytes: request, state } = table.request(1234); // 40,228 bytes
try {
  const answer = await send(request, height); // 11,332 bytes from the server, for that height
  const cells = table.decode(state, answer); // Uint16Array of 4,096 cells: row 1,234; frees the state
  // The cells are not authenticated yet: check them before use (a path against the manifest's root, ...).
} finally {
  state.free(); // nothing if decode freed it; frees it if the answer never came
}
table.free();
```

The same through the exports, as any host calls them (lengths in bytes; every argument and result is a `u32`, except
`decode`'s status, an `i32`):

1. `m = alloc(masks_len)`; copy the masks to `m`; `client = client_new(2048, 4096, m, masks_len)`; `dealloc(m,
   masks_len)`.
2. `out = alloc(request_bytes(2048))`; `state = request_new(client, 1234, out, 40228)`; send the 40,228 bytes at `out`.
3. `a = alloc(11332)`; copy the answer to `a`; `row = alloc(8192)`; `decode(client, state, a, 11332, row, 8192)`
   returns 0, `row` holds 4,096 `u16` little-endian, and the state is freed.
4. `client_free(client)`, and `dealloc` of every block (a state whose answer never came: `request_free(state)`).

## The host import

`env.fill_random(ptr: u32, len: u32)` must fill the `len` bytes at `ptr` in the module's memory from a cryptographic
source (`crypto.getRandomValues`, at most 65,536 bytes a call, so the layer fills larger draws in pieces). It returns
nothing and must not call back into the module.

- Every request draws its randomness as its first draw: 32 bytes, the key of a ChaCha20 stream (`rand_chacha`'s
  `ChaCha20Rng::from_seed`) from which upstream's `NativeRequest::generate_with_rng` draws the request's secret, its
  key and its query, in that order. So a request is a function of the table's rows, the row and those 32 bytes: the
  Rust crate's `Client::request_from_randomness(row, bytes)` gives the same request. A wallet never chooses them; tests
  do, through the layer's `random` option.
- The upstream crates also draw when they build their NTT tables (spiral-rs's search for a primitive root: 32 bytes at
  the first `client_new` of an instance, and again after 64 KiB of that generator's output). That search keeps the
  smallest root whatever it draws, so those bytes change nothing in any output.
- The module zeroes the buffer before calling the import, and refuses a draw of 16 bytes or more that comes back all
  zero or equal to the previous such draw. That guards against a host that writes nothing or repeats itself at once;
  it is not a test of the source. A host that cycles through two values, or a seeded generator that is not
  cryptographic, passes it, and its requests share secrets: the host's source must be cryptographic, and nothing in the
  module can show that it is.
- A refused draw for a request fails that request with "OS entropy unavailable"; the instance stays usable.
- A refused draw inside the upstream crates (the NTT tables) cannot be reported, and upstream's generator panics, which
  traps. So `client_new`, the call that builds those tables, first draws twice through the same check, and refuses
  with "the host's random source (env.fill_random) wrote nothing, or gave the same bytes twice: no table was opened"
  when either draw is refused: no client is made and the instance stays usable. A host that passes those two draws and
  fails at the upstream crates' own draw in the same call still traps that call.

## The exports

A failure returns 0 (a handle or a length) or -1 (a status) and leaves a message, UTF-8, at `error_ptr()` for
`error_len()` bytes, valid until the next failure. The instance stays usable after any failure. A panic aborts and the
call traps; the instance must not be used again (the layer refuses every later call and asks for a new instance). No
message carries the row a request asks for, the one value the scheme hides: a row outside the table is refused with the
table's rows only.

A client and a request state are handles: non-zero `u32` numbers into tables inside the module, never addresses. A
handle is never given twice in an instance, so a freed handle, one that was never made, a state passed as a client, or
a state passed with a client that did not make it is refused with a message and is never read as memory. Every input
and output block must lie inside the module's memory, or the call is refused.

| Export | Arguments → result | What it does |
|---|---|---|
| `alloc` | `len` → `ptr` | Reserves `len` bytes, 8-byte aligned; 0 if it cannot. The host owns them until `dealloc` |
| `dealloc` | `ptr, len` | Releases a block `alloc(len)` gave; `len` must be the same. A 0 `ptr` is ignored |
| `request_bytes` | `rows` → `len` | 36 + 27,648 + ⌈49 × rows / 8⌉; 0 unless `rows` is a multiple of 2,048 from 2,048 to 32,768 |
| `response_bytes` | `cols` → `len` | 36 + 32 + ⌈22 × cols / 8⌉; 0 unless `cols` is a multiple of 2,048 from 2,048 to 524,288 |
| `masks_bytes` | `cols` → `len` | 36 + ⌈58 × cols / 8⌉; 0 for a column count `response_bytes` refuses |
| `client_new` | `rows, cols, masks, masks_len` → `client` | Checks the host's random source (two draws, above), expands the table's setup (`setup-identifier.md`) and loads its published masks, which must be `masks_bytes(cols)` bytes carrying that setup's identifier; their contents are not checked (below). The module keeps its own copy: the host may free `masks` after the call. 0 on a refused draw, a shape the profile refuses (rows × cols at most 2^30), masks of another length or another setup |
| `client_free` | `client` | Frees the client and every request state it made. An unknown handle is ignored |
| `request_new` | `client, row, out, out_len` → `state` | Draws 32 bytes of randomness, builds the request for `row` and writes it to `out`, which must be exactly `request_bytes(rows)` bytes. The state keeps the request's secret and its share of the decoding, computed now so that decoding is quick. 0 on an unknown client, a row outside the table, a buffer of another length or a refused draw |
| `request_free` | `state` | Frees the state and its secret. An unknown handle is ignored |
| `decode` | `client, state, answer, answer_len, out, out_len` → `0` or `-1` | Decodes the answer to `state`'s request, which `client` must have made, and writes the row's `cols` cells to `out` as `u16` little-endian (`out_len` = 2 × cols). On 0 the state is freed, its secret with it. -1 on an unknown client or state, a state of another client, a buffer of another length, or an answer not bound to this request: another length, another setup identifier, another request's SHA-256, or a state prepared with masks other than the client's; after -1 the state stays. A 0 does not mean the cells are right ("What decoding checks") |
| `error_ptr`, `error_len` | → `ptr`, `len` | The last failure's message |

### Everything the module exports

Besides `memory` and the twelve functions above, the toolchain exports four names that nothing calls:

- `__getrandom_custom` and `__getrandom_v03_custom`: the entries of the two `getrandom` versions in the graph to the
  module's draw, which `getrandom` links by these names. A host that calls one draws from its own import and moves the
  stored digest of the previous draw; it gains nothing it could not do through its import.
- `__data_end` and `__heap_base`: two linker globals.

The layer (`src/private-sync/ipir-sp/client/`) refuses a module whose exports are not exactly these and the ones above,
as it refuses one with any import but `env.fill_random`.

### How long a request's secret lives

A request state holds the request's secret, its share of the decoding and a copy of the request, inside the module,
until it is freed: by `decode` returning 0, by `request_free`, or by `client_free` of its client. Upstream erases the
secret and the decoding's products then (`reinspiring/SECURITY.md`; not the copies on the stack). The layer's `decode`
frees the state whatever happens, so a state decodes once; a request whose answer never comes is the caller's to free.

What the lengths count:

- **A request**: the magic `RNQ3`, the 32-byte setup identifier, the evaluation key (2 × 2,048 coefficients of 54
  bits, 27,648 bytes), then one 49-bit query coefficient a row.
- **An answer**: the magic `RNR2`, the setup identifier, the request's SHA-256, then one 22-bit coefficient a column.
- **The masks**: the magic `RNP3`, the setup identifier, then two 29-bit masks a column (all the first masks, then all
  the second).

## What decoding checks

`decode` refuses an answer of another length, one that names another setup or carries another request's SHA-256, and a
state prepared with other masks than its client's. All of that is public: it binds an answer to a setup and to a
request, not to a table's contents, its masks or a height. Nothing authenticates the answer's body or the masks'
contents, and the setup identifier is the same for every table of one row count at every height (the seed and the
snapshot are zero), so:

- a body forged under the right header decodes with 0 to other cells (one flipped high bit of a coefficient moves one
  cell by 2^15; a body of zeros changes every cell);
- masks with the right header and other contents (another table of the same rows and width, or the same table at
  another height) open a client, and a genuine answer decodes with 0 to other cells.

Upstream says the same of the scheme (`reinspiring/SECURITY.md`): its response digests are consistency checks, not
MACs. The tests `test/private-sync/ipir-sp/client/decode.test.ts` and `native/ipir-sp/client/tests/errors.rs` record
both cases. So decoded cells are unauthenticated until the caller checks them, and a caller must:

- check every row it uses against something it trusts: a path against the manifest's root, a record against what the
  wallet already knows;
- name the height in each call, and decode an answer with the masks of that height: fetch each block's masks at the
  height the call names (`GET …/<height>/masks/<name>/<table>/<block>`), with no `If-Match`, since the masks route
  has no `ETag` and answers one naming a tag with `412`; the height in the path is what pairs the masks with the
  answer, so that masks kept from an earlier height never meet a newer answer (that requirement is the table layer's
  and the sync modules', not this client's);
- not let a server observe how its answers are checked: an application must not expose secret-dependent
  response-validation behaviour to a malicious server (upstream's words). A rejection that depends on the decoded
  cells, made visible to the server by a retry or a timing, tells it something about the secret.

## A request and the column count

The setup does not depend on the column count, so neither does a request: tables of one row count and any widths
accept the same bytes. Decoding does: an answer has one coefficient a column, and a state decodes only the answers of
the table its client was made for (the client's masks, and so its width). A wallet makes its requests for a height
from that height's manifest, so it decodes the width it asked. To read the same row from a table of another width, it
makes a client for that table; from the same randomness the request would be the same bytes.

## Rebuilding it

From `native/ipir-sp/`, with `rustup` (it installs the toolchain `rust-toolchain.toml` pins, 1.92.0, with the
`wasm32-unknown-unknown` target):

```sh
./build.sh --check   # builds it from nothing in target/check/ and compares it with the committed file and digests
./build.sh wasm      # builds it and writes wasm/ipir-sp-client.wasm, its .sha256 and the layer's wasm-digest.ts
```

What fixes the bytes:

- `cargo build --locked`: the committed `Cargo.lock`.
- The toolchain `rust-toolchain.toml` pins, by version (1.92.0).
- The profile `wasm` of `Cargo.toml`: release, fat LTO, one codegen unit, `panic = "abort"`, no debug information,
  symbols stripped.
- `--remap-path-prefix` of the workspace folder (`/ipir-sp`), the cargo registry's unpacked sources (`/crates`) and the
  rustup home (`/rustup`), so no path of the machine stays in the binary.
- `--cfg getrandom_backend="custom"`, which sends `getrandom` 0.3's draws to the import (0.2's go there through its
  `custom` feature).
- What `build.sh` keeps out of the build: it runs cargo with an environment of its own (none of the caller's
  `RUSTUP_TOOLCHAIN`, `RUSTFLAGS`, `CARGO_PROFILE_*`, `CARGO_BUILD_*`, `CARGO_TARGET_*`, `RUSTC_WRAPPER`,
  `CARGO_INCREMENTAL`; network and certificate settings pass) and with a `CARGO_HOME` of its own inside the target
  folder, which shares the caller's registry index and downloaded packages, unpacks the sources itself and has no
  configuration file. So no Cargo configuration of the user or the machine (a source replacement, a profile override,
  a linker) reaches the build.

What still depends on the builder:

- How cargo reaches crates.io. The binary holds the paths of the registry's sources after the remapped prefix, such as
  `/crates/index.crates.io-1949cf8c6b5b557f/valar-spiral-rs-0.5.3-rc.1/src/poly.rs`: the folder name is cargo's for
  crates.io's sparse index. A builder that reaches crates.io another way (the git index, a mirror set up outside the
  repository's and the user's Cargo configuration) gets another name and other bytes.
- The host's `rustup` and the platform it runs on: the toolchain's own binaries are rustup's for that platform. The
  bytes are expected to be the same on every platform; that is checked by comparison, not assumed.

Each of these makes `--check` fail, never pass on other bytes: it rebuilds into an emptied folder and compares the
result with the committed file byte for byte, and the committed file with its digest and the layer's digest.

Where it was checked: on macOS (arm64), `--check` gave the committed bytes twice in a row and from a copy of the folder
at another path. A rebuild on Linux, where the workflow's `wasm` job runs it, has not been recorded: until that job has
run once, that the Linux build gives the same bytes is not shown.

## In the npm package

The layer is under `src/`, so `npm run build` compiles it into `dist/`, which the package ships; the WebAssembly is
not in the package (`package.json`, `files`), and nothing the package exports reaches the layer. Until the package
ships the client, the layer in `dist/` is code nothing can load: `node.ts`'s path names a file the package does not
have.

## Sizes and times

Measured in Node v24.9.0 on an Apple M4 Max (a shared machine, load average about 6.7), the median of 25 runs after
three to warm up, at 2,048 columns; making an instance of the module took 0.4 ms:

| Rows | Opening the table (setup and masks) | Building a request | Decoding an answer |
|---|---|---|---|
| 2,048 | 2.4 ms | 7.5 ms (7.3 to 7.8) | 0.05 ms |
| 32,768 | 2.6 ms | 30.8 ms (30.6 to 31.3) | 0.03 ms |

These times were measured before two changes to the steps they time: `client_new` now draws from the host's random
source twice before it opens the table, and a decode that succeeds now frees its request's state.

A request's time grows with the rows (one query coefficient a row). Building a request also computes its share of the
decoding, so a decode is quick; it grows with the columns.

## Test vectors

`test/private-sync/vectors/ipir-sp-client/`, written by the client crate's example `write_vectors` from the Rust
client and upstream's server (`NativeServer`, same setup), and read back by its test `vectors`:

- `requests.json`: at 2,048, 8,192 and 32,768 rows, for rows 0, one past the middle and the last, the 32 bytes of
  randomness (SHA-256 of ASCII `ipir-sp-client/vector/`, then `rows` and `row` as `u64` little-endian), the setup
  identifier, and the request's length, SHA-256, first 64 and last 32 bytes.
- `round-trips.json` with the `.bin` files it names: the tables 2,048 × 2,048, 2,048 × 4,096, 4,096 × 8,192, 8,192 ×
  2,048 and 32,768 × 2,048, each with its masks, and for the same three rows the request's randomness and SHA-256, the
  server's answer, and the row's true cells (their SHA-256 as `u16` little-endian, and the first and last four). Cell
  (row, col) of every table is the low 16 bits of `lowbias32(col × rows + row)`: `x ^= x >> 16; x *= 0x7feb352d; x ^=
  x >> 15; x *= 0x846ca68b; x ^= x >> 16`, with 32-bit wrapping products.

A client checks its requests against `requests.json` from the listed randomness, and its decoding against the
answers. The tests of `test/private-sync/ipir-sp/client/` do both through this WebAssembly.
