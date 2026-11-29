# IPIR+SP: the request, the answer and the masks, byte by byte

What a wallet sends to read one row of an IPIR+SP table, what the server answers, and the masks the wallet decodes
with, for the profile `ipir-sp-1` (`setup-identifier.md`: d = 2,048, q = 2^54, 16-bit cells, two masks of 29 bits,
49-bit queries, 22-bit answers). The formats are upstream's (`ipir-native-client` and `ipir-sp` of
`valargroup/ipir-sp`, `origin.md`); this design changes none of them. The server's add-on
(`native/ipir-sp/node/`, over `native/ipir-sp/core/`) writes exactly these bytes, and the vectors of
`test/private-sync/vectors/ipir-sp/` hold an example of each.

A table is `rows × cols` cells of 16 bits, both multiples of 2,048, at most 2^30 cells and 32,768 rows. A request reads
one whole row: its `cols` cells.

## Packed words

Every payload below is a run of words of a fixed width w packed end to end, little-endian: word i occupies bits
`w·i` to `w·i + w − 1` of the payload, and bit b of the payload is bit `b mod 8` of byte `⌊b / 8⌋`. The payload is
`⌈n·w / 8⌉` bytes; padding bits after the last word are zero, and a payload with a non-zero padding bit is refused.
With this profile's widths and shapes every payload is a whole number of bytes, so there is no padding.

Values modulo q = 2^54 travel rounded to w bits: a value x is sent as `((x + 2^(53 − w)) >> (54 − w)) mod 2^w`
(nearest), and read back as that word shifted left by `54 − w`.

## The request (`RNQ3`)

| Bytes | Field |
|---|---|
| 0 to 3 | The magic `RNQ3` (ASCII): a two-mask request with one key |
| 4 to 35 | The table's setup identifier (`setup-identifier.md`): it depends on the rows, not on the column count |
| 36 to 27,683 | The packing key: its two polynomials of 2,048 words, 54 bits each, end to end in upstream's order, not rounded |
| 27,684 to the end | The query: one word a row, 49 bits, row 0 first; the server reads word r as `word << 5` |

Length: `36 + 27,648 + 49 × rows / 8` bytes: 40,228 at 2,048 rows, 228,388 at 32,768. A request does not depend on the
column count: the same bytes read the same row of a table of any width with these rows.

A server refuses, before it answers anything, a request whose length is not its table's, whose magic is not `RNQ3` or
whose setup identifier is not its table's (and, for other widths, one whose padding is not zero). A call of several
requests is refused whole when one of its requests is.

## The answer (`RNR2`)

| Bytes | Field |
|---|---|
| 0 to 3 | The magic `RNR2` (ASCII) |
| 4 to 35 | The table's setup identifier |
| 36 to 67 | The SHA-256 of the request's bytes: the answer is bound to that request |
| 68 to the end | One word a column, 22 bits, column 0 first: the packed body, rounded |

Length: `68 + 22 × cols / 8` bytes: 5,700 at 2,048 columns, 11,332 at 4,096. A call of R requests is answered by R
answers laid end to end in the requests' order.

## The masks

The masks are public: the table's two masks, one 29-bit word a column each, from the server's compile of each column
block of 2,048 columns. A wallet needs them to decode, and downloads them once per table state.

**One block's masks** (what the server publishes per column block, with no header): the block's first mask, 2,048 words
of 29 bits (7,424 bytes), then its second mask, the same (7,424 bytes): 14,848 bytes.

**A table's masks file** (`RNP3`), as the client loads it:

| Bytes | Field |
|---|---|
| 0 to 3 | The magic `RNP3` (ASCII): rounded masks |
| 4 to 35 | The table's setup identifier |
| 36 onward | Every served block's first mask, block 0 first, then every served block's second mask |

Length: `36 + 58 × cols / 8` bytes: 14,884 at 2,048 columns. Each block's part is a whole 7,424 bytes, so the file is
put together from the blocks' masks: header, the first halves of the blocks in order, then their second halves. A
block whose cells did not change keeps its masks (`server-notes.md`); a table that gains a block adds its two halves at
the end of each half of the file.

## Sizes

| | 2,048 | 4,096 | 8,192 | 16,384 | 32,768 |
|---|---|---|---|---|---|
| A request, by rows (bytes) | 40,228 | 52,772 | 77,860 | 128,036 | 228,388 |
| An answer, by columns (bytes) | 5,700 | 11,332 | 22,596 | 45,124 | 90,180 |
| The masks file, by columns (bytes) | 14,884 | 29,732 | 59,428 | 118,820 | 237,604 |

A block's masks are 14,848 bytes at every shape; a decoded row is `2 × cols` bytes.

## Building a request and decoding an answer

With the upstream client crate (`ipir-native-client`, as copied in `native/ipir-sp/vendor/` with patch 0001), in Rust;
the wallet's crate `native/ipir-sp/client/` does exactly this, and its WebAssembly does it on the Web
(`wasm-client.md`):

```rust
use ipir_native_client::{NativeParams, NativeProfile, NativePublicSetup, NativePublished, NativeRequest, SecretDistribution};

// The profile at the table's shape, and its setup without the column count, from zero seed and snapshot.
let params = NativeParams::new(2048, 54, 16, 19, 2, SecretDistribution::Gaussian)?;
let profile = NativeProfile::new(params, rows, cols)?.with_two_mask_output()?.with_published_mask_bits(29)?;
let setup = NativePublicSetup::new_without_columns(profile, [0; 32], [0; 32]);

// The table's masks file, checked against the setup and prepared once.
let published = NativePublished::from_bytes(&setup, &masks)?.prepare(&setup)?;

// A request for `row` with fresh randomness; its state decodes the answer to exactly these bytes.
let mut request = NativeRequest::generate(&setup, row)?;
request.prepare_decode(&published)?;
send(request.bytes());

// The answer's `cols` cells, each below 2^16.
let cells: Vec<u64> = request.decode_prepared(&published, &answer)?;
```

A row decoded without an error is not authenticated by its decoding: a forged or stale answer, or masks with the
table's header and other contents (another height's), decode to other cells with no error (`wasm-client.md`, "What
decoding checks"). A wallet checks every row it uses against something it trusts.

A request's secret, key and query come from 32 random bytes (the key of a ChaCha20 stream,
`NativeRequest::generate_with_rng`); the vectors give those bytes so that a client written from this document can
check its requests byte for byte.

## The vectors

`test/private-sync/vectors/ipir-sp/table.json` describes a table of 2,048 rows allocated for 3 column blocks, built
with 2 (cell (row, col) is the low 16 bits of `lowbias32(col × rows + row)`, the third block zeros), then a record of
49 cells written into the third block, which is compiled and served. One call of four requests (rows 0, 1, 1,234 and
2,047, each from the 32 bytes the file lists) is answered at both steps:

- `block-masks-build.bin`: the two blocks' masks at the build (2 × 14,848 bytes); `block-masks-grow.bin`: the third
  block's (14,848 bytes); the masks file of each step is put together from them as above (its SHA-256 is listed);
- `answers-build.bin`, `answers-grow.bin`: the call's four answers at each step (4 × 11,332 and 4 × 16,964 bytes);
- for each request its SHA-256, and for each row read the SHA-256 of its cells (`u16` little-endian) and its first and
  last four cells.

They are written by `cargo run --locked --release -p ipir-sp-core --example write_vectors` (from `native/ipir-sp/`),
checked by the crate's test `vectors`, and checked again through the add-on and the WebAssembly by
`test/private-sync/ipir-sp/vectors.test.ts`.
