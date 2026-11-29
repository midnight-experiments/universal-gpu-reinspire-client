# IPIR+SP: a table's public setup

Every IPIR+SP table of the private sync has a public setup that the server and the wallet compute from fixed inputs:
the setup identifier, the query polynomials and the packing setup. This document gives the derivation for the profile
`ipir-sp-1`, and why a table that gains column blocks keeps its setup. The vectors in
`test/private-sync/vectors/setup-identifier/` let a client check its own derivation.

## The inputs

- **Seed and snapshot**: 32 zero bytes each, for every table. They authenticate nothing. Upstream's snapshot names a
  version of the data; here it is fixed, so the setup does not change at every block.
- **The profile** `ipir-sp-1` (the manifest's `profile.name`): ring dimension d = 2,048, modulus q = 2^54, 16-bit
  cells (p = 2^16), gadget base 2^19 with two digits (so 16 low bits dropped), Gaussian secrets, two packing masks a
  column published at 29 bits, 49-bit queries with nearest rounding, 22-bit answers.
- **The rows** of the table: `<name>.rows` in the manifest, a multiple of 2,048 up to 32,768 (16 values).

The column count is not an input. That is the setup without the column count, a local patch to upstream's crates
(`native/ipir-sp/patches/`).

## The setup identifier

The identifier is the SHA-256 of these 283 bytes, in this order. A `u64` is 8 bytes, little-endian.

| Part | Bytes | Value |
|---|---|---|
| 1 | 23 | ASCII `ipir-sp/native/v1/setup` |
| 2 | 28 | ASCII `/umbradb-without-columns-v1/`, the domain tag of the setup without the column count |
| 3 | 34 | ASCII `reinspiring-native-experimental-v1` |
| 4 | 56 | Seven `u64`: d 2,048; q 2^54; p 2^16; gadget bits 19; digits 2; dropped bits 16; sampler 0 (Gaussian) |
| 5 | 21 | ASCII `/two-mask-one-key-v1/` |
| 6 | 25 | ASCII `/rounded-public-masks-v1/` |
| 7 | 8 | `u64` 29, the published mask bits |
| 8 | 8 | `u64` rows |
| 9 | 8 | `u64` 49, the query bits |
| 10 | 8 | `u64` 22, the answer bits |
| 11 | 32 | The seed: 32 zero bytes |
| 12 | 32 | The snapshot: 32 zero bytes |

Parts 3 and 4 are the packing parameters' encoding (`NativeParams::encoding` in `reinspiring`). Upstream's
`NativePublicSetup::new` hashes the same parts without part 2 and with the column count, as a `u64`, between parts 8
and 9; the domain tag keeps the two kinds of identifier apart. The server computes the identifier with
`NativePublicSetup::new_without_columns(profile, [0; 32], [0; 32])`. Every request carries it in the 32 bytes after
its 4-byte magic `RNQ3`, and a table refuses a request that carries another.

## What a client derives from it

Both expansions use ChaCha20 as `rand_chacha`'s `ChaCha20Rng` does: the 32-byte seed is the key, the nonce is zero,
the block counter starts at zero, and each draw is the next 8 bytes of the keystream as a little-endian `u64`. Each
draw is masked to 54 bits (`draw & (2^54 − 1)`).

- **The query polynomials**: from a generator seeded with the identifier, rows / 2,048 polynomials of 2,048
  coefficients, one polynomial after another. The wallet encrypts its one-hot row selector against them; the server
  builds its hints from them.
- **The packing setup**: its own identifier is the SHA-256 of parts 3 and 4 (90 bytes), ASCII `/packing-masks/` and
  the setup identifier. From a generator seeded with it: two polynomials `w`, then two polynomials `v`, of 2,048
  coefficients each. The wallet's evaluation keys are built against them, and the server's packing matrices are
  compiled from them.
- **Downloaded, not derived**: each column block's published masks, two 29-bit values a column (14,848 bytes a block),
  which the server computes from the packing setup, the query polynomials and that block's cells.

A client written in Rust calls `NativePublicSetup::new_without_columns` from the repository's copy of
`ipir-native-client` (`native/ipir-sp/vendor/ipir-sp/`). The release of that crate on crates.io (0.1.0-rc.1) has only
`new`, which binds the column count and gives other identifiers.

## Why a new column block changes nothing else

The identifier, the query polynomials and the packing setup depend on the rows alone. When a table's records reach a
new column block, its `cols` grows by 2,048 and:

- a request stays byte for byte the same: it is 36 + 27,648 + ⌈49 × rows / 8⌉ bytes (40,228 at 2,048 rows) at every
  width;
- every block the table had keeps its published masks and its part of the answer, so the wallet downloads only the
  new block's masks;
- the answer grows by 22 × 2,048 / 8 = 5,632 bytes.

A change of rows gives a new identifier: every hint, packing matrix and mask is computed again, and every wallet
downloads every mask again. That is a rebuild.

A request is built for one width: upstream's decode refuses an answer of another length before decrypting it. A wallet
builds its requests for a height from that height's manifest (`cols`), so it decodes the answer of the width it asked.

## Privacy

The setup without the column count must not let the server learn more than upstream's setup does.

- Upstream's privacy rests on a passive server, an honestly fixed public setup expanded by ChaCha20 from a public
  hash, and a fresh secret and fresh evaluation keys for every request. Each request is then an RLWE encryption of a
  one-hot row selector under that public setup. A malicious setup and a secret reused across requests are out of
  scope there and here.
- The change is only which inputs the setup hash binds. Tables with one row count share their query polynomials and
  packing setup whatever their width, as the fixed zero seeds already make tables of one shape share them.
- Nobody chooses the setup: the seeds are fixed, and the one choice the server has, the row count, takes one of 16
  values, too few to steer the expansion.
- A request depends on the profile and the rows, never on the columns, so a request to a narrow table and one to a
  wide table of the same rows come from the same distribution: neither the width nor which of those tables is in it.
- Every request has its own secret and keys, so many requests under one public setup are the case upstream covers:
  a table serves every request of its life under one setup.
- The query polynomials stay apart from the packing masks (upstream's domain separation), and the patch's tag keeps
  its identifiers apart from upstream's.
- Correctness depends on the shape and the cells, not privacy. Upstream's certificate bounds decoding failure below
  2^-128 at the eleven tables the repository recorded (2,048 to 32,768 rows, random or all-`0xFFFF` cells). Of its
  terms, the query's is bounded for any cells of those shapes (the worst-case screen, 160 bits or more); the others
  come from each table's masks and compiled packing and are bounded for the recorded tables only. Columns added later
  do not change a block's bound. The server's tables, which change at every block, rely on the recorded margin; a
  block compiled as the chain follows is not analysed on its own, and an analysed compile is an open item.

What this rests on, beside upstream's own analysis (`ipir-sp/SECURITY_ANALYSIS.md` and `reinspiring/SECURITY.md` in the
copy): four checks, run as the tests of `native/ipir-sp/checks/`. (1) Identifiers equal across widths and different
across row counts and from upstream's. (2) One request answered and decoded exactly by tables of 2,048 and 4,096 columns
with the same rows, the wider table's first block equal to the narrower table. (3) Request bytes equal at 2,048 to
16,384 columns. (4) Upstream's noise report and certificate below 2^-128 at the eleven recorded tables from 2,048 ×
2,048 to 32,768 × 32,768, and the worst-case screen of the query term at those shapes. A fifth, an independent
cryptographic review and the question put to upstream's maintainers, is open: until both answer, the setup without the
column count is UmbraDB's assumption.

## Test vectors

`test/private-sync/vectors/setup-identifier/identifiers.json` has one entry for each of the 16 row counts:

| Field | What it is |
|---|---|
| `rows` | The row count |
| `hashInput` | The 283 bytes the identifier hashes, in hex |
| `setupId` | The setup identifier, in hex |
| `packingSetupId` | The packing setup's identifier, in hex |
| `queryPolynomials` | rows / 2,048 |
| `firstQueryCoefficients` | The first four coefficients of the first query polynomial, as decimal strings (they pass 2^53) |
| `lastQueryCoefficient` | The last coefficient of the last query polynomial, as a decimal string |

The file is written by the example `setup_identifier_vectors` of `native/ipir-sp/checks/` from upstream's code, and
read back by its test `setup_identifier_vectors`, which also builds each hash input from the table above and draws
the coefficients with a ChaCha20 of its own.
