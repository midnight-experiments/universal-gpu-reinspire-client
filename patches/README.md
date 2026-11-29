# Local patches to the vendored IPIR+SP crates

`../vendor/ipir-sp/` is upstream's commit (`../vendor/ORIGIN.md`) with the patches in this folder applied, in the
order of their numbers. The tree is committed with the patches applied, so the build reads plain files and needs no
network. Each patch is one unified diff against upstream's files, so the copy can be taken again from a newer upstream
(a fix, or a stable crate on crates.io) and the patches applied on top.

| File | What it is |
|---|---|
| `0001-setup-without-columns.patch`, `0002-faster-block-compile.patch`, `0003-compile-one-block.patch`, `0004-take-records-back.patch`, `0005-answer-chosen-matrix.patch` | The patches, numbered in the order they apply |
| `apply.sh` | Builds the tree: a fresh `git archive` of the pinned commit, less the paths left out, with the patches applied |
| `../vendor/check-copy.sh` | Builds the tree with `apply.sh` in a scratch folder and compares it with `../vendor/ipir-sp/`, file by file |

## The patches

| Patch | Crate, function | What it changes | Why | State |
|---|---|---|---|---|
| 0001 | `ipir-native-client`, `NativePublicSetup` | Adds `new_without_columns`: the setup identifier hashes the rows but not the column count, under its own domain tag (`/umbradb-without-columns-v1/`). `new` is unchanged. | The query polynomials and the packing setup are expanded from the identifier. Without the column count in it, a table can gain column blocks and the masks and packing matrices of the blocks it has stay the same. | Applied. Its test and upstream's tests of the crate pass, upstream's recorded setup identifiers among them; checks 1 to 4 below pass (`../checks/`); check 5 is open. |
| 0002 | `reinspiring`: `LiftContext::prepare_public_dot`, `public_dot` and the two-prime reconstruction, `LiftContext::prepare_decode_masks` (the client's: it takes its transforms from the prepared public dot; public data, the same words), `decompose`, `tau_coeffs`, `aggregate_masks`, `compile_fast`, the ring FFT of compilation, two statements of `NativePreprocessed::build_internal_screened` (a chain step's auxiliary primes dotted in parallel; each limb's digit polynomials moved to its compile), `NativeMatrix::from_blocks`; the new module `lazy_ntt`. `ipir-sp`: its manifest | A faster CPU compile of a column block (hints and packing state) with every output word the same, behind the Cargo feature `fast-block-compile`, off by default. With the feature, the benchmark's code; without it, upstream's, kept in the tree. Adds one hidden read-only accessor, `NativePreprocessed::matrix()`, in both builds (the server's add-on reads a block's compiled matrix through it). | The compile of a changed column block runs at every chain block; the NVIDIA benchmark measured it about 3 times faster with this change (1.16 s to 0.41 s for a 2,048-row block on a Ryzen 7 2700X); on an Apple M4 Max, 329 to 93 ms at 2,048 rows and 608 to 188 ms at 32,768 (2026-11-26, `../checks/time-block-compile.sh`). | Applied. Upstream's tests pass in both builds, the benchmark's new tests with the feature; the output digests of both builds equal the committed ones (`../checks/`). |
| 0003 | `ipir-sp`, `NativeServer` | Compiles one column block alone and puts separately compiled blocks into a table: `NativeServerBlock`, `NativeServer::block_hints`, `compile_block`, `from_blocks`, `replace_block`, `push_block`. Upstream's whole build is unchanged. | A chain block recompiles only the column blocks it touched, and a table gains a column block without compiling the others again. | Applied. Its test passes in both builds of 0002; tables put together from blocks compiled alone equal whole builds (`../checks/`). |
| 0004 | `ipir-sp`, `NativeServer` | Cuts `respond` into its stages, `read_request`, `first_pass` and `pack_response`, which give the same bytes, and adds `take_back`: cells named with their earlier values are taken back from a first pass, which is then the first pass of the table as it was. `NativeServerRequest`, `NativeCellChange`. | To answer at an earlier height from the current cells: the first pass runs over the table as it is, and the part of it that cells written since contribute is taken back, one multiply-add a cell, never a pass over the table. | Applied. Its test passes in both builds of 0002, in both scan layouts and both storages; from tables with records appended and changed in place, the cells taken back give the earlier table's first pass word for word; `respond` gives the answers it gave before (`../checks/`). |
| 0005 | `ipir-sp`, `native`: `pack_blocks`, `packing_state_to_bytes`, `packing_state_from_bytes`, `NativeServerRequest::read`; `NativeServer::pack_response_with`, `respond_earlier`, `packing_state`, `replace_block`; its manifest | Packs each column block of an answer with the packing state chosen for it (a table's own, one taken out of it when its block was compiled again, or one read back from bytes), for as many blocks as asked; the whole answer at an earlier state, which refuses the table's own state for a block that changed; a block's packing state written to bytes under a label the caller gives (its table, block and height) and read back, refused with the reason when it belongs elsewhere. `pack_response` is `pack_blocks` over the table's own states, with the same bytes. `replace_block` hands back the state it replaces. The packing, the request's reading and the stored form need no `NativeServer`. | To answer at an earlier height: the blocks that changed since are packed with their packing states of then, kept on disk; the others with the current ones; only the blocks the table had then are answered. | Applied. Its test passes in both builds of 0002, in a two-mask and a one-mask profile; from a table followed block by block, the answers at earlier states equal whole builds of those states byte for byte, with the states as kept and as read back from bytes (`../checks/`). |

The design's first list numbered "compile one block", "take records back" and "answer with a chosen matrix" 0002 to
0004; taking the benchmark's patch as 0002 moved them to 0003 to 0005.

Every place a patch changes carries a comment naming it (`UmbraDB patch 0001` to `0005`), so a reader of a
vendored file sees what is not upstream's.

## Privacy of the setup without the column count (0001)

The patch must not weaken what the server learns.

- Upstream's privacy (`ipir-sp/SECURITY_ANALYSIS.md`, `reinspiring/SECURITY.md` in the copy) rests on a passive
  server, an honestly fixed public setup expanded by ChaCha20 from a public hash, and a fresh secret and fresh
  evaluation keys for every query. Each request is then an RLWE encryption of a one-hot row selector under that
  public setup. Excluded there, as here: a malicious setup, a secret reused across queries, and claims about a whole
  fleet of servers.
- The patch changes only which inputs the setup hash binds. Tables with one row count share their query polynomials
  and packing masks whatever their width, as the fixed zero seeds already make tables of one shape share them.
- The setup is still a public hash expanded by ChaCha20 that nobody chooses: the seeds are fixed, and the only choice
  left to the server, the row count, takes one of 16 values (multiples of 2,048 up to 32,768), too few to steer the
  expansion.
- A request depends on the profile and the rows, never on the columns (36 + 27,648 bytes plus 49 bits a row), so
  requests to a narrow and a wide table of the same rows come from the same distribution: nothing about the width, or
  which of those tables, is in them.
- Every request still carries a fresh secret and fresh keys, so many requests under one public setup are the case
  upstream already covers: a table serves every query of its life under one setup.
- Domain separation stays where it protects something: the query polynomials stay apart from the packing masks
  (upstream's test `verify_query_masks_distinct_from_key_masks`), and the patch's own tag keeps its identifiers apart
  from those of `new`.
- Correctness, not privacy, depends on the shape and on the cells, and what is shown is narrower than a bound for
  every table up to 32,768 rows (check 4). Upstream's certificate script bounds decoding failure below 2^-128 at the
  eleven recorded tables (random or all-`0xFFFF` cells, 2,048 to 32,768 rows, 1 to 16 column blocks; 172 to 295 bits).
  Of its terms, the query transport is bounded for any cells of those shapes by the worst-case screen (every cell at
  its largest value; 160 to 295 bits, `../checks/expected/setup-without-columns.json`). The other terms, the key-error
  and secret-residue weights, come from each table's masks and compiled packing, so they are bounded for the recorded
  tables only. Upstream says the same: every served snapshot needs its own certificate. A wide table's first block has
  the one-block table's noise, so columns added later do not change a block's bound.
- **The project's position.** Tables as served rely on the recorded margin: at the recorded tables, at least 32 bits
  past 2^-128 in the query term and 44 bits in the whole bound. A column block compiled as the chain follows (0003)
  carries no noise analysis of its own, so nothing compares its packing weights with those the recorded tables showed.
  An analysed block compile (upstream's `NativePreprocessed::build_two_mask_analyzed_with_screens` on one block's hints,
  its weights compared with a recorded envelope) is an open item, beside the independent review of check 5.

The checks, in `../checks/` (its `README.md` says how to run them):

1. Setup identifiers are equal across widths, differ across row counts, and differ from those of `new` (the patch's
   own test in `ipir-native-client`, and again at the production profile).
2. One request built against a 2,048 × 2,048 table is accepted unchanged by it and by a 2,048 × 4,096 table whose
   first 2,048 columns hold the same cells; both answers decode to the true cells, and the wide table's first block
   has the same masks and answer bytes as the narrow table.
3. A request's bytes are identical at 2,048, 4,096, 8,192 and 16,384 columns, at 2,048 and 8,192 rows.
4. Upstream's noise report and certificate script, at the eleven recorded tables from 2,048 × 2,048 to 32,768 ×
   32,768, certify decoding failure below 2^-128 for those tables, with the bounds recorded on 2026-11-24; the
   worst-case screen bounds the query term for any cells of those shapes. Neither is a certificate for a table with
   other cells.
5. An independent cryptographic review, and the question put to upstream's maintainers: open. Until both answer, the
   setup without the column count is UmbraDB's assumption, stated here.

## The faster block compile (0002)

The change is the NVIDIA benchmark's patch 0002 (`midnight-experiments/ipir-benchmark-nvidia`, commit `d400e43b`, its
pull request 4, since merged into its `main` with the patch unchanged), whose notes,
`ipir/patches/0002-faster-block-compile.md` there, explain each change and why the output words stay the same. The
benchmark replaces the functions in place; here each replaced function or statement stays as upstream wrote it under
`#[cfg(not(feature = "fast-block-compile"))]`, and the benchmark's version is under `#[cfg(feature =
"fast-block-compile")]`. Code that replaces nothing (`lazy_ntt`, `compile_fast_owned`, the three-prime reconstruction,
the scratch-row ring FFT stage) is compiled with the feature only.

- **The switch.** `reinspiring`'s feature `fast-block-compile` is off by default, so the vendored crates build
  upstream's code unless a crate asks for it; `ipir-sp` forwards it. The crate that builds the server turns it on: until
  the server's add-on exists, `../checks/` does by default, and `--no-default-features` there is upstream's compile.
  Cargo turns a feature on for every crate of one build, so a crate that must keep it off is built by a command of its
  own.
- **Both builds are tested.** Upstream's tests of `reinspiring`, `ipir-native-client` and `ipir-sp` run without and
  with `--features reinspiring/fast-block-compile`. The benchmark's new tests compare each new routine word for word
  with the code it replaces: `lazy_ntt`'s transforms with spiral-rs's, the reconstructions with the division formula,
  `public_dot` with spiral-rs's path at production shapes, `decompose` with the `i128` definition for every admitted
  profile, and `tau_coeffs` with the general loop (these run with the feature: without it each function is the code it
  would be compared with); and the ring FFT's handling of a longer row, against fixed values (in both builds).
  `../checks/tests/pack_digest.rs` hashes every word of one column block's compile at 2,048 to 32,768 rows and three
  cell streams, and of five cases beside them: cells of all zeros and all `0xFFFF`, and a one-mask profile, whose
  final mask, leftover, server's answer and wallet's decoding go through the two-prime reconstruction, each with a
  request and a whole build's answer. Both builds must give the digests the build without the feature wrote
  (`../checks/expected/pack-digests.json`).
- **What the server's compile handles.** The table's cells (public data the server built), the public setup and the
  masks it expands to. The server holds no client secret. In the production profile (two masks) the server's answer
  does not reach the reconstruction below either; in a one-mask profile it can, with the key bodies a request uploads,
  which are ciphertexts.
- **Two changed functions also see a wallet's secret**, in `reinspiring`, which the client uses too:
  - the two-prime reconstruction (`LiftContext::reconstruct_two`), reached by `NativeRequest::prepare_decode` →
    `NativeDecoder::prepare_request` → `LiftContext::sum_cached`, on products of the masks with the request's secret.
    The benchmark's notes name it.
  - `tau_coeffs`, called on the secret's coefficients when a request's packing keys are made
    (`NativeKeys::generate_one_key`, `generate`) and in the two-mask decryption. The benchmark's notes do not name it.

  In both, a variable-time `%` becomes masks or a Shoup multiply and a branch-free select. No division that depends on
  the data is left, but neither version is a constant-time guarantee. **A client build, and any build that holds a
  wallet's secret, keeps the feature off** and runs upstream's code: the wallet's WebAssembly must not turn it on, and
  must not be built in one Cargo command with a crate that does. The stock code stays in the tree for that build.
  `reinspiring` does not compile for `wasm32` with the feature on (a `compile_error!` that says why), so the
  WebAssembly cannot be built with it by mistake; a native client build is kept apart by its own Cargo command.

## Compile one block (0003)

Upstream builds a table whole: `NativeServer::build_with_concurrency` makes, for each column block, the hints (one
`LiftContext::public_dot` of a column's `rows / d` polynomials with the setup's query polynomials, per column) and then
the packing state (`NativePreprocessed::build_two_mask`, or `build` for a one-mask profile), and re-tiles the cells for
the host's scan (`PreparedU16Query::interleave_columns` on bands of 16 columns, where
`PreparedU16Query::supports_interleaved`). All of a block's compiled state reads only its own columns, the query
polynomials and the packing setup. The patch calls the same functions for one block, and adds what upstream keeps
private, putting blocks into a table:

- `NativeServer::block_hints(setup, cells)`: one block's hints. `NativeServer::compile_block(setup, cells)`: the
  hints and then the packing state, as a `NativeServerBlock` that keeps the block's cells, its setup identifier, its
  row count and its timing.
- `NativeServer::from_blocks(setup, blocks)`: a table of those blocks, in order; `replace_block(index, block)` replaces
  one block of a table and touches no other; `push_block(wider setup, block)` adds one at the end. Each refuses a
  block compiled for another setup identifier or row count.
- Hidden read-only accessors for comparing tables: `NativeServer::stored_cells()` and
  `NativeServerBlock::preprocessed()`, compiled for the crate's tests and with `ipir-sp`'s feature `checks` only, which
  `../checks/` turns on; and `NativeServer::preprocessed()`, in every build, since the server's add-on's tests compare
  a whole build with its own table through it.

A block compiled with a one-block setup equals that block of a wider table only because of 0001: the setup without the
column count gives the same identifier, query polynomials and packing setup at every width. With upstream's `new`, the
identifier hashes the width, so `from_blocks` refuses a block compiled for another width and `push_block` refuses the
wider setup. The patch's own test uses `NativePreprocessed::matrix()` from 0002, so 0003 needs 0002 to build.

The re-tiling in `from_blocks`, `replace_block` and `push_block` runs only where the host's scan uses tiles (x86-64
with AVX-512 VNNI). So that it runs on every host, the patch's own test forces each layout in turn on its thread (a
switch in `NativeServer::interleaves` compiled for tests only): blocks put together, a block replaced and a block added
are laid out as a whole build laid out in that layout, and answer as it does. Read against
`PreparedU16Query::interleave_columns`, a block is a whole number of 16-column bands, so re-tiling its region equals
re-tiling the table.

## Take records back (0004)

Upstream answers a request in three stages, all inside `NativeServer::respond`: it reads the request (its length,
magic and setup identifier, the packing keys, the query lifted to q), runs the first pass over every cell, then packs
each column block's part of the first pass with that block's compiled state and encodes the answer. The patch cuts
`respond` into those stages, with upstream's lines, and adds a step between the last two:

- `NativeServer::read_request(bytes)` gives a `NativeServerRequest`; `first_pass(&request)` one `u64` word a column;
  `pack_response(&request, &first_pass)` the answer and the packing and serialization timings. `respond` is the three
  in turn and gives the bytes it gave before the patch (`../checks/expected/respond-digests.json`, written by the
  code before it).
- `take_back(&request, &mut first_pass, &changes)`, each change a `NativeCellChange { row, col, before }`: the
  cell's position in the table and its value at the earlier state.

**The arithmetic.** The query words are the request's 49-bit coefficients shifted up to canonical words of `[0, q)`,
q = 2^54. For each column c the first pass gives `first_pass[c] = Σ_r query[r] · cell[r][c] mod q`: the sum is taken
in `u64` words, wrapping (modulo 2^64), and reduced by `& (q − 1)`; q divides 2^64, so that is the sum modulo q. (The
AVX-512 VNNI kernels sum byte products of the query's signed radix-256 digits and give the same words, as upstream's
kernel tests show.) A cell at (r, c) whose value was `before` and is `now` adds `query[r] · (now − before)` to column
c's word, so for each changed cell

```text
first_pass_then[c] = (first_pass_now[c] − query[r] · (now − before)) mod q
```

computed as `query[r].wrapping_mul(now.wrapping_sub(before))`, a `wrapping_sub` and `& (q − 1)`: exact, word for
word, and canonical, as the packing requires.

- **The value now is read from the table**, wherever its layout keeps it: column-major, or the 16-column tiles of the
  VNNI scan (x86-64 only), and one byte a cell for 8-bit storage. The caller names each changed cell once, with its
  value at the earlier state: zero for a cell written since (an empty cell is zero), its earlier value for a cell
  changed in place (a first coin's spent time, a generation group's leaf). A cell written since and then changed in
  place is named once, with zero. A build with debug assertions refuses a cell named twice; a release build does not
  look for repeats (it would cost a set of the changes) and takes such a cell back twice. A table layer that merges
  the changes of several heights into one list removes repeats itself, keeping each cell once with its value at the
  height answered for.
- **Checks.** Every change's row, column and value range is checked before any word is written, so a refused call
  leaves the first pass as it was. A first pass of another width, and a request read for another setup identifier or
  row count, are refused. An empty list returns at once.
- **Cost.** One table read and one multiply-add a change; from 2^17 (131,072) changes on, the table reads run in
  parallel and the words are then corrected in one pass. The table is not copied. On an Apple M4 Max (16 cores,
  2026-11-26, `../checks/examples/take_back_time.rs`), at 8,192 × 20,480 cells: 1,000 changed cells in 4 µs; 100,000
  in 0.38 ms as appended records and 0.70 ms scattered; 1,000,000 in 2.1 and 3.6 ms; against 2.5 to 2.7 ms for the
  first pass of the whole table. Below 2^17 changes the serial path was the faster (at 4,096 changes 0.014 ms against
  0.15 ms in parallel, at 65,536 0.24 against 0.59 ms); at 2^18 the two were even for records and the parallel path
  nearly twice as fast for scattered cells.
- **Only on `NativeServer`.** There is no form of `take_back` without the table: it reads each cell's value now
  where the table's layout keeps it. A table kept outside `NativeServer`, as the server's add-on keeps its own, takes
  cells back by the formula above with its own reads, and needs its own tests of them.
- **Not in it.** Heights, files and the window of heights belong to the table layer; packing a block with its
  compiled state of an earlier height is the next patch. For a column block whose cells did not change, an answer
  packed from the taken-back first pass with the current compiled state is the earlier table's answer, byte for byte;
  a block that changed needs its compiled state of then.

The patch's own test (`take_back_tests` in `ipir-sp/src/native.rs`) forces both scan layouts and both storages on any
host, by laying a built table's cells out again; `../checks/tests/take_back.rs` checks the production profile on the
layout the host picks.

## Answer with a chosen matrix (0005)

Upstream packs every column block of an answer with the table's own compiled state, the one `NativePreprocessed` it
keeps a block (both packing masks and the compiled matrix, d × ℓ·d words). To answer at an earlier height, the blocks
that changed since are packed with their states of then; the first pass comes from the current cells with the cells
written since taken back (0004). The patch adds:

- `pack_blocks(setup, request, first_pass, blocks)`: upstream's packing and encoding lines from `respond`, with the
  state of each block given: block `i` is packed with `blocks[i]` from the first pass's words `i·d..(i+1)·d`, and
  `blocks.len()` blocks are answered (a table that grew since answers only the blocks it had). The header carries the
  setup identifier and the request's SHA-256, as upstream's; with 0001 the identifier is the same at every width, so a
  table answers at the width it had. It takes no `NativeServer`, so a table kept outside it (the server's add-on keeps
  each block's cells and `NativePreprocessed` itself) answers through it.
- `NativeServerRequest::read(setup, bytes)`: 0004's `read_request` without the table, and `query()` and
  `prepared_query()`, the request's query as the first pass and taking back use it.
- On `NativeServer`, built on those: `pack_response` (the same bytes, `pack_blocks` over its own states);
  `pack_response_with(request, first_pass, changes, chosen)`, where `chosen[i]` is block `i`'s state or `None` for the
  table's own and `changes` are the cells taken back from the first pass; `respond_earlier(bytes, changes, chosen)`,
  the whole answer at an earlier state (read, first pass, 0004's taking back, the chosen states); `packing_state(index)`;
  and `replace_block` now hands back the state it replaces.
- **`None` is refused for a block that changed.** Both `pack_response_with` and `respond_earlier` refuse the table's
  own state for an answered block that has a change whose earlier value is not the cell's value now, naming the block
  and the cell: its cells are not those of then, so neither is its packing state, and an answer packed with the current
  one decodes to other cells with nothing to show it. A cell named at its value now does not count, a block given a
  state is not read, and a block the earlier state did not have is not answered. `pack_blocks` takes every block's
  state as given and checks none of this.
- `packing_state_to_bytes(setup, state, label)` and `packing_state_from_bytes(setup, bytes, label)`: a block's state
  stored apart from the table. The bytes are a header, then `reinspiring::prepared_native::write` of the one block
  (upstream's format for a separate packing service: the packing setup's identifier, both masks, the matrix as signed
  32- or 64-bit words whatever the host stores, and a one-mask profile's leftover). The header gives `IPSPBLK1`, the
  public setup identifier, the SHA-256 of the label, the rows, the masks a column, the packing parameters' encoding
  (then zeros to a multiple of 8 bytes), the payload's length, and the SHA-256 of all the header before it and of the
  payload. A state is refused with the reason when it belongs elsewhere: another profile, another row count, another
  setup identifier, another label, cut short, with bytes after it, a padding byte that is not zero, or damaged. The
  stored form is canonical: one state and one label give one sequence of bytes. Upstream's reader then checks its own
  magic, the packing setup's identifier and the masks; it takes a memory mapping, which `ipir-sp` (no `unsafe`) makes
  anonymous and fills with the payload, one copy. At the production profile a block's state is 33,587,488 bytes (a
  232-byte header).

**What ties a stored state to its block: the label.** Every table has the same seeds (32 zero bytes), and 0001 leaves
the column count out of the setup identifier, so the identifier and the packing setup are functions of the profile and
the row count alone: five of the six starting tables have 2,048 rows and share one. Without the label, the header tells
apart profiles and row counts, and nothing else: a state of another block, of another table of the same rows, or of
the same block at another height is read without error, and the answer it packs decodes to other cells. The label is
what tells them apart. The table layer gives the table's name, the block's index and the height the state belongs to
(or a digest of them), and reads each state back under the label it expects; an empty label is refused. The check
holds as far as the table layer names states rightly; a seed per table would give every table its own identifier
again, and is not done.

**Why the states of several heights mix in one answer.** The request's packing keys are prepared once, on the first
block's state, and used for every block, as upstream does with block 0's. `NativePreprocessed::prepare_keys` reads
only the state's packing setup identifier, its parameters and whether it has a second mask (and, in a one-mask
profile, its lift context, made from d and q); never a block's masks, matrix or leftover. So the prepared keys are the
packing setup's, the same for every block of one table at every height; a state of another setup is refused by
`prepare_pack`'s own check of the identifier.

**What a read-back state is.** The same words as the state written, so the same answers; its matrix stays signed 32-bit
words in the mapping, where a compile on an AVX-512 VBMI host would bit-pack it to 27 or 28 bits (the answers are the
same; the state takes 33.6 MB there instead of about 28.3 MB).

**Cost.** On an Apple M4 Max (16 cores, a shared machine at a load average of 6 to 8, 2026-11-26,
`../checks/examples/chosen_state_time.rs`, medians of 9, with the label and the refusal of a changed block's own state):
an answer at an earlier state with 100,000 cells taken back and 1 or 3 blocks packed with chosen states took
4.8 to 4.9 ms at 8,192 × 20,480 against 4.4 ms for the current state, and 11.4 to 11.5 ms at 14,336 × 34,816 against
11.1 ms; the difference is the taking back, and packing with chosen states costs what packing with the table's own does.
A block's state: written to bytes in 98 to 105 ms (upstream's writer: `to_compiled`, then a word at a time), its file
read in 6 ms cold and 2.8 ms warm, made a state again in 56 to 58 ms, of which 54 to 56 ms is the SHA-256 of the header
and the payload (the `sha2` crate hashes in software on aarch64 unless its `asm` feature is on; on x86-64 it uses the
SHA instructions it finds).

**Not in it.** Which blocks differ at a height, the files on disk and their cache, the window of heights and the
refusal of a height outside it belong to the table layer; the add-on's interface to these calls is its own.

The patch's own test (`chosen_state_tests` in `ipir-sp/src/native.rs`, d = 16, a two-mask and a one-mask profile)
follows a table through three states and answers the two earlier ones from the last; `../checks/tests/chosen_states.rs`
does it at the production profile at 2,048 and 8,192 rows.

## Taking the copy again from a newer upstream

1. Put the new commit in `apply.sh` and in `../vendor/ORIGIN.md`.
2. `rm -rf ../vendor/ipir-sp && ./apply.sh <clone or URL of ipir-sp> ../vendor/ipir-sp`.
3. A patch that no longer applies stops the script (exit 1) with `git apply`'s error. Make the same change by hand in
   a fresh archive of the new commit, write the patch again as a unified diff with `a/` and `b/` prefixes relative to
   `vendor/ipir-sp/` (for example `git diff --no-index`), keep its number, and run step 2 again. A patch upstream has
   taken is refused as already applied: remove it, and its row here.
4. Start `../Cargo.lock` again from upstream's root lock at the new commit, as `../vendor/ORIGIN.md` describes.
5. Run the crates' tests in both builds of 0002 and the checks (`../README.md`), then `../vendor/check-copy.sh`.

`apply.sh` refuses a destination that already holds files: it never applies a patch to a tree twice.
