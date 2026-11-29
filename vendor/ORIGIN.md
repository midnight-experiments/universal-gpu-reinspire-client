# Origin of `vendor/ipir-sp/`

The folders under `vendor/ipir-sp/` are copies of five crates of IPIR+SP, the private information retrieval scheme of
the Zcash wallet services, with the local patches of `../patches/` applied.

| | |
|---|---|
| Repository | `https://github.com/valargroup/ipir-sp` |
| Commit | `791b5287a26e4fe021f6f1a8fe70b7ab23849787` (2026-11-04, "ci: use GitHub-hosted runners for Rust checks (#45)"), crate `ipir-sp` 0.1.0-rc.8 |
| Copied with | `git archive 791b528 inspiring reinspiring ipir-native-client ipir-sp simplepir-kernel \| tar -x`, then the paths below left out and the patches applied: `../patches/apply.sh` |

## Crates and the licence each declares

| Crate | Version | `license` in its `Cargo.toml` | Licence files it ships |
|---|---|---|---|
| `inspiring` | 0.1.0-rc.3 | `MIT OR Apache-2.0` | `LICENSE-MIT`, `LICENSE-APACHE` |
| `reinspiring` | 0.1.3-rc.1 | `MIT OR Apache-2.0` | none |
| `ipir-native-client` | 0.1.0-rc.1 | `MIT OR Apache-2.0` | `LICENSE-MIT`, `LICENSE-APACHE` |
| `ipir-sp` | 0.1.0-rc.8 | `MIT OR Apache-2.0` | none |
| `simplepir-kernel` | 0.1.0-rc.4 | `MIT OR Apache-2.0` | none |

The repository has no licence file at its root. Each crate is published on crates.io at the version copied here,
under the `license` its manifest declares, and not yanked; the copy is used on those terms. The published packages
hold the copy's files (checked 2026-11-26, as "When upstream cannot be reached" below shows): each `.crate` file's
SHA-256 equals the checksum crates.io's index records for it; every file of the copy is in its package with the same
bytes, the package's `Cargo.toml.orig` standing for the copy's `Cargo.toml` (cargo rewrites the published
`Cargo.toml` and keeps the original beside it); and a package's other files are the paths left out below and cargo's
own (`.cargo_vcs_info.json`, `Cargo.lock`). The packages were made from upstream commits `35069f1e` (`inspiring`,
`reinspiring`, `simplepir-kernel`), `9e4048de` (`ipir-native-client`) and `e6e288c2` (`ipir-sp`), as each package's
`.cargo_vcs_info.json` records, not from `791b528`; their files are the same.

`LICENSE-MIT` and `LICENSE-APACHE` next to this file are the files `inspiring` and `ipir-native-client` ship
(identical in both), for the three crates that ship none. The copyright line, "inspiring contributors", is the only one
upstream wrote for its own code; the repository's `NOTICE` gives it for all five crates, as these files do. Upstream's
`LICENSE-APACHE` is the Apache License 2.0 notice, written twice, not the licence's full text; the full text of the same
licence is this repository's `LICENSE`.

### Code of another project in the copy

`ipir-native-client/src/bits.rs` ("Bit-packing helpers ported from YPIR") holds code of YPIR
(`https://github.com/menonsamir/ypir`, `src/bits.rs`), which is under the MIT licence with its own copyright line,
"Copyright (c) 2024, Samir Menon": `write_bits` is YPIR's with its comments removed, and `read_bits` differs in style
only. Upstream names neither that licence nor its holder. The MIT licence asks that its notice go with every copy, so
`LICENSE-YPIR-MIT` next to this file is YPIR's `LICENSE` (at `a73e550a`) and the repository's `NOTICE` names it.
`ipir-sp/src/bits.rs` only re-exports that file.

The rest of the copy was searched for code of another origin (2026-11-26): for the words that name one ("ported",
"adapted", "based on", "derived from", "copied from", "taken from", "borrowed"), for copyright, licence and SPDX lines,
and by comparing every Rust file, as runs of equal lines and as shared token sequences, with YPIR (`a73e550a`), Google's
InsPIRe reference (`google/private-membership`, `research/InsPIRe`, at `25b2fa3e`, MIT, which `inspiring/README.md`
says the crate is cross-checked against) and `valar-spiral-rs` 0.5.3-rc.1. Nothing else was found. The modules that
say they follow the shape of YPIR's or InsPIRe's code (`simplepir-kernel/src/chunked.rs` and `avx512.rs`,
`inspiring/src/automorph.rs`) share isolated lines with them (signatures, `spiral-rs` calls, one public test seed), not
code.

## What was copied and what was left out

Every file the commit tracks in the five crate folders, except:

- `inspiring/bench/`, `ipir-sp/bench/` (benchmark reports);
- `inspiring/fuzz/`, `reinspiring/fuzz/` (separate cargo-fuzz workspaces, which this repository does not run; among
  their targets, `reinspiring/fuzz/fuzz_targets/native_wire.rs` fuzzes the parsing of the requests and answers whose
  bytes cross the network, a wallet's decoding of an answer included);
- `inspiring/Makefile`, `inspiring/.cargo/` (its `config.toml` holds a comment only), `inspiring/Cargo.lock` (unused
  inside a workspace).

Kept: sources, tests and their fixtures, benches and examples (the manifests name them), the Python reference oracles
and the security certificate checker under `tools/` (the unit tests of `reinspiring` run
`tools/python-oracle/native_reference.py` with `python3`), and each crate's README, SECURITY, SPEC and other notes.
Upstream's Python test suites are kept and not run here: the oracles' tests need packages from PyPI (`sympy`,
`pytest`, `hypothesis`, which upstream installs with `uv`), and the certificate checker's tests read upstream's
`bench-results/`, which is not copied. The
repository's other folders (`nullifier-pir`, `bench-results`, `plans`, `docs`, `scripts`, its CI) are not copied, so
some links in the copied documents point to files that are not here.

## Local changes

The patches under `../patches/`, nothing else. Each is a unified diff against upstream's files, listed with what it
changes and why in `../patches/README.md`:

- `0001-setup-without-columns.patch`: `ipir-native-client` gains `NativePublicSetup::new_without_columns`, a setup
  identifier that does not hash the column count.
- `0002-faster-block-compile.patch`: `reinspiring` gains the feature `fast-block-compile` (off by default; `ipir-sp`
  forwards it), a faster CPU compile of a column block with the same output words, taken from the NVIDIA benchmark's
  patch 0002 (`midnight-experiments/ipir-benchmark-nvidia` at `d400e43b`); upstream's code stays for the build without
  it.
- `0003-compile-one-block.patch`: `ipir-sp` gains `NativeServer::compile_block` and the calls that put separately
  compiled column blocks into a table (`from_blocks`, `replace_block`, `push_block`), and the feature `checks` (two
  read-only accessors that only UmbraDB's checks use).
- `0004-take-records-back.patch`: `ipir-sp`'s `NativeServer::respond` is cut into its stages (`read_request`,
  `first_pass`, `pack_response`), with the same output, and `NativeServer::take_back` takes changed cells back from a
  first pass.
- `0005-answer-chosen-matrix.patch`: `ipir-sp` gains `pack_blocks`, which packs each column block of an answer with the
  packing state chosen for it, `NativeServer::respond_earlier`, the answer at an earlier state, and
  `packing_state_to_bytes` / `packing_state_from_bytes`, a block's packing state written to bytes under a label and
  read back; it adds `memmap2` (already in the lock, through `reinspiring`) to `ipir-sp`'s dependencies.

`check-copy.sh` (below) finds the copy equal to a fresh archive of the commit, less the paths left out above, with
those patches applied.

Differences in how the crates are built here, all outside the copied files:

- They are members of the workspace `../Cargo.toml`, which supplies the `spiral-rs` workspace dependency with
  upstream's pin (`valar-spiral-rs =0.5.3-rc.1`), upstream's release profile (opt-level 3, thin LTO, one codegen
  unit), and its `overflow-checks = false` for `valar-spiral-rs` in dev builds. Upstream's `release-with-debug`
  profile is not carried.
- `../Cargo.lock` is upstream's root `Cargo.lock` at this commit, less the 20 packages only `nullifier-pir` needed. No
  package was added and no version or checksum changed (`check-sources.sh`, below, shows it); `ipir-sp`'s entry lists
  `memmap2`, which patch 0005 adds to its dependencies.
- Toolchain 1.92.0 (`../rust-toolchain.toml`) instead of upstream's 1.89.0; on it the crates build and pass the tests
  the workflow runs: with their default features, with every feature as upstream's own workflow runs them (only then
  are `ipir-sp`'s tests of the native server and client and upstream's recorded wire vectors of the native client
  compiled), and upstream's ignored degree-2,048 round trip.

## Checking the copy

```sh
native/ipir-sp/vendor/check-copy.sh <clone of ipir-sp, or https://github.com/valargroup/ipir-sp.git>
```

It has `../patches/apply.sh` build the tree afresh (the commit's archive, less the paths left out, with the patches
applied) in a scratch folder, prints the paths left out and the patches applied, and exits 0 when the copy equals that
tree (every path, its contents, file type and executable bit) and 1 when anything differs or a patch does not apply. So
a change to the copy that no patch makes fails, and so does a patch file that no longer matches the copy. No name is
skipped: a Finder `.DS_Store` in a working tree fails it too, so delete one before running it there. The workflow
`.github/workflows/ipir-sp.yml` runs it on every change under `native/ipir-sp/`.

## When upstream cannot be reached

The copy check needs upstream's repository to serve the pinned commit: when it cannot, the check exits 2 and every
change under `native/ipir-sp/` fails its `copy` job. The five crates on crates.io hold the same files (above), so they
are a second source to compare the copy with, by hand, for each crate and version of the table above:

```sh
# in an empty folder; <ab>/<cd> are the crate name's first and second pairs of letters
curl -fsSL -o <crate>.crate https://static.crates.io/crates/<crate>/<crate>-<version>.crate
curl -fsSL https://index.crates.io/<ab>/<cd>/<crate>   # the line of <version>: its "cksum"
shasum -a 256 <crate>.crate                             # equals that "cksum"
tar -xzf <crate>.crate
cmp <crate>-<version>/Cargo.toml.orig native/ipir-sp/vendor/ipir-sp/<crate>/Cargo.toml
diff -r -x Cargo.toml -x Cargo.toml.orig -x .cargo_vcs_info.json -x Cargo.lock \
  <crate>-<version> native/ipir-sp/vendor/ipir-sp/<crate>
```

`cmp` reports nothing, and `diff` only the paths left out above, as "Only in" the package. This checks the copy
against what upstream published, not against the commit; a later copy with local changes compares the same way after
those changes are made to the packages' files.

## Where the packages come from

```sh
native/ipir-sp/vendor/check-sources.sh [<clone of ipir-sp, or https://github.com/valargroup/ipir-sp.git>]
```

`cargo --locked` proves that `../Cargo.lock` fits the manifests, not where its packages come from; this script checks
that. It exits 1 when a package of the lock comes from anywhere but the crates.io registry or has no checksum, when a
package without a source is not a crate of the workspace, when a manifest of the workspace has a `[patch]` or
`[replace]` section, or when a Cargo configuration folder (`.cargo/`) is in the workspace, in `native/` or at the
repository's root, where cargo reads one when it builds here (one can replace a source). Given upstream, it also takes
upstream's root `Cargo.lock` at the pinned commit by its hash, fails when a package of both locks has another checksum
here, and lists the registry packages one lock has and the other does not: today the 17 that only `nullifier-pir`
needed, on upstream's side. A Cargo configuration outside the repository (`$CARGO_HOME/config.toml`) is the builder's
and is not checked. The workflow runs it beside the copy check.

## Taking a new copy

To move to a newer upstream commit: update the commit in this file, in `../patches/apply.sh` and in `check-sources.sh`,
remove `vendor/ipir-sp/` and run `../patches/apply.sh <upstream> vendor/ipir-sp` (it archives the five folders, removes
the paths left out and applies the patches; `../patches/README.md` says what to do with a patch that no longer applies),
start `../Cargo.lock` again from upstream's root lock at that commit (pruned the same way), and run the crates' tests
and the checks of `../checks/`.
