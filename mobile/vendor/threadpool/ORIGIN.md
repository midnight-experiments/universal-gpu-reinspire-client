<!-- Where mobile/vendor/threadpool comes from, and the one change made to it. -->
# threadpool 1.8.1, with the size of `blst`'s pool settable

The crate `threadpool` 1.8.1 from crates.io (MIT or Apache-2.0; `LICENSE-MIT`, `LICENSE-APACHE`), as cargo unpacks
it: `Cargo.toml` (cargo's normalized copy), `CHANGES.md`, the two licences and `src/lib.rs`. The `.crate` file's
SHA-256 is `d050e60b33d41c19108b32cea32164033a9013fe3b46cbd4457559bfbf77afaa`, the checksum `mobile/Cargo.lock` held
for it. `mobile/Cargo.toml` takes it in place of the crates.io crate with `[patch.crates-io]`.

## The change (`src/lib.rs` only)

`set_default_pool_threads(n)`, and `ThreadPool::default()` made to read the count it sets and to remember each pool it
makes. Nothing else changes: with no call to `set_default_pool_threads`, `default()` makes a pool of one thread per CPU
as before.

Why: `blst` (through `midnight-curves`) runs the prover's multi-scalar multiplications on a pool it makes once with
`ThreadPool::default()` and keeps private, so the number of threads it uses is the number of CPUs whatever the caller
wants. The library's `prove` (feature `prover`) sizes `rayon`'s pool for the rest of the prover's work, and calls
`set_default_pool_threads` so that `blst`'s pool has the same size. `blst` splits each multiplication into at most as
many jobs as its pool's `max_count()`, which the call sets at once.

A build prints two warnings for this crate (a trait object without `dyn`, the deprecated `compare_and_swap`): they are
the published code's, which cargo shows for a path crate and hides for a registry one. They are left as they are.
