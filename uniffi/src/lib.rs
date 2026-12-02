//! The IPIR+SP client for Android and the platform round trips: the UniFFI layer of `pir.rs` (load masks, make a
//! request, decode the answer). The iOS library, `../../mobile/`, includes the same `pir.rs` and adds the keys, the scan
//! and the ledger's functions; it is a workspace of its own because the ledger needs a newer toolchain than this one.

uniffi::setup_scaffolding!();

mod pir;

pub use pir::*;
