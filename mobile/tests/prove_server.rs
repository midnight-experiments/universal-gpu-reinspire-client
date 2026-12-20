//! The two synthetic test transactions, proved, verified natively by the ledger crate, which is not the prover: each is
//! read as a proved transaction and is well formed against its synthetic ledger state at the time the state was made
//! for, its proofs verified against the verifier keys the ledger embeds (the Dust spend's too, which the ledger
//! package's WebAssembly does not verify), and refused with one byte changed in its middle.
//!
//! - The library's own proved copies (`tests/prove/*.proved.bin`, from `prove`) are always checked.
//! - The copies proved at a proof server (`ProofServerRequests`, through the Android wallet's `ProofServer`; written by
//!   its `ProofServerLiveTests`) are read from the folder `PROVED_AT_SERVER` names, and skipped without it.
//!
//! The states (`tests/prove/<kind>.state.bin`) and the times are project 00068's phase 1 baseline, as the unproved
//! transactions (`baseline/transactions/`, `transactions.json`'s `verifyAt`): made-up keys, public by design. Built with
//! the Android build's feature `proof-server` only, as the proof server is the Android wallet's.
#![cfg(feature = "proof-server")]

use base_crypto::time::Timestamp;
use ledger::structure::{LedgerState, ProofMarker, Signature, Transaction};
use ledger::verify::WellFormedStrictness;
use serialize::tagged_deserialize;
use storage::db::InMemoryDB;
use transient_crypto::commitment::PureGeneratorPedersen;

type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

/// The time each state was made for: `2026-12-01T00:00:10.000Z` and `2026-12-08T00:00:35.000Z`.
fn tblock(kind: &str) -> Timestamp {
    Timestamp::from_secs(if kind == "dust-spend" { 1_796_688_035 } else { 1_796_083_210 })
}

fn state(kind: &str) -> LedgerState<InMemoryDB> {
    let bytes = std::fs::read(format!("{}/tests/prove/{kind}.state.bin", env!("CARGO_MANIFEST_DIR"))).unwrap();
    tagged_deserialize(&mut bytes.as_slice()).unwrap()
}

/// Whether `bytes` is a proved transaction that is well formed against `kind`'s state; the refusal otherwise.
fn verdict(kind: &str, bytes: &[u8]) -> Result<(), String> {
    let tx: Proved = tagged_deserialize(&mut &bytes[..]).map_err(|e| format!("not read: {e}"))?;
    let mut strictness = WellFormedStrictness::default();
    strictness.enforce_balancing = kind == "dust-spend";
    tx.well_formed(&state(kind), strictness, tblock(kind)).map(|_| ()).map_err(|e| format!("not well formed: {e:?}"))
}

fn check(source: &str, kind: &str, bytes: &[u8]) {
    verdict(kind, bytes).unwrap_or_else(|e| panic!("{source} {kind}: {e}"));
    let mut changed = bytes.to_vec();
    changed[bytes.len() / 2] ^= 1;
    let refusal = verdict(kind, &changed).expect_err(&format!("{source} {kind}: a copy with its middle byte changed was accepted"));
    let refusal: String = refusal.chars().take(120).collect();
    println!("VERIFY {source} {kind} ({} bytes): well formed, its proofs verified; its middle byte changed, refused ({refusal})", bytes.len());
}

#[test]
fn the_librarys_proved_test_transactions_are_well_formed() {
    for kind in ["zswap-transfer", "dust-spend"] {
        let bytes = std::fs::read(format!("{}/tests/prove/{kind}.proved.bin", env!("CARGO_MANIFEST_DIR"))).unwrap();
        check("the library's prover", kind, &bytes);
    }
}

#[test]
fn the_test_transactions_proved_at_a_proof_server_are_well_formed() {
    let Ok(folder) = std::env::var("PROVED_AT_SERVER") else {
        println!("PROVED_AT_SERVER is not set: the copies proved at a proof server are not checked");
        return;
    };
    for kind in ["zswap-transfer", "dust-spend"] {
        let bytes = std::fs::read(format!("{folder}/{kind}.proved.bin")).unwrap();
        check("a proof server", kind, &bytes);
    }
}
