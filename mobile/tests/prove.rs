//! `prove` (feature `prover`) on two synthetic unproved transactions without their proving material: each is read,
//! and the refusal names the files its proofs need. The transactions (`tests/prove/`) are project 00068's phase 1
//! baseline (`baseline/transactions/`, made by `make-transactions.mjs` with `@midnightntwrk/ledger-v9` 1.0.2 from
//! made-up keys, public by design): a Zswap transfer of one input and two outputs (SHA-256 `48c40b14…`) and a Dust
//! spend paying its own fee (`116d1d73…`). Proving them, with the material, is measured by `prove-bench` and verified
//! outside this repository by the native ledger verifier.
#![cfg(feature = "prover")]

use ps_client::{MaterialFile, ProvingMaterial, PsError, prove};

fn refusal(file: &str, material: Vec<MaterialFile>) -> String {
    let bytes = std::fs::read(format!("{}/tests/prove/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    match prove(bytes.into(), ProvingMaterial::new(material).unwrap(), 2) {
        Err(PsError::Failed { reason }) => reason,
        Ok(_) => panic!("{file} was proved without its material"),
    }
}

#[test]
fn a_dust_spend_without_material_names_the_dust_files() {
    assert_eq!(
        refusal("dust-spend.unproven.bin", vec![]),
        "the proving material lacks dust/10/spend.bzkir, dust/10/spend.prover, dust/10/spend.verifier"
    );
}

#[test]
fn a_zswap_transfer_without_material_names_the_zswap_files() {
    let reason = refusal("zswap-transfer.unproven.bin", vec![]);
    for name in ["zswap/10/spend.prover", "zswap/10/output.prover"] {
        assert!(reason.contains(name), "{reason}");
    }
}
