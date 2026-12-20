//! A dApp's circuit (`checkCircuit`, `proveCircuit`; feature `prover`) on the example dApp's counter (spec 00102,
//! Compact 0.36.1: ZKIR v3), and the ledger's verdict on the calls that carry the library's proofs. The fixtures
//! (`tests/circuits/`) are made by `tests/node/circuit-reference.mts`, which runs the dApp's own deploy and three
//! `increment` calls through midnight-js with the library as the wallet's prover: each check and proof the dApp asked
//! (its preimages, from made-up inputs), the checks of the ledger's ZKIR v3 package (`@midnightntwrk/zkir-v3` 3.2.1),
//! the deploy and the calls as submitted (the library's proof, the same with one byte changed, the package's proof),
//! the counter's `increment` key material and the parameters of its size (`bls_midnight_2p6`). Nothing here is a
//! wallet's secret.
#![cfg(feature = "prover")]

use ps_client::check::contract_call_verdicts;
use ps_client::{
    CircuitMaterial, MaterialFile, ProvingMaterial, PsError, check_circuit, circuit_rows, is_wallet_circuit,
    parameters_file, prove_circuit,
};
use serde_json::Value;
use std::sync::Arc;

fn file(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/circuits/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn reference() -> Value {
    serde_json::from_slice(&file("reference.json")).unwrap()
}

fn hex(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap()).unwrap()
}

fn calls(reference: &Value, kind: &str) -> Vec<Value> {
    reference["calls"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == kind)
        .cloned()
        .collect()
}

fn increment() -> CircuitMaterial {
    CircuitMaterial {
        ir: file("increment.bzkir"),
        prover_key: file("increment.prover"),
        verifier_key: file("increment.verifier"),
    }
}

fn parameters() -> Arc<ProvingMaterial> {
    ProvingMaterial::new(vec![MaterialFile {
        name: "bls_midnight_2p6".into(),
        bytes: file("bls_midnight_2p6"),
    }])
    .unwrap()
}

fn reason<T: std::fmt::Debug>(result: Result<T, PsError>) -> String {
    match result {
        Err(PsError::Failed { reason }) => reason,
        Ok(value) => panic!("taken: {value:?}"),
    }
}

#[test]
fn the_counters_circuit_is_zkir_v3_of_2_to_the_6_rows_and_its_parameters_are_named_by_size() {
    assert!(file("increment.bzkir").starts_with(b"midnight:ir-source[v3-generic]:"));
    assert_eq!(circuit_rows(file("increment.bzkir")).unwrap(), 6);
    let parameters = parameters_file(6).unwrap();
    assert_eq!(
        (parameters.name.as_str(), parameters.size),
        ("bls_midnight_2p6", 12_676)
    );
    assert_eq!(
        reason(parameters_file(16)),
        "a circuit of 2^16 rows is above the wallet's limit of 2^15"
    );
}

#[test]
fn the_librarys_checks_are_the_ledger_packages() {
    let reference = reference();
    let checks = calls(&reference, "check");
    assert_eq!(checks.len(), 3);
    for (i, call) in checks.iter().enumerate() {
        let location = call["keyLocation"].as_str().unwrap().to_string();
        assert!(!is_wallet_circuit(location.clone()));
        let skips = check_circuit(
            hex(call, "preimage"),
            location,
            Some(file("increment.bzkir")),
            ProvingMaterial::new(vec![]).unwrap(),
        )
        .unwrap_or_else(|e| panic!("check {i}: {e}"));
        let expected: Vec<Option<u64>> = call["skips"].as_array().unwrap().iter().map(Value::as_u64).collect();
        assert_eq!(skips, expected, "check {i}");
    }
}

#[test]
fn a_proof_of_the_counters_input_is_made_and_verified_against_its_verifier_key() {
    let reference = reference();
    let call = &calls(&reference, "prove")[0];
    let location = call["keyLocation"].as_str().unwrap().to_string();
    let binding = call["overwriteBindingInput"].as_str().map(str::to_string);
    assert!(
        binding.is_some(),
        "midnight-js overwrites the binding input of a contract call"
    );
    let proof = prove_circuit(
        hex(call, "preimage"),
        location,
        binding,
        Some(increment()),
        parameters(),
        2,
    )
    .unwrap();
    assert!(proof.starts_with(b"midnight:proof[v5]:"));
    assert_eq!(proof.len() as u64, call["proofBytes"].as_u64().unwrap());
}

#[test]
fn the_ledger_verifies_the_librarys_proof_in_the_call_and_refuses_one_byte_changed() {
    let reference = reference();
    let verdicts = contract_call_verdicts(
        reference["network"].as_str().unwrap(),
        &hex(&reference, "deploy"),
        &[
            hex(&reference, "call"),
            hex(&reference, "tampered"),
            hex(&reference, "packageCall"),
        ],
        reference["seconds"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!(verdicts[0], None, "the library's proof");
    assert!(
        verdicts[1].as_deref().is_some_and(|r| r.contains("InvalidProof")),
        "{:?}",
        verdicts[1]
    );
    assert_eq!(verdicts[2], None, "the package's proof");
}

#[test]
fn a_page_cannot_reach_another_location_the_wallets_circuits_or_a_field_overflow() {
    let reference = reference();
    let call = &calls(&reference, "prove")[0];
    let location = call["keyLocation"].as_str().unwrap();
    let preimage = hex(call, "preimage");
    let prove =
        |location: &str, binding: Option<&str>, circuit: Option<CircuitMaterial>, material: Arc<ProvingMaterial>| {
            reason(prove_circuit(
                preimage.clone(),
                location.into(),
                binding.map(str::to_string),
                circuit,
                material,
                2,
            ))
        };
    // The preimage names its own location: a call for another is refused.
    let other = location.replace("/increment?", "/decrement?");
    assert_eq!(
        prove(&other, None, Some(increment()), parameters()),
        format!("the proof's input is for {location}, not {other}")
    );
    // The page's preimage cannot be proved as one of the wallet's own circuits; a page's circuit has no ZKIR unless the
    // page supplies it.
    assert_eq!(
        prove("midnight/zswap/spend", None, Some(increment()), parameters()),
        "the proof's input is for ".to_string() + location + ", not midnight/zswap/spend"
    );
    assert_eq!(
        reason(check_circuit(preimage.clone(), location.into(), None, parameters())),
        format!("the wallet holds no ZKIR of {location}")
    );
    // The parameters of the circuit's size are asked for by name.
    assert_eq!(
        prove(location, None, Some(increment()), ProvingMaterial::new(vec![]).unwrap()),
        "the proving material lacks bls_midnight_2p6"
    );
    assert!(
        prove(location, Some("-1"), Some(increment()), parameters())
            .starts_with("overwriteBindingInput is not a field element")
    );
    // A prover key cut short does not prove.
    let mut wrong = increment();
    wrong.prover_key.truncate(1000);
    assert!(
        prove(location, None, Some(wrong), parameters()).starts_with(&format!("the prover could not prove {location}"))
    );
    // Bytes that are not a preimage.
    assert_eq!(
        reason(check_circuit(
            vec![1, 2, 3],
            location.into(),
            Some(file("increment.bzkir")),
            ProvingMaterial::new(vec![]).unwrap()
        )),
        "the proof's input is not a serialized proof preimage"
    );
}
