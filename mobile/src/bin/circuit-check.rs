//! The test binary of a dApp circuit's cross-check against the ledger's packages (`tests/node/circuit-reference.mts`):
//! reads one request (JSON) on standard input and prints the library's answer as JSON.
//!
//! - `{"op": "rows", "ir": hex}` gives `{"rows": k}` (`circuitRows`);
//! - `{"op": "check", "preimage": hex, "keyLocation": text, "ir": hex}` gives `{"skips": [null or a number, …]}`
//!   (`checkCircuit`);
//! - `{"op": "prove", "preimage": hex, "keyLocation": text, "overwriteBindingInput": decimal or null, "ir": hex,
//!   "proverKey": hex, "verifierKey": hex, "parameters": folder}` gives `{"proof": hex}` (`proveCircuit`), with the
//!   parameters the circuit's rows need read from the folder (the data provider's file names);
//! - `{"op": "verify", "network": text, "deploy": hex, "calls": [hex, …], "seconds": number}` gives
//!   `{"verdicts": [null or the ledger's refusal, …]}` (`check::contract_call_verdicts`): the native ledger's verdict on
//!   each call against a blank state that took the deploy, contract proofs verified.
//!
//! The preimages are a test page's own, from made-up inputs: nothing here is a wallet's secret.
//!
//!   cargo run --release --features check,prover --bin circuit-check < request.json

use std::io::Read;

fn hex(value: &serde_json::Value, name: &str) -> Vec<u8> {
    ::hex::decode(value[name].as_str().unwrap_or_else(|| panic!("{name} is hex")))
        .unwrap_or_else(|_| panic!("{name} is hex"))
}

fn answer(input: &serde_json::Value) -> Result<serde_json::Value, ps_client::PsError> {
    let op = input["op"].as_str().expect("op");
    let location = || input["keyLocation"].as_str().expect("keyLocation").to_string();
    match op {
        "rows" => Ok(serde_json::json!({ "rows": ps_client::circuit_rows(hex(input, "ir"))? })),
        "check" => {
            let material = ps_client::ProvingMaterial::new(vec![])?;
            let skips = ps_client::check_circuit(hex(input, "preimage"), location(), Some(hex(input, "ir")), material)?;
            Ok(serde_json::json!({ "skips": skips }))
        }
        "prove" => {
            let rows = ps_client::circuit_rows(hex(input, "ir"))?;
            let name = ps_client::parameters_file(rows)?.name;
            let folder = std::path::Path::new(input["parameters"].as_str().expect("parameters"));
            let bytes = std::fs::read(folder.join(&name)).unwrap_or_else(|_| panic!("{name} in {}", folder.display()));
            let material = ps_client::ProvingMaterial::new(vec![ps_client::MaterialFile { name, bytes }])?;
            let circuit = ps_client::CircuitMaterial {
                ir: hex(input, "ir"),
                prover_key: hex(input, "proverKey"),
                verifier_key: hex(input, "verifierKey"),
            };
            let overwrite = input["overwriteBindingInput"].as_str().map(str::to_string);
            let proof = ps_client::prove_circuit(
                hex(input, "preimage"),
                location(),
                overwrite,
                Some(circuit),
                material,
                4,
            )?;
            Ok(serde_json::json!({ "proof": ::hex::encode(proof) }))
        }
        "verify" => {
            let calls: Vec<Vec<u8>> = input["calls"]
                .as_array()
                .expect("calls")
                .iter()
                .map(|call| ::hex::decode(call.as_str().expect("a call is hex")).expect("a call is hex"))
                .collect();
            let verdicts = ps_client::check::contract_call_verdicts(
                input["network"].as_str().expect("network"),
                &hex(input, "deploy"),
                &calls,
                input["seconds"].as_u64().expect("seconds"),
            )?;
            Ok(serde_json::json!({ "verdicts": verdicts }))
        }
        other => panic!("no op {other}"),
    }
}

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("standard input");
    let input: serde_json::Value = serde_json::from_str(&text).expect("the input is JSON");
    match answer(&input) {
        Ok(value) => println!("{value}"),
        Err(error) => {
            println!("{}", serde_json::json!({ "error": error.to_string() }));
        }
    }
}
