//! A dApp's proofs at a proof server (`prove_server.rs`, feature `proof-server`; spec 00104, Decision 1): the bodies
//! of a circuit's `/check` and `/prove`, read as the ledger's proof server reads them (`midnight-ledger` at
//! `ledger-9.1.0.2`, `proof-server/src/endpoints.rs` and `versioned_ir.rs`) and equal to the bodies of the ledger's own
//! provider (`ProofServerProvider` in `midnight-ledger-v9` 1.0.2's `src/test_utilities.rs`, and the package's
//! `createCheckPayload` and `createProvingPayload`); the server's answers made as it makes them, with the ledger's own
//! provers, and read; the call carrying a proof so read, taken by the ledger; a dApp's fee proved at the server, left
//! unbound and sealed by `sealDappBalance`; and each refusal. The circuit is the example dApp's counter
//! (`tests/circuits/`, as `tests/circuits.rs`); the fee is the counter's deploy's and call's, paid from the made-up
//! wallet of `tests/balance.rs`. Nothing here is a wallet's secret.
//!
//! With the proving material (`PS_CLIENT_MATERIAL`, as `tests/balance.rs`), the fee's Dust spend is proved as the
//! server proves it and the ledger verifies the sealed deploy and call on the synthetic chain; without it, that test is
//! ignored.
#![cfg(feature = "proof-server")]

use base_crypto::time::Timestamp;
use ledger::semantics::{TransactionContext, TransactionResult};
use ledger::structure::{
    ContractAction, LedgerParameters, LedgerState, ProofMarker, ProofPreimageVersioned, ProofVersioned, Signature,
    Transaction,
};
use ledger::verify::WellFormedStrictness;
use ps_client::check::{contract_call_verdicts, dust_fee};
use ps_client::{
    BalanceError, CircuitMaterial, MaterialFile, ProofServerRequests, ProvingMaterial, PsError, SecretBody, UniFfiTag,
    WalletKeys, check_circuit, check_dapp_balance, circuit_check_answer, circuit_check_body, circuit_proof_answer,
    circuit_prove_body, draft_dapp_fee, proving_material_files, seal_dapp_balance,
};
use rand::rngs::OsRng;
use serde_json::Value;
use serialize::{peek_tag, tagged_deserialize, tagged_serialize};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use storage::arena::Sp;
use storage::db::InMemoryDB;
use transient_crypto::commitment::{PedersenRandomness, PureGeneratorPedersen};
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{
    KeyLocation, ParamsProver, ParamsProverProvider, Proof, ProofPreimage, ProvingKeyMaterial, ProvingProvider,
    Resolver, WrappedIr,
};

type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;
type ProvedUnbound = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

// ---- The fixtures ----

fn file(path: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn json(path: &str) -> Value {
    serde_json::from_slice(&file(path)).unwrap()
}

fn hex(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap()).unwrap()
}

/// The counter's checks or proofs the dApp asked for, in order.
fn calls(reference: &Value, kind: &str) -> Vec<Value> {
    reference["calls"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == kind)
        .cloned()
        .collect()
}

/// The counter's `increment` key material, as its page supplies it.
fn increment() -> CircuitMaterial {
    CircuitMaterial {
        ir: file("circuits/increment.bzkir"),
        prover_key: file("circuits/increment.prover"),
        verifier_key: file("circuits/increment.verifier"),
    }
}

/// The made-up wallet of the transfer reference: its keys, its Dust coin, the ledger parameters and the time.
fn wallet() -> Value {
    json("transfer/reference.json")
}

fn keys(wallet: &Value) -> Arc<WalletKeys> {
    WalletKeys::from_secret(wallet["secret"].as_str().unwrap().into()).unwrap()
}

fn ledger_parameters(wallet: &Value) -> Vec<u8> {
    hex(wallet, "ledgerParameters")
}

fn now(wallet: &Value) -> u64 {
    wallet["now"].as_u64().unwrap()
}

/// The counter's deploy and call as the dApp handed them to `balanceUnsealedTransaction`: proved, unbound.
fn dapp() -> (Vec<u8>, Vec<u8>) {
    let reference = json("circuits/reference.json");
    let unbalanced = reference["unbalanced"].as_array().unwrap();
    (
        hex::decode(unbalanced[0].as_str().unwrap()).unwrap(),
        hex::decode(unbalanced[1].as_str().unwrap()).unwrap(),
    )
}

fn reason<T>(result: Result<T, PsError>) -> String {
    match result {
        Err(PsError::Failed { reason }) => reason,
        Ok(_) => panic!("taken"),
    }
}

fn tagged<T: serialize::Serializable + serialize::Tagged>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    tagged_serialize(value, &mut bytes).unwrap();
    bytes
}

/// A body as the bindings hand it to Kotlin, a `ByteArray`: lowered by UniFFI into an `i32` count, big-endian, then
/// the bytes.
fn sent(body: SecretBody) -> Vec<u8> {
    let wire = <SecretBody as uniffi::Lower<UniFfiTag>>::lower(body).destroy_into_vec();
    let count = i32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
    assert_eq!(count, wire.len() - 4, "the count is the body's length");
    wire[4..].to_vec()
}

/// A decimal integer below the field's modulus as a field element, digit by digit.
fn fr_of_decimal(text: &str) -> Fr {
    text.bytes().fold(Fr::from(0u64), |value, digit| {
        value * Fr::from(10u64) + Fr::from(u64::from(digit - b'0'))
    })
}

/// The counter's preimage, named for another key location.
fn preimage_for(preimage: &[u8], location: &'static str) -> Vec<u8> {
    let mut read: ProofPreimage = tagged_deserialize(preimage).unwrap();
    read.key_location = KeyLocation(location.into());
    tagged(&read)
}

// ---- The ledger's provider and its proof server ----

/// The body of a `/check` as the ledger's `ProofServerProvider::check_request_body` and the package's
/// `createCheckPayload` make it.
fn ledger_check_body(preimage: &[u8], ir: Option<&[u8]>) -> Vec<u8> {
    let preimage: ProofPreimage = tagged_deserialize(preimage).unwrap();
    let payload: (ProofPreimageVersioned, Option<WrappedIr>) = (
        ProofPreimageVersioned::V2(Arc::new(preimage)),
        ir.map(|ir| WrappedIr(ir.to_vec())),
    );
    tagged(&payload)
}

/// The body of a `/prove` as the ledger's `ProofServerProvider::proving_request_body` and the package's
/// `createProvingPayload` make it.
fn ledger_prove_body(preimage: &[u8], circuit: Option<&CircuitMaterial>, binding: Option<Fr>) -> Vec<u8> {
    let preimage: ProofPreimage = tagged_deserialize(preimage).unwrap();
    let material = circuit.map(|c| ProvingKeyMaterial {
        prover_key: c.prover_key.clone(),
        verifier_key: c.verifier_key.clone(),
        ir_source: c.ir.clone(),
    });
    let payload: (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) =
        (ProofPreimageVersioned::V2(Arc::new(preimage)), material, binding);
    tagged(&payload)
}

/// The public parameters a proof server holds, by the circuit's rows.
struct Parameters(HashMap<u8, Vec<u8>>);

impl ParamsProverProvider for Parameters {
    async fn get_params(&self, k: u8) -> io::Result<ParamsProver> {
        let bytes = self
            .0
            .get(&k)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("bls_midnight_2p{k}")))?;
        ParamsProver::read(&bytes[..])
    }
}

/// The key material the server proves with, for any key location: the request's, or the ledger's own circuit's.
struct Keys(Option<ProvingKeyMaterial>);

impl Resolver for Keys {
    async fn resolve_key(&self, _key: KeyLocation) -> io::Result<Option<ProvingKeyMaterial>> {
        Ok(self.0.clone())
    }
}

/// The proof server's `/check` (`endpoints.rs`, `versioned_ir::check`): the body read, the preimage checked against the
/// ZKIR it carries by the ZKIR's version, the skips written as a `Vec<Option<u64>>` tagged.
fn server_check(body: &[u8]) -> Vec<u8> {
    let (preimage, ir): (ProofPreimageVersioned, Option<WrappedIr>) =
        tagged_deserialize(body).expect("the proof server reads the body");
    let ir = ir.expect("a dApp's circuit comes with its ZKIR").0;
    let ProofPreimageVersioned::V2(preimage) = preimage else {
        panic!("a preimage of version 2")
    };
    let skips = match peek_tag(&mut io::Cursor::new(&ir)).unwrap().as_str() {
        "ir-source[v2]" | "ir-source[v2-generic]" => {
            preimage.check(&zkir::IrSource::load_from_tagged(io::Cursor::new(&ir)).unwrap())
        }
        "ir-source[v3-generic]" => preimage.check(&tagged_deserialize::<zkir_v3::IrSource>(&ir[..]).unwrap()),
        tag => panic!("the server does not check {tag}"),
    }
    .expect("the preimage satisfies the circuit");
    tagged(
        &skips
            .into_iter()
            .map(|skip| skip.map(|n| n as u64))
            .collect::<Vec<Option<u64>>>(),
    )
}

/// The proof server's `/prove` (`endpoints.rs`, `versioned_ir::prove`): the body read, the binding input put in the
/// preimage, the key material the body carries or the ledger's own circuit's (`builtin`), the proof made by the prover
/// of the ZKIR's version and written as a `ProofVersioned::V2` tagged, as the server writes every proof.
fn server_prove(body: &[u8], parameters: &Parameters, builtin: Option<ProvingKeyMaterial>) -> Vec<u8> {
    let (preimage, material, binding): (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) =
        tagged_deserialize(body).expect("the proof server reads the body");
    let ProofPreimageVersioned::V2(mut preimage) = preimage else {
        panic!("a preimage of version 2")
    };
    if let Some(binding) = binding {
        let mut inner = (*preimage).clone();
        inner.binding_input = binding;
        preimage = Arc::new(inner);
    }
    let keys = Keys(material.or(builtin));
    let ir = keys.0.as_ref().expect("key material for the circuit").ir_source.clone();
    let proof = futures::executor::block_on(async {
        match peek_tag(&mut io::Cursor::new(&ir)).unwrap().as_str() {
            "ir-source[v2]" | "ir-source[v2-generic]" => {
                zkir::LocalProvingProvider {
                    rng: OsRng,
                    resolver: &keys,
                    params: parameters,
                }
                .prove(&preimage, None)
                .await
            }
            "ir-source[v3-generic]" => preimage
                .prove::<zkir_v3::IrSource>(OsRng, parameters, &keys)
                .await
                .map(|(proof, _)| proof),
            tag => panic!("the server does not prove {tag}"),
        }
    })
    .expect("the proof server proves the preimage");
    tagged(&ProofVersioned::V2(proof))
}

/// A proof server's answer of an empty proof, as the app's stand-in proof server gives.
fn empty_answer() -> Vec<u8> {
    tagged(&ProofVersioned::V2(Proof(Vec::new())))
}

/// The call as submitted (`reference.json`'s `call`), its contract call's proof replaced by `proof` in the version the
/// call's proof has: the one the ledger gave it by the circuit's verifier key.
fn call_carrying(bytes: &[u8], proof: &Proof) -> Vec<u8> {
    let mut transaction: Proved = tagged_deserialize(bytes).unwrap();
    let Transaction::Standard(standard) = &mut transaction else {
        panic!("a standard transaction")
    };
    let mut replaced = 0;
    for entry in standard.intents.iter().collect::<Vec<_>>() {
        let segment: u16 = *entry.0;
        let mut intent = (*entry.1).clone();
        for i in 0..intent.actions.len() {
            let Some(ContractAction::Call(call)) = intent.actions.get(i) else {
                continue;
            };
            let mut call = (**call).clone();
            call.proof = match &call.proof {
                ProofVersioned::V2(_) => ProofVersioned::V2(proof.clone()),
                ProofVersioned::V3(_) => ProofVersioned::V3(proof.clone()),
                _ => panic!("a proof of a version this test does not know"),
            };
            intent.actions = intent.actions.insert(i, ContractAction::Call(Sp::new(call))).unwrap();
            replaced += 1;
        }
        standard.intents = standard.intents.insert(segment, intent);
    }
    assert_eq!(replaced, 1, "the call holds one contract call");
    tagged(&transaction)
}

// ---- A circuit's check ----

#[test]
fn a_circuits_check_body_is_the_ledgers_and_the_servers_answer_reads_as_check_circuit_gives() {
    let reference = json("circuits/reference.json");
    let checks = calls(&reference, "check");
    assert_eq!(checks.len(), 3);
    let ir = file("circuits/increment.bzkir");
    for (i, call) in checks.iter().enumerate() {
        let location = call["keyLocation"].as_str().unwrap().to_string();
        let preimage = hex(call, "preimage");
        let body = sent(circuit_check_body(preimage.clone().into(), location.clone(), Some(ir.clone())).unwrap());
        // Read as the proof server reads it: the page's preimage, wrapped, and the page's ZKIR.
        let (read, wrapped): (ProofPreimageVersioned, Option<WrappedIr>) =
            tagged_deserialize(&body[..]).expect("the proof server reads the body");
        let page: ProofPreimage = tagged_deserialize(&preimage[..]).unwrap();
        assert_eq!(read, ProofPreimageVersioned::V2(Arc::new(page)), "check {i}");
        assert_eq!(wrapped.expect("the page's ZKIR").0, ir, "check {i}");
        assert_eq!(
            body,
            ledger_check_body(&preimage, Some(&ir)),
            "check {i}: the ledger's provider's body"
        );
        // The server's answer, read: the package's checks, and what the prover in the app gives.
        let skips = circuit_check_answer(server_check(&body)).unwrap();
        let expected: Vec<Option<u64>> = call["skips"].as_array().unwrap().iter().map(Value::as_u64).collect();
        assert_eq!(skips, expected, "check {i}");
        let in_the_app = check_circuit(
            preimage,
            location,
            Some(ir.clone()),
            ProvingMaterial::new(vec![]).unwrap(),
        );
        assert_eq!(skips, in_the_app.unwrap(), "check {i}");
    }
}

#[test]
fn a_check_answer_of_three_blocks_held_is_these_bytes() {
    // The counter's answer to `/check`: `midnight:vec(option(u64)):`, the count 3 as midnight-serialize writes a `u32`
    // (SCALE's compact form, one byte: 3 << 2), then three entries, each none (0).
    let answer = tagged(&vec![None::<u64>; 3]);
    let text: String = answer.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(text, "6d69646e696768743a766563286f7074696f6e2875363429293a0c000000");
    assert_eq!(circuit_check_answer(answer).unwrap(), [None, None, None]);
    assert_eq!(
        circuit_check_answer(tagged(&vec![Some(5u64), None])).unwrap(),
        [Some(5), None]
    );
    assert_eq!(circuit_check_answer(tagged(&Vec::<Option<u64>>::new())).unwrap(), []);
}

// ---- A circuit's proof ----

#[test]
fn a_circuits_proof_body_is_the_ledgers_and_the_proof_read_from_the_servers_answer_is_taken_in_the_call() {
    let reference = json("circuits/reference.json");
    // The first proof is the one the submitted call carries.
    let call = &calls(&reference, "prove")[0];
    let location = call["keyLocation"].as_str().unwrap().to_string();
    let preimage = hex(call, "preimage");
    let binding = call["overwriteBindingInput"].as_str().unwrap().to_string();
    let body = sent(
        circuit_prove_body(
            preimage.clone().into(),
            location.clone(),
            Some(binding.clone()),
            Some(increment()),
        )
        .unwrap(),
    );
    // Read as the proof server reads it: the page's preimage as it came (the server puts the binding input in it), the
    // page's three files, and the binding input.
    let (read, material, read_binding): (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) =
        tagged_deserialize(&body[..]).expect("the proof server reads the body");
    let page: ProofPreimage = tagged_deserialize(&preimage[..]).unwrap();
    assert_eq!(read, ProofPreimageVersioned::V2(Arc::new(page)));
    let material = material.expect("the page's key material");
    let circuit = increment();
    assert_eq!(
        (&material.ir_source, &material.prover_key, &material.verifier_key),
        (&circuit.ir, &circuit.prover_key, &circuit.verifier_key)
    );
    assert_eq!(read_binding, Some(fr_of_decimal(&binding)));
    assert_eq!(
        body,
        ledger_prove_body(&preimage, Some(&circuit), Some(fr_of_decimal(&binding))),
        "the ledger's body"
    );

    // The server's answer, a `ProofVersioned::V2` though the circuit is ZKIR v3, read as the tagged `Proof` that
    // `proveCircuit` gives.
    let parameters = Parameters(HashMap::from([(6, file("circuits/bls_midnight_2p6"))]));
    let answer = server_prove(&body, &parameters, None);
    assert!(answer.starts_with(b"midnight:proof-versioned:\x01"));
    let read = circuit_proof_answer(answer, location.clone()).unwrap();
    assert!(read.starts_with(b"midnight:proof[v5]:"));
    assert_eq!(read.len() as u64, call["proofBytes"].as_u64().unwrap());
    let proof: Proof = tagged_deserialize(&read[..]).unwrap();

    // The call carrying it: well formed, its contract proof verified against the verifier key the deploy stored; with
    // one byte of the proof changed, refused.
    let mut changed = proof.clone();
    let at = changed.0.len() - 40;
    changed.0[at] ^= 1;
    let verdicts = contract_call_verdicts(
        reference["network"].as_str().unwrap(),
        &hex(&reference, "deploy"),
        &[
            call_carrying(&hex(&reference, "call"), &proof),
            call_carrying(&hex(&reference, "call"), &changed),
        ],
        reference["seconds"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!(
        verdicts[0], None,
        "the call carrying the proof read from the server's answer"
    );
    assert!(
        verdicts[1].as_deref().is_some_and(|r| r.contains("InvalidProof")),
        "{:?}",
        verdicts[1]
    );
}

#[test]
fn a_proof_servers_answer_is_read_in_either_form_and_anything_else_is_refused() {
    let location = "contract:00/increment".to_string();
    let proof = Proof(vec![7; 32]);
    for answer in [
        tagged(&proof),
        tagged(&ProofVersioned::V2(proof.clone())),
        tagged(&ProofVersioned::V3(proof.clone())),
    ] {
        assert_eq!(circuit_proof_answer(answer, location.clone()).unwrap(), tagged(&proof));
    }
    let not_a_proof = "the proof server's answer for contract:00/increment is not a proof";
    assert_eq!(
        reason(circuit_proof_answer(b"not a proof".to_vec(), location.clone())),
        not_a_proof
    );
    assert_eq!(
        reason(circuit_proof_answer(tagged(&vec![None::<u64>; 3]), location.clone())),
        not_a_proof
    );
    let mut longer = tagged(&ProofVersioned::V2(proof.clone()));
    longer.push(0);
    assert_eq!(reason(circuit_proof_answer(longer, location)), not_a_proof);

    let not_a_check = "the proof server's answer to a check is not a check's result";
    assert_eq!(reason(circuit_check_answer(b"not a check".to_vec())), not_a_check);
    assert_eq!(reason(circuit_check_answer(empty_answer())), not_a_check);
    let mut longer = tagged(&vec![None::<u64>; 3]);
    longer.push(0);
    assert_eq!(reason(circuit_check_answer(longer)), not_a_check);
}

// ---- What a page cannot send ----

#[test]
fn a_page_cannot_send_its_material_for_the_wallets_circuits_another_location_or_past_the_limits() {
    let reference = json("circuits/reference.json");
    let call = &calls(&reference, "prove")[0];
    let location = call["keyLocation"].as_str().unwrap().to_string();
    let preimage = hex(call, "preimage");
    let ir = file("circuits/increment.bzkir");
    let check = |preimage: &[u8], location: &str, ir: Option<Vec<u8>>| {
        reason(circuit_check_body(preimage.to_vec().into(), location.to_string(), ir))
    };
    let prove = |preimage: &[u8], location: &str, binding: Option<&str>, circuit: Option<CircuitMaterial>| {
        reason(circuit_prove_body(
            preimage.to_vec().into(),
            location.to_string(),
            binding.map(str::to_string),
            circuit,
        ))
    };

    // The preimage: bytes that are not one, one for another key location, one above its limit.
    let not_a_preimage = "the proof's input is not a serialized proof preimage";
    assert_eq!(check(&[1, 2, 3], &location, Some(ir.clone())), not_a_preimage);
    assert_eq!(prove(&[1, 2, 3], &location, None, Some(increment())), not_a_preimage);
    let other = location.replace("/increment?", "/decrement?");
    let elsewhere = format!("the proof's input is for {location}, not {other}");
    assert_eq!(check(&preimage, &other, Some(ir.clone())), elsewhere);
    assert_eq!(prove(&preimage, &other, None, Some(increment())), elsewhere);
    let large = vec![0; (16 << 20) + 1];
    let above = format!("the preimage of {location} is 16777217 bytes, above the wallet's limit of 16777216");
    assert_eq!(check(&large, &location, Some(ir.clone())), above);
    assert_eq!(prove(&large, &location, None, Some(increment())), above);

    // The wallet's own circuits: no material from a page; without it, a body naming no material, the server's own.
    for own in [
        "midnight/zswap/spend",
        "midnight/zswap/output",
        "midnight/zswap/sign",
        "midnight/dust/spend",
    ] {
        let preimage = preimage_for(&preimage, own);
        let refused = format!("{own} is one of the wallet's own circuits: its key material is the wallet's");
        assert_eq!(check(&preimage, own, Some(ir.clone())), refused);
        assert_eq!(prove(&preimage, own, None, Some(increment())), refused);
        let body = sent(circuit_check_body(preimage.clone().into(), own.into(), None).unwrap());
        let (read, wrapped): (ProofPreimageVersioned, Option<WrappedIr>) = tagged_deserialize(&body[..]).unwrap();
        assert_eq!(read.key_location().0, own);
        assert!(wrapped.is_none());
        assert_eq!(body, ledger_check_body(&preimage, None));
        let body = sent(circuit_prove_body(preimage.clone().into(), own.into(), Some("5".into()), None).unwrap());
        let (read, material, binding): (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) =
            tagged_deserialize(&body[..]).unwrap();
        assert_eq!(read.key_location().0, own);
        assert!(material.is_none());
        assert_eq!(binding, Some(Fr::from(5u64)));
        assert_eq!(body, ledger_prove_body(&preimage, None, Some(Fr::from(5u64))));
    }

    // A page's circuit: its ZKIR needed, within its limit, of version 2 or 3.
    let no_ir = format!("the wallet holds no ZKIR of {location}");
    assert_eq!(check(&preimage, &location, None), no_ir);
    assert_eq!(prove(&preimage, &location, None, None), no_ir);
    let large_ir = format!("the ZKIR of {location} is 4194305 bytes, above the wallet's limit of 4194304");
    assert_eq!(check(&preimage, &location, Some(vec![0; (4 << 20) + 1])), large_ir);
    let mut circuit = increment();
    circuit.ir = vec![0; (4 << 20) + 1];
    assert_eq!(prove(&preimage, &location, None, Some(circuit)), large_ir);
    let untagged = format!("the ZKIR of {location} is not a tagged ZKIR");
    assert_eq!(check(&preimage, &location, Some(vec![1, 2, 3])), untagged);
    let mut circuit = increment();
    circuit.ir = vec![1, 2, 3];
    assert_eq!(prove(&preimage, &location, None, Some(circuit)), untagged);
    // A prover key handed in as the ZKIR: another tag.
    assert_eq!(
        check(&preimage, &location, Some(file("circuits/increment.prover"))),
        format!("the ZKIR of {location} is prover-key[v7](ir-source[v3-generic]), which the wallet does not prove")
    );
    let mut cut = ir.clone();
    cut.truncate(ir.len() / 2);
    assert!(
        check(&preimage, &location, Some(cut)).starts_with(&format!("the ZKIR of {location} does not read as ZKIR v3"))
    );

    // A proof's own: the binding input a field element, the keys within their limits.
    assert!(
        prove(&preimage, &location, Some("-1"), Some(increment()))
            .starts_with("overwriteBindingInput is not a field element")
    );
    let modulus = "52435875175126190479447740508185965837690552500527637822603658699938581184513";
    assert!(
        prove(&preimage, &location, Some(modulus), Some(increment()))
            .starts_with("overwriteBindingInput is not a field element")
    );
    let mut circuit = increment();
    circuit.prover_key = vec![0; (32 << 20) + 1];
    assert_eq!(
        prove(&preimage, &location, None, Some(circuit)),
        format!("the prover key of {location} is 33554433 bytes, above the wallet's limit of 33554432")
    );
    let mut circuit = increment();
    circuit.verifier_key = vec![0; (1 << 20) + 1];
    assert_eq!(
        prove(&preimage, &location, None, Some(circuit)),
        format!("the verifier key of {location} is 1048577 bytes, above the wallet's limit of 1048576")
    );
}

// ---- A dApp's fee ----

#[test]
fn the_fees_request_is_a_dust_spends_and_its_proofs_left_unbound_are_what_seal_dapp_balance_takes() {
    let wallet = wallet();
    let (deploy, _) = dapp();
    let made = draft_dapp_fee(
        keys(&wallet),
        deploy.clone(),
        "local-test".into(),
        vec![dust_fee(&wallet).unwrap()],
        vec![],
        ledger_parameters(&wallet),
        now(&wallet),
    )
    .unwrap();
    // The fee's unproved intent, taken as a transfer's: one request, the Dust spend's, with its binding input and no
    // key material.
    let requests = ProofServerRequests::new(made.balancing.clone().into()).unwrap();
    assert_eq!(requests.count(), 1);
    assert_eq!(requests.key_location(0).unwrap(), "midnight/dust/spend");
    let body = sent(requests.body(0).unwrap());
    let (read, material, binding): (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) =
        tagged_deserialize(&body[..]).expect("the proof server reads the body");
    assert_eq!(read.key_location().0, "midnight/dust/spend");
    assert!(material.is_none(), "the server holds the Dust circuit");
    assert!(
        binding.is_some(),
        "a Dust spend's proof binds to its segment and the binding commitment"
    );

    // Answered and left unbound: a proved, unbound transaction, which `sealDappBalance` merges with the deploy and
    // binds.
    let unsealed = requests
        .unsealed(made.balancing.clone().into(), vec![empty_answer()])
        .unwrap();
    let _: ProvedUnbound = tagged_deserialize(&unsealed[..]).expect("a proved, unbound transaction");
    let sealed = seal_dapp_balance(
        deploy.clone(),
        unsealed,
        made.review.fee.clone(),
        "local-test".into(),
        ledger_parameters(&wallet),
    )
    .expect("sealDappBalance takes it");
    let _: Proved = tagged_deserialize(&sealed.transaction[..]).expect("a proved, bound transaction");
    assert_eq!(sealed.hash.len(), 64);
    assert!(sealed.earliest_ttl <= made.review.ttl);
    // The same answers bound: the fee alone, sealed, which `sealDappBalance` does not take.
    let bound = requests
        .bind(made.balancing.clone().into(), vec![empty_answer()])
        .unwrap();
    let refused = seal_dapp_balance(
        deploy,
        bound,
        made.review.fee,
        "local-test".into(),
        ledger_parameters(&wallet),
    );
    assert!(
        matches!(&refused, Err(BalanceError::Refused { code, reason }) if code == "InternalError"
            && reason == "the fee's intent is not a proved, unbound transaction"),
        "{refused:?}"
    );

    // Refused as `bind`: another count of answers, an answer that is not a proof, another transaction's bytes.
    assert_eq!(
        reason(requests.unsealed(made.balancing.clone().into(), vec![])),
        "0 answers for 1 requests"
    );
    assert_eq!(
        reason(requests.unsealed(made.balancing.clone().into(), vec![b"not a proof".to_vec()])),
        "the proof server's answer for midnight/dust/spend is not a proof"
    );
    let mut other = made.balancing.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    assert_eq!(
        reason(requests.unsealed(other.into(), vec![empty_answer()])),
        "the bytes are not the transaction these requests were made from"
    );
}

/// The files the proof server holds for the Dust spend's circuit, and the public parameters, from the material folder
/// (the files `tests/balance.rs` proves with), checked against the ledger's hashes.
fn dust_circuit(folder: &str) -> (ProvingKeyMaterial, Parameters) {
    let files: Vec<MaterialFile> = proving_material_files()
        .into_iter()
        .filter(|file| file.name.starts_with("dust/") || file.name.starts_with("bls_"))
        .map(|file| MaterialFile {
            bytes: std::fs::read(format!("{folder}/{}", file.name)).unwrap(),
            name: file.name,
        })
        .collect();
    let held: HashMap<String, Vec<u8>> = files.iter().map(|f| (f.name.clone(), f.bytes.clone())).collect();
    ProvingMaterial::new(files).expect("the files the ledger expects");
    let parameters = held
        .iter()
        .filter_map(|(name, bytes)| Some((name.strip_prefix("bls_midnight_2p")?.parse().ok()?, bytes.clone())))
        .collect();
    let file = |name: &str| {
        held.get(name)
            .unwrap_or_else(|| panic!("{name} in the material"))
            .clone()
    };
    (
        ProvingKeyMaterial {
            prover_key: file("dust/10/spend.prover"),
            verifier_key: file("dust/10/spend.verifier"),
            ir_source: file("dust/10/spend.bzkir"),
        },
        Parameters(parameters),
    )
}

/// A dApp's transaction balanced as the app does it with the proof server chosen: the fee drafted, its request answered
/// as the server answers it, left unbound, sealed and checked.
fn balanced_at_the_server(
    wallet: &Value,
    bytes: Vec<u8>,
    dust: &ProvingKeyMaterial,
    parameters: &Parameters,
) -> (Vec<u8>, u128) {
    let at = now(wallet);
    let made = draft_dapp_fee(
        keys(wallet),
        bytes.clone(),
        "local-test".into(),
        vec![dust_fee(wallet).unwrap()],
        vec![],
        ledger_parameters(wallet),
        at,
    )
    .unwrap();
    let requests = ProofServerRequests::new(made.balancing.clone().into()).unwrap();
    let answers = (0..requests.count())
        .map(|i| server_prove(&sent(requests.body(i).unwrap()), parameters, Some(dust.clone())))
        .collect();
    let unsealed = requests.unsealed(made.balancing.into(), answers).unwrap();
    let fee: u128 = made.review.fee.parse().unwrap();
    let sealed = seal_dapp_balance(
        bytes,
        unsealed,
        made.review.fee,
        "local-test".into(),
        ledger_parameters(wallet),
    )
    .unwrap();
    check_dapp_balance(
        keys(wallet),
        sealed.transaction.clone(),
        vec![],
        "local-test".into(),
        ledger_parameters(wallet),
        at,
    )
    .unwrap();
    (sealed.transaction, fee)
}

#[test]
#[ignore = "proves two Dust spends as the proof server does: needs the proving material in PS_CLIENT_MATERIAL"]
fn the_deploy_balanced_at_the_proof_server_is_taken_by_the_ledger_and_the_call_is_well_formed_after_it() {
    let folder = std::env::var("PS_CLIENT_MATERIAL").expect("PS_CLIENT_MATERIAL names the material's folder");
    let (dust, parameters) = dust_circuit(&folder);
    let wallet = wallet();
    let state: LedgerState<InMemoryDB> = tagged_deserialize(&file("transfer/state.bin")[..]).unwrap();
    let seconds = wallet["tblock"].as_u64().unwrap();
    let tblock = Timestamp::from_secs(seconds);
    let context = TransactionContext {
        ref_state: state.clone(),
        block_context: onchain_runtime::context::BlockContext {
            tblock,
            tblock_err: 0,
            parent_block_hash: Default::default(),
            last_block_time: Timestamp::from_secs(seconds - 6),
        },
        whitelist: None,
    };
    let params: LedgerParameters = tagged_deserialize(&ledger_parameters(&wallet)[..]).unwrap();
    let (deploy, call) = dapp();

    // The deploy: well formed with every proof verified (the Dust spend's against the chain's Dust roots), balanced,
    // and applied.
    let (bytes, fee) = balanced_at_the_server(&wallet, deploy, &dust, &parameters);
    let transaction: Proved = tagged_deserialize(&bytes[..]).unwrap();
    assert!(transaction.fees(&params, true).unwrap() <= fee);
    let verified = transaction
        .well_formed(&state, WellFormedStrictness::default(), tblock)
        .unwrap_or_else(|e| panic!("the deploy balanced at the proof server: {e:?}"));
    let (after, result) = state.apply(&verified, &context);
    assert!(
        matches!(result, TransactionResult::Success(_)),
        "the deploy balanced at the proof server: {result:?}"
    );

    // The call, its fee paid by the same coin (the chain's only one): well formed on the state the deploy left, where its
    // contract proof is verified against the stored verifier key. Applying it would spend the coin twice.
    let (bytes, fee) = balanced_at_the_server(&wallet, call, &dust, &parameters);
    let transaction: Proved = tagged_deserialize(&bytes[..]).unwrap();
    assert!(transaction.fees(&params, true).unwrap() <= fee);
    transaction
        .well_formed(&after, WellFormedStrictness::default(), tblock)
        .unwrap_or_else(|e| panic!("the call balanced at the proof server: {e:?}"));
}
