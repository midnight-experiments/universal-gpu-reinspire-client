//! A transfer's proofs made at a proof server of the chain's ledger release (`midnightntwrk/proof-server`, its
//! `POST /prove`), in place of the prover in the app, with the requests the web wallet sends (`umbra-web-client`,
//! `src/send/prove.ts`, `proofServer`). The app sends them itself; this library makes their bodies and binds the proofs
//! they bring back (feature `proof-server`, the Android build's, on top of `prover`, which holds the executor the
//! ledger's walk runs on; the iOS build leaves it out).
//!
//! - `ProofServerRequests::new` walks the unproved transaction as the ledger's `Transaction::prove` does, with a
//!   provider that makes no proof: for each proof the ledger asks for, it keeps the circuit's key location and the body
//!   of its request, `(ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>)` tagged, as the ledger package's
//!   `createProvingPayload` makes it with no key material (the server holds the ledger's own circuits) and the binding
//!   input the ledger gives (the Dust spend's; none for a Zswap proof). A shielded transfer with its Dust fee asks for
//!   one proof a coin spent, one a new coin and one for the Dust spend, and no `/check`: the ledger checks only a
//!   contract call's proof input, and this wallet builds none.
//! - `bind` takes the same transaction again (its SHA-256 is the one `new` read), walks it again and answers each proof
//!   the ledger asks for with the server's answer to the request of the same body (found by the body's SHA-256), then
//!   binds it as `prove` does: the bytes of the proved, bound transaction, ready to submit. An answer is the server's
//!   response body, a `ProofVersioned` tagged, or a bare `Proof` tagged, as the ledger package reads it. The proofs are
//!   not verified here: the node's verdict, asked before a submission, verifies them, as for the prover in the app.
//!
//! **The bodies are secrets**: a proof's input holds the coins' secret keys and the Dust secret key, which is why the
//! server must be the user's own. The bytes handed in are zeroed once read (`SecretBytes`); each body is written once,
//! into a buffer sized for it first, is held zeroed on drop, and leaves the library one at a time (`body`), written once
//! into the buffer UniFFI hands the caller, whose copy is the caller's to clear. UniFFI frees that buffer without
//! zeroing it, as it does every buffer that carries a secret across (the unproved transaction, the words), and the
//! ledger's own copies of a proof's input are not zeroed either. A refusal's reason holds no byte of a body or of an
//! answer.

use crate::{PsError, SecretBytes, failed};
use ledger::structure::{
    INITIAL_TRANSACTION_COST_MODEL, ProofMarker, ProofPreimageMarker, ProofPreimageVersioned, ProofVersioned, Signature,
    Transaction,
};
use rand::rngs::OsRng;
use serialize::{tagged_deserialize, tagged_serialize, tagged_serialized_size};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::{Arc, Mutex};
use storage::db::InMemoryDB;
use transient_crypto::commitment::{PedersenRandomness, PureGeneratorPedersen};
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{KeyLocation, Proof, ProofPreimage, ProvingKeyMaterial, ProvingProvider, Resolver};
use uniffi::deps::anyhow;
use zeroize::Zeroizing;

type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

/// A request's body as it leaves the library: written once into the buffer UniFFI hands out, its own bytes zeroed when
/// dropped. The caller sees `ByteArray` (`Data` in Swift), as for any `Vec<u8>`.
pub struct SecretBody(Zeroizing<Vec<u8>>);

// SAFETY: the same wire form as `Vec<u8>`'s `Lower` (uniffi_core 0.29.5, `ffi_converter_impls.rs`: an `i32` count,
// big-endian, then the bytes), which the bindings read for a `ByteArray`, and the same type metadata (`TYPE_ID_META`
// below), so the bindings are generated as for a `Vec<u8>`. The buffer is sized first, so the bytes are copied once.
unsafe impl uniffi::Lower<crate::UniFfiTag> for SecretBody {
    type FfiType = uniffi::RustBuffer;

    fn lower(obj: Self) -> uniffi::RustBuffer {
        Self::lower_into_rust_buffer(obj)
    }

    fn write(obj: Self, buf: &mut Vec<u8>) {
        let count = i32::try_from(obj.0.len()).expect("a body is far below 2 GiB");
        buf.reserve_exact(4 + obj.0.len());
        buf.extend_from_slice(&count.to_be_bytes());
        buf.extend_from_slice(&obj.0);
    }
}

// SAFETY: the return of a value is its `Lower`, as UniFFI derives it for its own types.
unsafe impl uniffi::LowerReturn<crate::UniFfiTag> for SecretBody {
    type ReturnType = uniffi::RustBuffer;

    fn lower_return(v: Self) -> Result<Self::ReturnType, uniffi::RustCallError> {
        Ok(<Self as uniffi::Lower<crate::UniFfiTag>>::lower(v))
    }
}

impl uniffi::TypeId<crate::UniFfiTag> for SecretBody {
    const TYPE_ID_META: uniffi::MetadataBuffer = <Vec<u8> as uniffi::TypeId<crate::UniFfiTag>>::TYPE_ID_META;
}

/// One request: the circuit's key location, the body, and the body's SHA-256.
struct Request {
    key_location: String,
    body: Zeroizing<Vec<u8>>,
    digest: [u8; 32],
}

/// The body of a proof's request, as the ledger package's `createProvingPayload` makes it with no key material.
fn body(preimage: &ProofPreimage, overwrite_binding_input: Option<Fr>) -> io::Result<Zeroizing<Vec<u8>>> {
    let payload: (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) = (
        ProofPreimageVersioned::V2(Arc::new(preimage.clone())),
        None,
        overwrite_binding_input,
    );
    // Sized first, so it is written once: a vector that grows frees its earlier buffers unzeroed.
    let mut bytes = Zeroizing::new(Vec::with_capacity(tagged_serialized_size(&payload)));
    tagged_serialize(&payload, &mut *bytes)?;
    Ok(bytes)
}

/// The resolver of the walks' providers: none of the keys, which the server holds.
struct NoKeys;

impl Resolver for NoKeys {
    async fn resolve_key(&self, _key: KeyLocation) -> io::Result<Option<ProvingKeyMaterial>> {
        Ok(None)
    }
}

/// What the walks' providers do for a proof the ledger asks for.
trait Answer: Clone {
    fn answer(&self, preimage: &ProofPreimage, overwrite_binding_input: Option<Fr>) -> Result<Proof, anyhow::Error>;
}

/// A provider over an `Answer`: no `/check` (a contract call's), no key resolved.
#[derive(Clone)]
struct Walk<A: Answer>(A);

impl<A: Answer> ProvingProvider for Walk<A> {
    async fn check(&self, _preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, anyhow::Error> {
        Err(anyhow::anyhow!("a contract call"))
    }

    async fn prove(self, preimage: &ProofPreimage, overwrite_binding_input: Option<Fr>) -> Result<Proof, anyhow::Error> {
        self.0.answer(preimage, overwrite_binding_input)
    }

    fn split(&mut self) -> Self {
        self.clone()
    }

    fn resolver(&self) -> &impl Resolver {
        &NoKeys
    }
}

/// The first walk's: each proof's request kept, and no proof made.
#[derive(Clone)]
struct Record(Arc<Mutex<Vec<Request>>>);

impl Answer for Record {
    fn answer(&self, preimage: &ProofPreimage, overwrite_binding_input: Option<Fr>) -> Result<Proof, anyhow::Error> {
        let body = body(preimage, overwrite_binding_input)?;
        let digest = Sha256::digest(&body[..]).into();
        self.0.lock().expect("not poisoned").push(Request {
            key_location: preimage.key_location.0.to_string(),
            body,
            digest,
        });
        Ok(Proof(Vec::new()))
    }
}

/// The second walk's: each proof the server's answer to the request of the same body, each request answered once.
#[derive(Clone)]
struct Reply {
    digests: Arc<Vec<[u8; 32]>>,
    proofs: Arc<Mutex<Vec<Option<Proof>>>>,
    /// Set when the ledger asked for a proof no request names.
    unasked: Arc<Mutex<bool>>,
}

impl Answer for Reply {
    fn answer(&self, preimage: &ProofPreimage, overwrite_binding_input: Option<Fr>) -> Result<Proof, anyhow::Error> {
        let digest: [u8; 32] = Sha256::digest(&body(preimage, overwrite_binding_input)?[..]).into();
        let mut proofs = self.proofs.lock().expect("not poisoned");
        let taken = self
            .digests
            .iter()
            .enumerate()
            .filter(|(_, d)| **d == digest)
            .find_map(|(i, _)| proofs[i].take());
        taken.ok_or_else(|| {
            *self.unasked.lock().expect("not poisoned") = true;
            anyhow::anyhow!("no answer")
        })
    }
}

/// An answer's proof: a `ProofVersioned` tagged (what the proof server sends), or a bare `Proof` tagged.
fn proof(answer: &[u8]) -> Option<Proof> {
    tagged_deserialize::<Proof>(&mut &answer[..]).ok().or_else(|| {
        match tagged_deserialize::<ProofVersioned>(&mut &answer[..]).ok()? {
            ProofVersioned::V2(proof) | ProofVersioned::V3(proof) => Some(proof),
            _ => None,
        }
    })
}

/// The unproved transaction in `bytes`, and their SHA-256. The bytes are zeroed once read.
fn unproven(bytes: SecretBytes) -> Result<(Unproven, [u8; 32]), PsError> {
    let digest: [u8; 32] = Sha256::digest(bytes.bytes()).into();
    let transaction = tagged_deserialize(&mut bytes.bytes()).map_err(|_| failed("the bytes are not an unproved transaction"));
    drop(bytes);
    Ok((transaction?, digest))
}

fn walk<A: Answer>(transaction: &Unproven, answer: A) -> Result<Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>, ()> {
    futures::executor::block_on(transaction.prove(Walk(answer), &INITIAL_TRANSACTION_COST_MODEL.runtime_cost_model))
        .map_err(|_| ())
}

/// The proofs an unproved transaction asks for, as a proof server's `POST /prove` takes them (`application/octet-stream`,
/// one request each), in the order the ledger asks for them. Held until dropped, then zeroed.
#[derive(uniffi::Object)]
pub struct ProofServerRequests {
    requests: Vec<Request>,
    /// The SHA-256 of the unproved transaction's bytes the requests were made from.
    transaction: [u8; 32],
}

#[uniffi::export]
impl ProofServerRequests {
    /// The requests of an unproved transaction (bytes of a `Transaction<Signature, ProofPreimageMarker,
    /// PedersenRandomness>`, as `draftTransfer` gives them). Refused: bytes that are not an unproved transaction, a
    /// transaction with a contract call (whose proof input the ledger checks first, at a `/check` this wallet does not
    /// make). The bytes handed in are zeroed once read.
    #[uniffi::constructor]
    pub fn new(unproven_transaction: SecretBytes) -> Result<Arc<Self>, PsError> {
        let (transaction, digest) = unproven(unproven_transaction)?;
        let kept = Arc::new(Mutex::new(Vec::new()));
        walk(&transaction, Record(kept.clone()))
            .map_err(|_| failed("the transaction holds a contract call, whose proof input this wallet does not send to a proof server"))?;
        let requests = std::mem::take(&mut *kept.lock().expect("not poisoned"));
        Ok(Arc::new(Self { requests, transaction: digest }))
    }

    /// The number of requests: one a proof.
    pub fn count(&self) -> u32 {
        self.requests.len() as u32
    }

    /// The key location of request `index` (`midnight/zswap/spend`, `midnight/zswap/output`, `midnight/dust/spend`):
    /// what the server proves, public.
    pub fn key_location(&self, index: u32) -> Result<String, PsError> {
        Ok(self.request(index)?.key_location.clone())
    }

    /// The body of request `index`: a secret.
    pub fn body(&self, index: u32) -> Result<SecretBody, PsError> {
        Ok(SecretBody(Zeroizing::new(self.request(index)?.body.to_vec())))
    }

    /// The proved, bound transaction, ready to submit: the transaction these requests were made from (its bytes again,
    /// zeroed once read), each proof the answer to its request (`answers[i]` to request `i`: the server's response
    /// body). Refused: bytes that are not the transaction the requests were made from (another SHA-256), a count of
    /// answers that is not the count of requests, an answer that is not a proof (named by its key location), a proof
    /// the ledger does not take.
    pub fn bind(&self, unproven_transaction: SecretBytes, answers: Vec<Vec<u8>>) -> Result<Vec<u8>, PsError> {
        let digest: [u8; 32] = Sha256::digest(unproven_transaction.bytes()).into();
        if digest != self.transaction {
            drop(unproven_transaction);
            return Err(failed("the bytes are not the transaction these requests were made from"));
        }
        let (transaction, _) = unproven(unproven_transaction)?;
        if answers.len() != self.requests.len() {
            return Err(failed(format!(
                "{} answers for {} requests",
                answers.len(),
                self.requests.len()
            )));
        }
        let mut proofs = Vec::with_capacity(answers.len());
        for (request, answer) in self.requests.iter().zip(&answers) {
            let proof = proof(answer)
                .ok_or_else(|| failed(format!("the proof server's answer for {} is not a proof", request.key_location)))?;
            proofs.push(Some(proof));
        }
        let reply = Reply {
            digests: Arc::new(self.requests.iter().map(|r| r.digest).collect()),
            proofs: Arc::new(Mutex::new(proofs)),
            unasked: Arc::new(Mutex::new(false)),
        };
        let proved = walk(&transaction, reply.clone());
        let unasked = *reply.unasked.lock().expect("not poisoned");
        let left = reply.proofs.lock().expect("not poisoned").iter().any(Option::is_some);
        let proved = match proved {
            Ok(proved) if !left => proved,
            _ if unasked || left => return Err(failed("the bytes are not the transaction these requests were made from")),
            _ => return Err(failed("the ledger did not take the proof server's proofs")),
        };
        let bound: Proved = proved.seal(OsRng);
        let mut bytes = Vec::new();
        tagged_serialize(&bound, &mut bytes).map_err(|_| failed("the proved transaction could not be serialized"))?;
        Ok(bytes)
    }
}

impl ProofServerRequests {
    fn request(&self, index: u32) -> Result<&Request, PsError> {
        self.requests
            .get(index as usize)
            .ok_or_else(|| failed(format!("there is no request {index}: {} were made", self.requests.len())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_transaction(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/prove/{name}.unproven.bin", env!("CARGO_MANIFEST_DIR"))).expect("a test transaction")
    }

    /// A proof server's answer that carries a proof the ledger cannot tell from a real one while binding.
    fn answer_of(proof: &Proof) -> Vec<u8> {
        let mut bytes = Vec::new();
        tagged_serialize(&ProofVersioned::V2(proof.clone()), &mut bytes).expect("serialized");
        bytes
    }

    #[test]
    fn the_test_transactions_ask_for_their_proofs() {
        let requests = ProofServerRequests::new(test_transaction("zswap-transfer").into()).expect("requests");
        let mut locations: Vec<String> = (0..requests.count()).map(|i| requests.key_location(i).unwrap()).collect();
        locations.sort();
        assert_eq!(locations, ["midnight/zswap/output", "midnight/zswap/output", "midnight/zswap/spend"]);
        let dust = ProofServerRequests::new(test_transaction("dust-spend").into()).expect("requests");
        assert_eq!((0..dust.count()).map(|i| dust.key_location(i).unwrap()).collect::<Vec<_>>(), ["midnight/dust/spend"]);
        assert!(matches!(requests.key_location(3), Err(PsError::Failed { reason }) if reason.contains("no request 3")));
    }

    #[test]
    fn an_answer_of_an_empty_proof_is_these_bytes() {
        // The answer the app's tests give from a stand-in proof server (`ProofServerTests.kt`).
        let hex: String = answer_of(&Proof(Vec::new())).iter().map(|b| format!("{b:02x}")).collect();
        // `midnight:proof-versioned:`, then version 1 (`ProofVersioned::V2`) and an empty `Proof`.
        assert_eq!(hex, "6d69646e696768743a70726f6f662d76657273696f6e65643a0100");
        assert_eq!(proof(&answer_of(&Proof(Vec::new()))), Some(Proof(Vec::new())));
    }

    #[test]
    fn a_body_is_the_proof_servers_payload_and_names_its_circuit() {
        let requests = ProofServerRequests::new(test_transaction("dust-spend").into()).expect("requests");
        let body = requests.body(0).expect("a body").0;
        let (preimage, material, binding): (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) =
            tagged_deserialize(&mut &body[..]).expect("the proof server reads it");
        assert_eq!(preimage.key_location().0, "midnight/dust/spend");
        assert!(material.is_none());
        assert!(binding.is_some(), "a Dust spend's proof binds to its segment and the binding commitment");
        let zswap = ProofServerRequests::new(test_transaction("zswap-transfer").into()).expect("requests");
        for i in 0..zswap.count() {
            let body = zswap.body(i).expect("a body").0;
            let (_, _, binding): (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) =
                tagged_deserialize(&mut &body[..]).expect("the proof server reads it");
            assert!(binding.is_none(), "a Zswap proof takes the binding input its preimage holds");
        }
    }

    #[test]
    fn answers_are_matched_to_their_requests_and_checked() {
        let bytes = test_transaction("zswap-transfer");
        let requests = ProofServerRequests::new(bytes.clone().into()).expect("requests");
        let n = requests.count() as usize;
        let empty = answer_of(&Proof(Vec::new()));
        // Too few answers, and an answer that is not a proof.
        let few = requests.bind(bytes.clone().into(), vec![empty.clone(); n - 1]);
        assert!(matches!(few, Err(PsError::Failed { reason }) if reason == "2 answers for 3 requests"));
        let mut junk = vec![empty.clone(); n];
        junk[1] = b"not a proof".to_vec();
        let junk = requests.bind(bytes.clone().into(), junk);
        assert!(matches!(junk, Err(PsError::Failed { reason }) if reason.contains("answer for midnight/zswap/") && reason.ends_with("is not a proof")));
        // Another transaction's bytes.
        let other = requests.bind(test_transaction("dust-spend").into(), vec![empty.clone(); n]);
        assert!(matches!(other, Err(PsError::Failed { reason }) if reason.contains("not the transaction")));
        // Proofs that are not real still bind: the ledger checks them when the transaction is verified, not here.
        let bound = requests.bind(bytes.into(), vec![empty; n]).expect("bound");
        assert!(!bound.is_empty());
    }

    #[test]
    fn each_proof_goes_where_its_request_was() {
        // Answers made distinct by their bytes land in the proof slot of the request they answered, whatever the order
        // the second walk asks in: each slot of the proved transaction holds the answer to the request whose body is
        // that slot's proof input in the unproved one, so two proofs of one circuit swapped are seen.
        let bytes = test_transaction("zswap-transfer");
        let requests = ProofServerRequests::new(bytes.clone().into()).expect("requests");
        let answers: Vec<Vec<u8>> = (0..requests.count()).map(|i| answer_of(&Proof(vec![i as u8 + 1; 4]))).collect();
        let bound = requests.bind(bytes.clone().into(), answers).expect("bound");
        let proved: Proved = tagged_deserialize(&mut &bound[..]).expect("a proved transaction");
        let unproved: Unproven = tagged_deserialize(&mut &bytes[..]).expect("an unproved transaction");
        let (Transaction::Standard(proved), Transaction::Standard(unproved)) = (&proved, &unproved) else {
            panic!("standard transactions")
        };
        let (proved, unproved) = (
            proved.guaranteed_coins.as_ref().expect("the transfer's offer"),
            unproved.guaranteed_coins.as_ref().expect("the transfer's offer"),
        );
        // The answer given to the request whose body is this proof input's.
        let answer_to = |preimage: &ProofPreimage| -> u8 {
            let digest: [u8; 32] = Sha256::digest(&body(preimage, None).expect("a body")[..]).into();
            let i = requests.requests.iter().position(|r| r.digest == digest).expect("a request of that body");
            i as u8 + 1
        };
        assert_eq!((proved.inputs.len(), proved.outputs.len()), (1, 2));
        for (p, u) in proved.inputs.iter().zip(unproved.inputs.iter()) {
            assert_eq!(p.proof.0[0], answer_to(&u.proof), "a spend's proof answers its own request");
        }
        let outputs: Vec<(u8, u8)> =
            proved.outputs.iter().zip(unproved.outputs.iter()).map(|(p, u)| (p.proof.0[0], answer_to(&u.proof))).collect();
        assert_ne!(outputs[0].1, outputs[1].1, "the two outputs' requests differ");
        for (found, expected) in outputs {
            assert_eq!(found, expected, "an output's proof answers its own request");
        }
    }

    #[test]
    fn another_transaction_with_the_same_proof_inputs_is_refused() {
        // A copy with another network id, which the walks may not see: refused by the bytes' SHA-256.
        let bytes = test_transaction("zswap-transfer");
        let requests = ProofServerRequests::new(bytes.clone().into()).expect("requests");
        let mut other: Unproven = tagged_deserialize(&mut &bytes[..]).expect("an unproved transaction");
        let Transaction::Standard(standard) = &mut other else { panic!("a standard transaction") };
        standard.network_id = format!("{}-other", standard.network_id);
        let mut other_bytes = Vec::new();
        tagged_serialize(&other, &mut other_bytes).expect("serialized");
        assert_ne!(other_bytes, bytes);
        let empty = answer_of(&Proof(Vec::new()));
        let refused = requests.bind(other_bytes.into(), vec![empty; requests.count() as usize]);
        assert!(matches!(refused, Err(PsError::Failed { reason }) if reason == "the bytes are not the transaction these requests were made from"));
    }

    #[test]
    fn a_body_is_written_into_a_buffer_of_its_size() {
        // No growth while a body is written: the buffer it ends in is the one sized for it.
        let requests = ProofServerRequests::new(test_transaction("zswap-transfer").into()).expect("requests");
        for r in &requests.requests {
            assert_eq!(r.body.capacity(), r.body.len());
        }
    }
}
