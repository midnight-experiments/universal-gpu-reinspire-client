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
//! **A dApp's proofs** (spec 00104, Decision 1) go to the same server when Config chooses it, as the web wallet sends
//! them (`src/prove/circuits.ts`, `serverProver`):
//!
//! - **The fee**: its unproved intent (`draftDappFee`'s `balancing`) holds Dust spends only, one a chain taken, so
//!   `new` takes it as a transfer's, and `unsealed` is `bind` without the final seal: the proved, unbound transaction
//!   `sealDappBalance` takes, as `proveUnsealed` gives it in the app. When the Dust the dApp's transaction carries
//!   covers its fee, `balancing` is empty: there is nothing to prove, `new` refuses the empty bytes, and
//!   `sealDappBalance` takes an empty proved fee.
//! - **A circuit's check**: `circuitCheckBody` makes the body of a `POST /check`, `(ProofPreimageVersioned,
//!   Option<WrappedIr>)` tagged, as the ledger's `ProofServerProvider::check_request_body` (`midnight-ledger-v9` 1.0.2,
//!   `src/test_utilities.rs`) and the ledger package's `createCheckPayload` make it: no ZKIR for the wallet's own key
//!   locations, whose circuits the server holds, the page's for any other. `circuitCheckAnswer` reads the answer, a
//!   `Vec<Option<u64>>` tagged (`parseCheckResult`): what `checkCircuit` gives.
//! - **A circuit's proof**: `circuitProveBody` makes the body of a `POST /prove`, `(ProofPreimageVersioned,
//!   Option<ProvingKeyMaterial>, Option<Fr>)` tagged (`proving_request_body`, `createProvingPayload`): no key material
//!   for the wallet's own key locations, the page's ZKIR, prover key and verifier key for any other, and the binding
//!   input as the third element, which the server puts in the preimage. `circuitProofAnswer` reads the answer, a
//!   `ProofVersioned` tagged (the server tags every proof `V2`, a ZKIR v3 circuit's too) or a bare `Proof` tagged, as
//!   the tagged `Proof` `proveCircuit` gives; the page's ledger versions it by the circuit's verifier key. It is not
//!   verified here: the phone holds no parameters when the server proves, and the node verifies the call.
//! - The page's preimage is read as `checkCircuit` reads it (a tagged `ProofPreimage` of the key location named, within
//!   its limit) and wrapped as `ProofPreimageVersioned::V2`; its material is checked as `checkCircuit` and
//!   `proveCircuit` check it, without the wallet's material.
//!
//! **The bodies are secrets**: a proof's input holds the coins' secret keys and the Dust secret key, or a page's
//! private inputs, which is why the server must be the user's own. The bytes handed in are zeroed once read
//! (`SecretBytes`); each body is written once, into a buffer sized for it first, is held zeroed on drop, and leaves
//! the library one at a time (`body`, `circuitCheckBody`, `circuitProveBody`), written once into the buffer UniFFI
//! hands the caller, whose copy is the caller's to clear. UniFFI frees that buffer without zeroing it, as it does every
//! buffer that carries a secret across (the unproved transaction, the words), and the ledger's own copies of a proof's
//! input are not zeroed either. A refusal's reason holds no byte of a body or of an answer.

use crate::circuits::{field_of_decimal, keys_within, no_page_material, page_ir, read_ir, read_preimage};
use crate::prove::MaterialResolver;
use crate::{CircuitMaterial, PsError, SecretBytes, failed};
use ledger::structure::{
    INITIAL_TRANSACTION_COST_MODEL, ProofMarker, ProofPreimageMarker, ProofPreimageVersioned, ProofVersioned, Signature,
    Transaction,
};
use rand::rngs::OsRng;
use serialize::{Serializable, Tagged, tagged_deserialize, tagged_serialize, tagged_serialized_size};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::{Arc, Mutex};
use storage::db::InMemoryDB;
use transient_crypto::commitment::{PedersenRandomness, PureGeneratorPedersen};
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{
    KeyLocation, Proof, ProofPreimage, ProvingKeyMaterial, ProvingProvider, Resolver, WrappedIr,
};
use uniffi::deps::anyhow;
use zeroize::Zeroizing;

type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
type ProvedUnbound = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;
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

/// A request's body, tagged: sized first, so it is written once (a vector that grows frees its earlier buffers
/// unzeroed), and zeroed when dropped.
fn written<T: Serializable + Tagged>(payload: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(tagged_serialized_size(payload)));
    tagged_serialize(payload, &mut *bytes)?;
    Ok(bytes)
}

/// The body of a proof's request, as the ledger package's `createProvingPayload` makes it with no key material.
fn body(preimage: &ProofPreimage, overwrite_binding_input: Option<Fr>) -> io::Result<Zeroizing<Vec<u8>>> {
    let payload: (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) = (
        ProofPreimageVersioned::V2(Arc::new(preimage.clone())),
        None,
        overwrite_binding_input,
    );
    written(&payload)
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

fn walk<A: Answer>(transaction: &Unproven, answer: A) -> Result<ProvedUnbound, ()> {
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
    /// PedersenRandomness>`, as `draftTransfer` and `draftDappFee` give them). Refused: bytes that are not an unproved
    /// transaction, a transaction with a contract call (whose proof input the ledger checks first, at a `/check` made
    /// for a dApp's circuit alone, `circuitCheckBody`). The bytes handed in are zeroed once read.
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
        let bound: Proved = self.proved(unproven_transaction, answers)?.seal(OsRng);
        let mut bytes = Vec::new();
        tagged_serialize(&bound, &mut bytes).map_err(|_| failed("the proved transaction could not be serialized"))?;
        Ok(bytes)
    }

    /// The proved transaction as `bind` makes it, not bound: the bytes of a `Transaction<Signature, ProofMarker,
    /// PedersenRandomness>`, as `proveUnsealed` gives them in the app, which `sealDappBalance` merges with a dApp's
    /// transaction before the whole is bound. For a dApp's fee: its unproved intent (`draftDappFee`'s `balancing`), its
    /// Dust spends, which `new` takes as a transfer's (an empty `balancing` has nothing to prove: `sealDappBalance`
    /// takes an empty proved fee). Refused as `bind`.
    pub fn unsealed(&self, unproven_transaction: SecretBytes, answers: Vec<Vec<u8>>) -> Result<Vec<u8>, PsError> {
        let proved = self.proved(unproven_transaction, answers)?;
        let mut bytes = Vec::new();
        tagged_serialize(&proved, &mut bytes).map_err(|_| failed("the proved transaction could not be serialized"))?;
        Ok(bytes)
    }
}

impl ProofServerRequests {
    fn request(&self, index: u32) -> Result<&Request, PsError> {
        self.requests
            .get(index as usize)
            .ok_or_else(|| failed(format!("there is no request {index}: {} were made", self.requests.len())))
    }

    /// The transaction these requests were made from, each proof the server's answer to its request, before the
    /// binding: what `bind` binds and `unsealed` hands back.
    fn proved(&self, unproven_transaction: SecretBytes, answers: Vec<Vec<u8>>) -> Result<ProvedUnbound, PsError> {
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
        match proved {
            Ok(proved) if !left => Ok(proved),
            _ if unasked || left => Err(failed("the bytes are not the transaction these requests were made from")),
            _ => Err(failed("the ledger did not take the proof server's proofs")),
        }
    }
}

/// The preimage a page handed in, read as `checkCircuit` reads it; the bytes are zeroed once read.
fn page_preimage(preimage: SecretBytes, key_location: &str) -> Result<ProofPreimage, PsError> {
    let read = read_preimage(preimage.bytes(), key_location);
    drop(preimage);
    read
}

/// A body made, or the reason it could not be.
fn secret_body<T: Serializable + Tagged>(payload: &T) -> Result<SecretBody, PsError> {
    written(payload).map(SecretBody).map_err(|_| failed("the request could not be serialized"))
}

/// The body of a check of a dApp's circuit at a proof server (`POST /check`, `application/octet-stream`): the page's
/// preimage with the ZKIR the server lacks, `(ProofPreimageVersioned, Option<WrappedIr>)` tagged, as the ledger's proof
/// server reads it. `preimage` is the ledger's tagged `ProofPreimage` the page handed in; `ir` is the ZKIR the page
/// supplied for `key_location`, and none for the wallet's own key locations, whose circuits the server holds. A secret:
/// the preimage holds the page's private inputs. The bytes handed in are zeroed once read.
///
/// Refused as `checkCircuit` refuses before it reads the wallet's material: a preimage that does not read, names
/// another key location or is above its limit; a ZKIR supplied for one of the wallet's own key locations, or missing,
/// above its limit, of neither version or of more rows than the limit for any other.
#[uniffi::export]
pub fn circuit_check_body(
    preimage: SecretBytes,
    key_location: String,
    ir: Option<Vec<u8>>,
) -> Result<SecretBody, PsError> {
    let preimage = page_preimage(preimage, &key_location)?;
    let ir = if MaterialResolver::file_root(&key_location).is_some() {
        no_page_material(&key_location, ir.is_some())?;
        None
    } else {
        read_ir(page_ir(&key_location, ir.as_deref())?, &key_location)?;
        ir.map(WrappedIr)
    };
    let payload: (ProofPreimageVersioned, Option<WrappedIr>) = (ProofPreimageVersioned::V2(Arc::new(preimage)), ir);
    secret_body(&payload)
}

/// The proof server's answer to a check (the response body of a `POST /check`: a `Vec<Option<u64>>` tagged), as
/// `checkCircuit` gives it: for each public-input block of the circuit, none when the preimage holds it, or the number
/// of zeros it is padded with. Refused: an answer that is not one.
#[uniffi::export]
pub fn circuit_check_answer(answer: Vec<u8>) -> Result<Vec<Option<u64>>, PsError> {
    tagged_deserialize(&mut &answer[..])
        .map_err(|_| failed("the proof server's answer to a check is not a check's result"))
}

/// The body of a proof of a dApp's circuit at a proof server (`POST /prove`, `application/octet-stream`): the page's
/// preimage, the key material the server lacks and the binding input, `(ProofPreimageVersioned,
/// Option<ProvingKeyMaterial>, Option<Fr>)` tagged, as the ledger's proof server reads it. `preimage` is the ledger's
/// tagged `ProofPreimage` the page handed in; `overwrite_binding_input` (a decimal integer), when given, is the third
/// element, which the server puts in the preimage; `circuit` is the page's key material for `key_location`, and none
/// for the wallet's own key locations, whose circuits the server holds. A secret, as `circuitCheckBody`'s. The bytes
/// handed in are zeroed once read.
///
/// Refused as `proveCircuit` refuses before it reads the wallet's material: as `circuitCheckBody`, and a binding input
/// that is not a field element, a prover key or verifier key above its limit.
#[uniffi::export]
pub fn circuit_prove_body(
    preimage: SecretBytes,
    key_location: String,
    overwrite_binding_input: Option<String>,
    circuit: Option<CircuitMaterial>,
) -> Result<SecretBody, PsError> {
    let preimage = page_preimage(preimage, &key_location)?;
    let binding = overwrite_binding_input.as_deref().map(field_of_decimal).transpose()?;
    if let Some(supplied) = &circuit {
        keys_within(&key_location, supplied)?;
    }
    let material = if MaterialResolver::file_root(&key_location).is_some() {
        no_page_material(&key_location, circuit.is_some())?;
        None
    } else {
        read_ir(page_ir(&key_location, circuit.as_ref().map(|c| &c.ir[..]))?, &key_location)?;
        circuit.map(|c| ProvingKeyMaterial {
            prover_key: c.prover_key,
            verifier_key: c.verifier_key,
            ir_source: c.ir,
        })
    };
    let payload: (ProofPreimageVersioned, Option<ProvingKeyMaterial>, Option<Fr>) =
        (ProofPreimageVersioned::V2(Arc::new(preimage)), material, binding);
    secret_body(&payload)
}

/// The proof in the proof server's answer to a proof of a dApp's circuit (the response body of a `POST /prove`: a
/// `ProofVersioned` tagged, or a bare `Proof` tagged), as the ledger's tagged `Proof` that `proveCircuit` gives. Not
/// verified: the phone holds no parameters when the server proves, and the node verifies the call. Refused: an answer
/// that is not a proof (named by `key_location`).
#[uniffi::export]
pub fn circuit_proof_answer(answer: Vec<u8>, key_location: String) -> Result<Vec<u8>, PsError> {
    let proof =
        proof(&answer).ok_or_else(|| failed(format!("the proof server's answer for {key_location} is not a proof")))?;
    let mut bytes = Vec::with_capacity(tagged_serialized_size(&proof));
    tagged_serialize(&proof, &mut bytes).map_err(|_| failed("the proof could not be serialized"))?;
    Ok(bytes)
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

    #[test]
    fn a_circuits_bodies_are_written_into_buffers_of_their_size() {
        let file = |name: &str| {
            std::fs::read(format!("{}/tests/circuits/{name}", env!("CARGO_MANIFEST_DIR"))).expect("a fixture")
        };
        let reference: serde_json::Value = serde_json::from_slice(&file("reference.json")).expect("the reference");
        let calls = reference["calls"].as_array().expect("calls");
        let call = calls.iter().find(|c| c["kind"] == "prove").expect("a proof");
        let preimage = hex::decode(call["preimage"].as_str().expect("a preimage")).expect("hex");
        let location = call["keyLocation"].as_str().expect("a key location").to_string();
        let check = circuit_check_body(preimage.clone().into(), location.clone(), Some(file("increment.bzkir")))
            .expect("a body");
        assert_eq!(check.0.capacity(), check.0.len());
        let circuit = CircuitMaterial {
            ir: file("increment.bzkir"),
            prover_key: file("increment.prover"),
            verifier_key: file("increment.verifier"),
        };
        let binding = call["overwriteBindingInput"].as_str().map(str::to_string);
        let prove = circuit_prove_body(preimage.into(), location, binding, Some(circuit)).expect("a body");
        assert_eq!(prove.0.capacity(), prove.0.len());
    }
}
