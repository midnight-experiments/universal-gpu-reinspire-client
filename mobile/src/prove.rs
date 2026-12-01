//! The ledger's own prover, called natively (feature `prover`): an unproved transaction's bytes and the proving
//! material in, the proved and bound transaction's bytes out, with the number of threads as an argument. The same code
//! the proof server runs (`midnight-ledger` at tag `ledger-9.1.0.2`, `proof-server/src/endpoints.rs`, `/prove-tx`):
//! `Transaction::prove` with `zkir`'s `LocalProvingProvider`, the ledger's initial cost model, then `seal`, as the
//! ledger package's `prove` and `bind` do. What differs is where the material comes from: the caller hands its bytes
//! in (`ProvingMaterial`), where the proof server reads them from its cache folder or fetches them.
//!
//! **The material** is the files of Midnight's data provider under their own names (`zswap/10/spend.prover`,
//! `dust/10/spend.bzkir`, `bls_midnight_2p15`, …): the prover key, the verifier key and the circuit of each proof, and
//! the public parameters of each circuit's size. Each file is checked against the SHA-256 the ledger's crates give for
//! it (`zswap::ZSWAP_EXPECTED_FILES`, `ledger::dust::DUST_EXPECTED_FILES`, and for the parameters
//! `base_crypto::data_provider`'s, copied below because that list is private).
//!
//! **Threads.** The prover's work runs on two pools: `rayon`'s (the FFTs, the evaluations, part of the multi-scalar
//! multiplications) and the one `blst` keeps for its multi-scalar multiplications (`threadpool`). `prove` runs the
//! prover inside a `rayon` pool of `threads` threads and gives `blst`'s pool the same size (the patched `threadpool` of
//! `vendor/threadpool`). `blst`'s pool is one for the whole process: two `prove` calls at once with different counts
//! share the count of the last one.
//!
//! **The unproved transaction is a secret** (its proofs' inputs hold the coins' secret keys and the Dust secret key):
//! a refusal's reason holds none of its bytes and none of the prover's own error text.

use crate::{PsError, failed};
use ledger::structure::{INITIAL_TRANSACTION_COST_MODEL, ProofMarker, ProofPreimageMarker, Signature, Transaction};
use rand::rngs::OsRng;
use serialize::{tagged_deserialize, tagged_serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::sync::{Arc, Mutex};
use storage::db::InMemoryDB;
use transient_crypto::commitment::{PedersenRandomness, PureGeneratorPedersen};
use transient_crypto::proofs::{KeyLocation, ParamsProver, ParamsProverProvider, ProvingKeyMaterial, Resolver};

type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

/// The most threads `prove` takes.
const MAX_THREADS: u32 = 256;

/// The public parameters the Zswap and Dust circuits need (k = 13 for a Dust spend and a Zswap signature, 14 for a
/// Zswap output, 15 for a Zswap spend), with their SHA-256 as `midnight-base-crypto` 1.1.1 gives them
/// (`src/data_provider.rs`, `EXPECTED_DATA`).
const PARAMETERS: &[(&str, &str)] = &[
    (
        "bls_midnight_2p13",
        "d3324910969c4cc54143b8045b649e5c3a4bd5fb7b8f85fe1b770f640ce1c803",
    ),
    (
        "bls_midnight_2p14",
        "fc253016885ec830e97808c9ec920bb5cab5c21af590380a6cb5eb0538e2b244",
    ),
    (
        "bls_midnight_2p15",
        "724c7c3d779148bb113c7ee9c034b2f27db16e6bdf315fde90105a9bad00b1de",
    ),
];

/// One file of the proving material, under the name Midnight's data provider gives it (`zswap/10/spend.prover`,
/// `bls_midnight_2p15`, …).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct MaterialFile {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// The proving material, held once for any number of proofs: the files handed in, each checked against the SHA-256
/// the ledger expects for its name.
#[derive(uniffi::Object, Debug)]
pub struct ProvingMaterial {
    files: HashMap<String, Vec<u8>>,
}

/// The SHA-256 the ledger expects for the file `name`, or none for a name it does not know.
fn expected_sha256(name: &str) -> Option<[u8; 32]> {
    zswap::ZSWAP_EXPECTED_FILES
        .iter()
        .chain(ledger::dust::DUST_EXPECTED_FILES.iter())
        .find(|(n, ..)| *n == name)
        .map(|(_, hash, _)| *hash)
        .or_else(|| {
            PARAMETERS
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, hex)| base_crypto::data_provider::hexhash(hex.as_bytes()))
        })
}

#[uniffi::export]
impl ProvingMaterial {
    /// The material from its files. Refused: a name the ledger does not know, a file whose SHA-256 is not the one the
    /// ledger expects, a name given twice.
    #[uniffi::constructor]
    pub fn new(files: Vec<MaterialFile>) -> Result<Arc<Self>, PsError> {
        let mut held = HashMap::new();
        for file in files {
            let expected = expected_sha256(&file.name)
                .ok_or_else(|| failed(format!("{} is not a file of the proving material", file.name)))?;
            let actual: [u8; 32] = Sha256::digest(&file.bytes).into();
            if actual != expected {
                return Err(failed(format!(
                    "{} is not the file the ledger expects (its SHA-256 differs)",
                    file.name
                )));
            }
            if held.insert(file.name.clone(), file.bytes).is_some() {
                return Err(failed(format!("{} is given twice", file.name)));
            }
        }
        Ok(Arc::new(Self { files: held }))
    }

    /// The names of the files held, sorted.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.files.keys().cloned().collect();
        names.sort();
        names
    }
}

/// The key resolver and parameter provider of one `prove` call, over the material: the ledger's key locations
/// (`midnight/zswap/spend`, `midnight/zswap/output`, `midnight/zswap/sign`, `midnight/dust/spend`) to the files of the
/// same names as the ledger's own resolvers (`ZswapResolver`, `DustResolver`) read. It notes what it was asked for and
/// did not hold, for the refusal's reason, and keeps the parameters it has read for the rest of the call.
struct MaterialResolver<'a> {
    material: &'a ProvingMaterial,
    missing: Mutex<BTreeSet<String>>,
    parameters: Mutex<HashMap<u8, ParamsProver>>,
}

impl MaterialResolver<'_> {
    /// The data provider's file root for a key location, read from the ledger's own list of files
    /// (`zswap/<generation>/spend`, …), so the generation is the ledger's.
    fn file_root(location: &str) -> Option<String> {
        let (list, circuit) = match location {
            "midnight/zswap/spend" => (zswap::ZSWAP_EXPECTED_FILES, "spend"),
            "midnight/zswap/output" => (zswap::ZSWAP_EXPECTED_FILES, "output"),
            "midnight/zswap/sign" => (zswap::ZSWAP_EXPECTED_FILES, "sign"),
            "midnight/dust/spend" => (ledger::dust::DUST_EXPECTED_FILES, "spend"),
            _ => return None,
        };
        let suffix = format!("/{circuit}.prover");
        list.iter()
            .find_map(|(name, ..)| name.strip_suffix(&suffix).map(|root| format!("{root}/{circuit}")))
    }

    fn file(&self, name: &str) -> Option<Vec<u8>> {
        let bytes = self.material.files.get(name).cloned();
        if bytes.is_none() {
            self.missing.lock().expect("not poisoned").insert(name.to_string());
        }
        bytes
    }
}

impl Resolver for MaterialResolver<'_> {
    async fn resolve_key(&self, key: KeyLocation) -> io::Result<Option<ProvingKeyMaterial>> {
        let Some(root) = Self::file_root(&key.0) else {
            self.missing.lock().expect("not poisoned").insert(key.0.to_string());
            return Ok(None);
        };
        let prover_key = self.file(&format!("{root}.prover"));
        let verifier_key = self.file(&format!("{root}.verifier"));
        let ir_source = self.file(&format!("{root}.bzkir"));
        Ok(match (prover_key, verifier_key, ir_source) {
            (Some(prover_key), Some(verifier_key), Some(ir_source)) => Some(ProvingKeyMaterial {
                prover_key,
                verifier_key,
                ir_source,
            }),
            _ => None,
        })
    }
}

impl ParamsProverProvider for MaterialResolver<'_> {
    async fn get_params(&self, k: u8) -> io::Result<ParamsProver> {
        if let Some(parameters) = self.parameters.lock().expect("not poisoned").get(&k) {
            return Ok(parameters.clone());
        }
        let name = format!("bls_midnight_2p{k}");
        let bytes = self
            .file(&name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{name} is not in the material")))?;
        let parameters = ParamsProver::read(&bytes[..])?;
        self.parameters
            .lock()
            .expect("not poisoned")
            .insert(k, parameters.clone());
        Ok(parameters)
    }
}

/// Proves an unproved transaction (bytes of a `Transaction<Signature, ProofPreimageMarker, PedersenRandomness>`, as
/// the ledger package's `UnprovenTransaction.serialize()` and `draftTransfer` give them) and binds it: the bytes of the
/// proved, bound transaction, as `tx.prove(…).bind().serialize()` gives them, ready to submit. `threads` (1 to 256) is
/// the size of the prover's thread pools. Blocks the calling thread until the proofs are made.
///
/// Refused: `threads` out of range, bytes that are not an unproved transaction, material that lacks a file a proof
/// needs (named in the reason), a proof the prover cannot make.
#[uniffi::export]
pub fn prove(unproven: Vec<u8>, material: Arc<ProvingMaterial>, threads: u32) -> Result<Vec<u8>, PsError> {
    if !(1..=MAX_THREADS).contains(&threads) {
        return Err(failed(format!(
            "threads must be between 1 and {MAX_THREADS}, got {threads}"
        )));
    }
    let transaction: Unproven =
        tagged_deserialize(&mut &unproven[..]).map_err(|_| failed("the bytes are not an unproved transaction"))?;
    let resolver = MaterialResolver {
        material: &material,
        missing: Mutex::new(BTreeSet::new()),
        parameters: Mutex::new(HashMap::new()),
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads as usize)
        .thread_name(|i| format!("prover-{i}"))
        .build()
        .map_err(|_| failed("the prover's threads could not be started"))?;
    threadpool::set_default_pool_threads(threads as usize);
    let proved = pool.install(|| {
        futures::executor::block_on(async {
            let provider = zkir::LocalProvingProvider {
                rng: OsRng,
                params: &resolver,
                resolver: &resolver,
            };
            transaction
                .prove(provider, &INITIAL_TRANSACTION_COST_MODEL.runtime_cost_model)
                .await
        })
    });
    let proved = match proved {
        Ok(proved) => proved,
        Err(_) => {
            let missing = resolver.missing.lock().expect("not poisoned");
            return Err(if missing.is_empty() {
                failed("the prover could not prove the transaction")
            } else {
                let names: Vec<&str> = missing.iter().map(String::as_str).collect();
                failed(format!("the proving material lacks {}", names.join(", ")))
            });
        }
    };
    let bound: Proved = proved.seal(OsRng);
    let mut bytes = Vec::new();
    tagged_serialize(&bound, &mut bytes).map_err(|_| failed("the proved transaction could not be serialized"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn material_refuses_unknown_names_wrong_bytes_and_repeats() {
        let unknown = ProvingMaterial::new(vec![MaterialFile {
            name: "zswap/10/spend.notes".into(),
            bytes: vec![1, 2, 3],
        }]);
        assert!(matches!(unknown, Err(PsError::Failed { reason }) if reason.contains("not a file of")));
        let wrong = ProvingMaterial::new(vec![MaterialFile {
            name: "bls_midnight_2p13".into(),
            bytes: vec![0; 32],
        }]);
        assert!(matches!(wrong, Err(PsError::Failed { reason }) if reason.contains("SHA-256 differs")));
        let empty = ProvingMaterial::new(vec![]).expect("no files is material too");
        assert!(empty.names().is_empty());
    }

    #[test]
    fn every_key_location_has_a_file_root_in_the_ledgers_lists() {
        for (location, root) in [
            ("midnight/zswap/spend", "zswap/10/spend"),
            ("midnight/zswap/output", "zswap/10/output"),
            ("midnight/zswap/sign", "zswap/10/sign"),
            ("midnight/dust/spend", "dust/10/spend"),
        ] {
            assert_eq!(MaterialResolver::file_root(location).as_deref(), Some(root));
        }
        assert_eq!(MaterialResolver::file_root("midnight/other"), None);
        for (name, _) in PARAMETERS {
            assert!(expected_sha256(name).is_some());
        }
    }

    #[test]
    fn prove_refuses_a_thread_count_out_of_range_and_bytes_that_are_not_a_transaction() {
        let material = ProvingMaterial::new(vec![]).unwrap();
        for threads in [0, MAX_THREADS + 1] {
            let refused = prove(vec![], material.clone(), threads);
            assert!(matches!(refused, Err(PsError::Failed { reason }) if reason.contains("threads must be")));
        }
        let refused = prove(vec![0; 16], material, 1);
        assert!(matches!(refused, Err(PsError::Failed { reason }) if reason.contains("not an unproved transaction")));
    }
}
