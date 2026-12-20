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
//! a refusal's reason holds none of its bytes and none of the prover's own error text. The bytes Swift hands in reach
//! `prove` as `SecretBytes`: the buffer UniFFI filled is zeroed as soon as they are read out of it, and the copy read is
//! zeroed once the ledger has read the transaction from it, before the proofs start. What is not zeroed: the copy the
//! Swift bindings write before the call (generated code, freed when the call is made), and the ledger's own structures
//! read from the bytes, which the ledger frees without zeroing when the proof ends.
//!
//! **What an app downloads**: `provingMaterialFiles` lists the files a shielded transfer with its Dust fee needs (12 of
//! the data provider's files, 29.9 MB), each with the SHA-256 the ledger expects and its size, so an app can fetch them
//! from the data provider, check them, and keep them.

use crate::{PsError, failed, to_hex};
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
use zeroize::{Zeroize, Zeroizing};

type Unproven = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;
type ProvedUnbound = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

/// The most threads `prove` takes.
const MAX_THREADS: u32 = 256;

/// The public parameters for circuits of up to 2^0 to 2^15 rows, with their SHA-256 as `midnight-base-crypto` 1.1.1
/// gives them (`src/data_provider.rs`, `EXPECTED_DATA`). The Zswap and Dust circuits need k = 13 (a Dust spend and a
/// Zswap signature), 14 (a Zswap output) and 15 (a Zswap spend); a dApp's circuit (`circuits.rs`) needs its own k, up
/// to the limit of 15.
const PARAMETERS: &[(&str, &str)] = &[
    (
        "bls_midnight_2p0",
        "59b30b3114a34ccbbfb599376e178fb8d9b3366cae2174c2f1da20e75847f823",
    ),
    (
        "bls_midnight_2p1",
        "bbe04fe3c70d0c138447cb086b4baddc30cb8bb2a004114bc02e6f739516280e",
    ),
    (
        "bls_midnight_2p2",
        "80e15568fa1a0117db893239be7fa5e34a6bcc3a8c3bfa7709534b9cb88eb6c1",
    ),
    (
        "bls_midnight_2p3",
        "4be827a6472193df80d8f08b4b25a85baef436fdd1965d89b6af89f4ec4e99e2",
    ),
    (
        "bls_midnight_2p4",
        "232f401fad10c7ddf8828d2aa4c85c6506c5da09795998cecaeb9f75fc8f6ada",
    ),
    (
        "bls_midnight_2p5",
        "0a1c9229f315fc1868ff25f668fb83aec4d09f4f23a706b5197c692c619d72c6",
    ),
    (
        "bls_midnight_2p6",
        "cf2ad6be7d0fedf5bec2aaa35f6be4aca33053d74268fdf5aa54fcb2891ea6df",
    ),
    (
        "bls_midnight_2p7",
        "e82ae890c080188355f37feaffe91372584cd810615082d9143d4dec0453fd9d",
    ),
    (
        "bls_midnight_2p8",
        "909b707551eaaea79828e883cde6fc46ab15986c3b1d791bed462c9e2805c933",
    ),
    (
        "bls_midnight_2p9",
        "b9009f1098bcefffec3c461ab3a5e3a17f7e5599f0f08c70fcdc55a89227bcbd",
    ),
    (
        "bls_midnight_2p10",
        "46b2290933cbed4c378889e4ba971f1a92888331ffb09466acd4ff61a1e2cb42",
    ),
    (
        "bls_midnight_2p11",
        "9901589d7956ff58be0d85569b2f455b77b58c3758026ffb5bbe4807000b96d1",
    ),
    (
        "bls_midnight_2p12",
        "ef08eb3fcf62df8f72c515cffa027e681808b530cb016eea104115545ef6d5c8",
    ),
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

/// The size in bytes of the parameters for 2^k rows as the data provider serves them: 192 bytes a row and 388 more
/// (each file checked from 2^5 to 2^19 on 2026-12-19).
pub(crate) fn parameters_size(k: u8) -> u64 {
    (192u64 << k) + 388
}

/// The files a shielded transfer with its Dust fee needs, by the ledger's list (`zswap` or `dust`, the file under the
/// ledger's generation) or a parameters' name, with their sizes in bytes as the data provider
/// (`https://srs.midnight.network/`) served them for generation 10 on 2026-12-01 (project 00068's `material/manifest.json`).
/// The Zswap signing circuit's files (`zswap/10/sign.*`) are not here: a shielded transfer makes no Zswap signature.
const TRANSFER_MATERIAL: &[(&str, &str, u64)] = &[
    ("zswap", "spend.prover", 11_020_001),
    ("zswap", "spend.verifier", 2_311),
    ("zswap", "spend.bzkir", 1_294),
    ("zswap", "output.prover", 5_730_182),
    ("zswap", "output.verifier", 2_311),
    ("zswap", "output.bzkir", 494),
    ("dust", "spend.prover", 2_175_878),
    ("dust", "spend.verifier", 1_351),
    ("dust", "spend.bzkir", 2_584),
    ("", "bls_midnight_2p13", 1_573_252),
    ("", "bls_midnight_2p14", 3_146_116),
    ("", "bls_midnight_2p15", 6_291_844),
];

/// One file of the proving material an app downloads: its name (the data provider's path, below its address), the
/// SHA-256 the ledger expects (hex), its size in bytes, and what it is.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct ExpectedMaterialFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub what: String,
}

/// The files of the proving material a shielded transfer with its Dust fee needs (the Zswap spend and output circuits,
/// the Dust spend circuit, the parameters for 2^13 to 2^15 rows), in the data provider's order: 12 files, 29,947,618
/// bytes. An app downloads each from `<source>/<name>`, checks its SHA-256, and hands them to `ProvingMaterial`.
#[uniffi::export]
pub fn proving_material_files() -> Vec<ExpectedMaterialFile> {
    TRANSFER_MATERIAL
        .iter()
        .map(|&(list, file, size)| {
            let (name, what) = match list {
                "zswap" | "dust" => {
                    let files = if list == "zswap" {
                        zswap::ZSWAP_EXPECTED_FILES
                    } else {
                        ledger::dust::DUST_EXPECTED_FILES
                    };
                    let (name, _, what) = files
                        .iter()
                        .find(|(name, ..)| name.starts_with(&format!("{list}/")) && name.ends_with(&format!("/{file}")))
                        .expect("the ledger lists every circuit file of a transfer");
                    (name.to_string(), what.to_string())
                }
                _ => {
                    let rows = file.trim_start_matches("bls_midnight_2p");
                    (
                        file.to_string(),
                        format!("public parameters for circuits of up to 2^{rows} rows"),
                    )
                }
            };
            let sha256 = expected_sha256(&name).expect("the ledger expects a hash for each file");
            ExpectedMaterialFile {
                name,
                sha256: to_hex(&sha256),
                size,
                what,
            }
        })
        .collect()
}

/// The public parameters for circuits of up to 2^`rows` rows, as an app downloads them when a dApp's circuit needs them
/// (`circuits.rs`): their name, the SHA-256 the ledger expects, their size. Refused above the limit on a dApp circuit's
/// rows (`MAX_CIRCUIT_ROWS`).
#[uniffi::export]
pub fn parameters_file(rows: u8) -> Result<ExpectedMaterialFile, PsError> {
    if rows > crate::circuits::MAX_CIRCUIT_ROWS {
        return Err(failed(format!(
            "a circuit of 2^{rows} rows is above the wallet's limit of 2^{}",
            crate::circuits::MAX_CIRCUIT_ROWS
        )));
    }
    let name = format!("bls_midnight_2p{rows}");
    let sha256 = expected_sha256(&name).ok_or_else(|| failed(format!("the ledger lists no {name}")))?;
    Ok(ExpectedMaterialFile {
        name,
        sha256: to_hex(&sha256),
        size: parameters_size(rows),
        what: format!("public parameters for circuits of up to 2^{rows} rows"),
    })
}

/// The unproved transaction's bytes as `prove` receives them from Swift: UniFFI's buffer is zeroed as soon as the bytes
/// are read out of it, and the bytes read are zeroed when this is dropped. Swift sees a `Data`, as for any `Vec<u8>`:
/// the lifting below is `Vec<u8>`'s (an `i32` count, big-endian, then the bytes) with the zeroing added.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl SecretBytes {
    /// Reads the bytes out of a buffer UniFFI filled, then zeroes the whole buffer, read or not.
    fn read_and_zero(buffer: &mut [u8]) -> uniffi::Result<Self> {
        let read = (|| {
            let mut rest: &[u8] = buffer;
            let value = <Self as uniffi::Lift<crate::UniFfiTag>>::try_read(&mut rest)?;
            if !rest.is_empty() {
                uniffi::deps::anyhow::bail!("junk data left in buffer after lifting (count: {})", rest.len());
            }
            Ok(value)
        })();
        buffer.zeroize();
        read
    }

    /// The bytes, for this library's other readers of a secret (`prove_server.rs`).
    #[cfg(feature = "proof-server")]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

// SAFETY: the same wire form as `Vec<u8>`'s `Lift` (uniffi_core 0.29.5, `ffi_converter_impls.rs`), which the Swift
// bindings write for a `Data`, and the same type metadata (`TYPE_ID_META` below), so the bindings are generated as for a
// `Vec<u8>`.
unsafe impl uniffi::Lift<crate::UniFfiTag> for SecretBytes {
    type FfiType = uniffi::RustBuffer;

    fn try_lift(buffer: uniffi::RustBuffer) -> uniffi::Result<Self> {
        let mut held = buffer.destroy_into_vec();
        Self::read_and_zero(&mut held)
    }

    fn try_read(buffer: &mut &[u8]) -> uniffi::Result<Self> {
        if buffer.len() < 4 {
            uniffi::deps::anyhow::bail!("not enough bytes for a length");
        }
        let (count, rest) = buffer.split_at(4);
        let count = usize::try_from(i32::from_be_bytes(count.try_into().expect("four bytes")))?;
        if rest.len() < count {
            uniffi::deps::anyhow::bail!("not enough bytes for {count} bytes");
        }
        let (bytes, rest) = rest.split_at(count);
        *buffer = rest;
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }
}

impl uniffi::TypeId<crate::UniFfiTag> for SecretBytes {
    const TYPE_ID_META: uniffi::MetadataBuffer = <Vec<u8> as uniffi::TypeId<crate::UniFfiTag>>::TYPE_ID_META;
}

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

impl ProvingMaterial {
    /// A copy of the file `name`, when held.
    pub(crate) fn file(&self, name: &str) -> Option<Vec<u8>> {
        self.files.get(name).cloned()
    }
}

/// The key resolver and parameter provider of one `prove` call, over the material: the ledger's key locations
/// (`midnight/zswap/spend`, `midnight/zswap/output`, `midnight/zswap/sign`, `midnight/dust/spend`) to the files of the
/// same names as the ledger's own resolvers (`ZswapResolver`, `DustResolver`) read. It notes what it was asked for and
/// did not hold, for the refusal's reason, and keeps the parameters it has read for the rest of the call.
pub(crate) struct MaterialResolver<'a> {
    material: &'a ProvingMaterial,
    missing: Mutex<BTreeSet<String>>,
    parameters: Mutex<HashMap<u8, ParamsProver>>,
}

impl<'a> MaterialResolver<'a> {
    pub(crate) fn new(material: &'a ProvingMaterial) -> Self {
        Self {
            material,
            missing: Mutex::new(BTreeSet::new()),
            parameters: Mutex::new(HashMap::new()),
        }
    }

    /// Why a proof failed: the files it was asked for and did not hold, or none.
    pub(crate) fn lacking(&self) -> Option<String> {
        let missing = self.missing.lock().expect("not poisoned");
        if missing.is_empty() {
            None
        } else {
            let names: Vec<&str> = missing.iter().map(String::as_str).collect();
            Some(format!("the proving material lacks {}", names.join(", ")))
        }
    }
}

impl MaterialResolver<'_> {
    /// The data provider's file root for a key location, read from the ledger's own list of files
    /// (`zswap/<generation>/spend`, …), so the generation is the ledger's.
    pub(crate) fn file_root(location: &str) -> Option<String> {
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

/// The proofs of an unproved transaction, made by the ledger's own prover on a pool of `threads` threads, before the
/// binding: what `prove` binds and `proveUnsealed` hands back. The bytes are zeroed once the ledger has read them.
fn prove_unbound(unproven: SecretBytes, material: &ProvingMaterial, threads: u32) -> Result<ProvedUnbound, PsError> {
    if !(1..=MAX_THREADS).contains(&threads) {
        return Err(failed(format!(
            "threads must be between 1 and {MAX_THREADS}, got {threads}"
        )));
    }
    let transaction: Unproven =
        tagged_deserialize(&mut &unproven.0[..]).map_err(|_| failed("the bytes are not an unproved transaction"))?;
    drop(unproven);
    let resolver = MaterialResolver::new(material);
    let proved = with_threads(threads, || {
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
    })?;
    proved.map_err(|_| {
        failed(
            resolver
                .lacking()
                .unwrap_or_else(|| "the prover could not prove the transaction".into()),
        )
    })
}

/// Runs `work` inside a `rayon` pool of `threads` threads, with `blst`'s pool set to the same size.
pub(crate) fn with_threads<T: Send>(threads: u32, work: impl FnOnce() -> T + Send) -> Result<T, PsError> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads as usize)
        .thread_name(|i| format!("prover-{i}"))
        .build()
        .map_err(|_| failed("the prover's threads could not be started"))?;
    threadpool::set_default_pool_threads(threads as usize);
    Ok(pool.install(work))
}

/// Proves an unproved transaction (bytes of a `Transaction<Signature, ProofPreimageMarker, PedersenRandomness>`, as
/// the ledger package's `UnprovenTransaction.serialize()` and `draftTransfer` give them) and binds it: the bytes of the
/// proved, bound transaction, as `tx.prove(…).bind().serialize()` gives them, ready to submit. `threads` (1 to 256) is
/// the size of the prover's thread pools. Blocks the calling thread until the proofs are made.
///
/// Refused: `threads` out of range, bytes that are not an unproved transaction, material that lacks a file a proof
/// needs (named in the reason), a proof the prover cannot make.
///
/// The bytes handed in are zeroed once the ledger has read the transaction from them, before the proofs start, and on
/// every refusal (`SecretBytes`).
#[uniffi::export]
pub fn prove(unproven: SecretBytes, material: Arc<ProvingMaterial>, threads: u32) -> Result<Vec<u8>, PsError> {
    let proved = prove_unbound(unproven, &material, threads)?;
    let bound: Proved = proved.seal(OsRng);
    let mut bytes = Vec::new();
    tagged_serialize(&bound, &mut bytes).map_err(|_| failed("the proved transaction could not be serialized"))?;
    Ok(bytes)
}

/// Proves an unproved transaction as `prove` does, and does not bind it: the bytes of the proved, unbound transaction
/// (`Transaction<Signature, ProofMarker, PedersenRandomness>`, as the ledger package's `tx.prove(…).serialize()` gives
/// them), which `sealBalance` merges with a dApp's before the whole is bound. The wallet's part of a dApp's
/// transaction (spec 00099, Part 4): its Dust fee intent, proved with the wallet's own material. Refused as `prove`.
#[uniffi::export]
pub fn prove_unsealed(unproven: SecretBytes, material: Arc<ProvingMaterial>, threads: u32) -> Result<Vec<u8>, PsError> {
    let proved = prove_unbound(unproven, &material, threads)?;
    let mut bytes = Vec::new();
    tagged_serialize(&proved, &mut bytes).map_err(|_| failed("the proved transaction could not be serialized"))?;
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
            let refused = prove(vec![].into(), material.clone(), threads);
            assert!(matches!(refused, Err(PsError::Failed { reason }) if reason.contains("threads must be")));
        }
        let refused = prove(vec![0; 16].into(), material, 1);
        assert!(matches!(refused, Err(PsError::Failed { reason }) if reason.contains("not an unproved transaction")));
    }

    /// The buffer UniFFI filled, as the Swift bindings write a `Data` (an `i32` count, big-endian, then the bytes).
    fn wire(bytes: &[u8]) -> Vec<u8> {
        let mut buffer = (bytes.len() as i32).to_be_bytes().to_vec();
        buffer.extend_from_slice(bytes);
        buffer
    }

    #[test]
    fn secret_bytes_are_read_as_vec_u8_is_and_the_buffer_is_zeroed() {
        let secret = b"an unproved transaction".to_vec();
        let mut buffer = wire(&secret);
        let read = SecretBytes::read_and_zero(&mut buffer).expect("read");
        assert_eq!(&read.0[..], &secret[..]);
        assert!(buffer.iter().all(|&b| b == 0), "the buffer is zeroed");
        // As `Vec<u8>` reads the same buffer.
        let as_vec = <Vec<u8> as uniffi::Lift<crate::UniFfiTag>>::try_read(&mut &wire(&secret)[..]).unwrap();
        assert_eq!(as_vec, secret);
        // Refused, and zeroed all the same: a count past the end, junk after the bytes.
        let mut short = wire(&secret);
        short.truncate(10);
        assert!(SecretBytes::read_and_zero(&mut short).is_err());
        assert!(short.iter().all(|&b| b == 0));
        let mut junk = wire(&secret);
        junk.push(7);
        assert!(SecretBytes::read_and_zero(&mut junk).is_err());
        assert!(junk.iter().all(|&b| b == 0));
        // The same type metadata as `Vec<u8>`, so Swift sees a `Data`.
        assert_eq!(
            <SecretBytes as uniffi::TypeId<crate::UniFfiTag>>::TYPE_ID_META.as_ref(),
            <Vec<u8> as uniffi::TypeId<crate::UniFfiTag>>::TYPE_ID_META.as_ref()
        );
    }

    #[test]
    fn the_transfer_material_is_twelve_files_the_ledger_knows() {
        let files = proving_material_files();
        let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "zswap/10/spend.prover",
                "zswap/10/spend.verifier",
                "zswap/10/spend.bzkir",
                "zswap/10/output.prover",
                "zswap/10/output.verifier",
                "zswap/10/output.bzkir",
                "dust/10/spend.prover",
                "dust/10/spend.verifier",
                "dust/10/spend.bzkir",
                "bls_midnight_2p13",
                "bls_midnight_2p14",
                "bls_midnight_2p15",
            ]
        );
        assert_eq!(files.iter().map(|f| f.size).sum::<u64>(), 29_947_618);
        assert_eq!(
            files[0].sha256,
            "19d234b5c68b7212ad6b0ec9334a95594748154128f3704eb576bcc843cc5c45"
        );
        assert_eq!(
            files[11].sha256,
            "724c7c3d779148bb113c7ee9c034b2f27db16e6bdf315fde90105a9bad00b1de"
        );
        for file in &files {
            assert_eq!(
                expected_sha256(&file.name).map(|h| to_hex(&h)),
                Some(file.sha256.clone())
            );
            assert!(!file.what.is_empty());
        }
    }
}
