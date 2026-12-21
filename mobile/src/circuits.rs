//! A dApp's circuits, checked and proved in the app (feature `prover`; spec 00099, Part 4): the `check` and `prove` of
//! the DApp Connector's proving provider, as the web wallet's `src/prove/circuits.ts` and `circuit-runtime.ts` make
//! them, with the ledger's own provers called natively.
//!
//! - **Key material**: a key location of the wallet's own (`midnight/zswap/spend`, `midnight/zswap/output`,
//!   `midnight/zswap/sign`, `midnight/dust/spend`) is checked and proved from the wallet's proving material only, and
//!   material a page supplies for it is refused. Any other location is checked from the ZKIR the page supplied, and
//!   proved from the ZKIR, prover key and verifier key it supplied. The location is the preimage's own: a call that
//!   names another is refused.
//! - **ZKIR v2 and v3**: the ZKIR's tag chooses the prover, as the ledger's proving provider does (`midnight-ledger-v9`
//!   1.0.2, `src/test_utilities.rs`, `CombinedProofProvider`): `ir-source[v2]` and `ir-source[v2-generic]` go to
//!   `midnight-zkir` 2.2.0, `ir-source[v3-generic]` (Compact 0.36 and later) to `midnight-zkir` 3.2.1.
//! - **Parameters** for the circuit's size come from the material handed in, whose files `ProvingMaterial` checks
//!   against the ledger's hashes; an app fetches the file `parametersFile(circuitRows(ir))` names when it lacks it.
//! - **Limits** (`circuitLimits`): a circuit of more than 2^15 rows, a ZKIR, key or preimage above its size, is refused
//!   with its size. The wallet's own circuits are 2^13 to 2^15 rows.
//! - Each proof is verified against the verifier key before it is returned (`ProofPreimage::prove` checks its own).
//!
//! What crosses is the page's own: its preimage (inputs of its transaction, not the wallet's) and its key material.
//! The wallet's keys are not involved.

use crate::prove::{MaterialResolver, ProvingMaterial, with_threads};
use crate::{PsError, failed};
use rand::rngs::OsRng;
use serialize::{peek_tag, tagged_deserialize, tagged_serialize};
use std::io;
use std::sync::Arc;
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{
    KeyLocation, ProofPreimage, ProvingError, ProvingKeyMaterial, ProvingProvider, Resolver, Zkir,
};

/// The most rows a dApp's circuit may have, as a power of two: the largest of the wallet's own circuits (a Zswap spend).
pub const MAX_CIRCUIT_ROWS: u8 = 15;
/// The largest ZKIR, prover key, verifier key and preimage a page may hand in, in bytes.
const MAX_IR_BYTES: u64 = 4 << 20;
const MAX_PROVER_KEY_BYTES: u64 = 32 << 20;
const MAX_VERIFIER_KEY_BYTES: u64 = 1 << 20;
const MAX_PREIMAGE_BYTES: u64 = 16 << 20;
/// The most threads a proof takes, as `prove`.
const MAX_THREADS: u32 = 256;

/// The limits on a dApp's circuit and its material.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CircuitLimits {
    /// The most rows, as a power of two.
    pub rows: u8,
    pub ir_bytes: u64,
    pub prover_key_bytes: u64,
    pub verifier_key_bytes: u64,
    pub preimage_bytes: u64,
}

/// The limits on a dApp's circuit and its material: a circuit or a piece above them is refused with its size.
#[uniffi::export]
pub fn circuit_limits() -> CircuitLimits {
    CircuitLimits {
        rows: MAX_CIRCUIT_ROWS,
        ir_bytes: MAX_IR_BYTES,
        prover_key_bytes: MAX_PROVER_KEY_BYTES,
        verifier_key_bytes: MAX_VERIFIER_KEY_BYTES,
        preimage_bytes: MAX_PREIMAGE_BYTES,
    }
}

/// A dApp's key material for one key location, as its page supplied it: the ZKIR, the prover key and the verifier key,
/// each as the ledger serializes it with its tag.
#[derive(uniffi::Record, Clone, PartialEq, Eq)]
pub struct CircuitMaterial {
    pub ir: Vec<u8>,
    pub prover_key: Vec<u8>,
    pub verifier_key: Vec<u8>,
}

impl std::fmt::Debug for CircuitMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CircuitMaterial")
            .field("ir", &self.ir.len())
            .field("prover_key", &self.prover_key.len())
            .field("verifier_key", &self.verifier_key.len())
            .finish()
    }
}

/// Whether a key location is one of the wallet's own circuits, proved from its own material only.
#[uniffi::export]
pub fn is_wallet_circuit(key_location: String) -> bool {
    MaterialResolver::file_root(&key_location).is_some()
}

/// A ZKIR read by the version its tag names.
pub(crate) enum Ir {
    V2(zkir::IrSource),
    V3(zkir_v3::IrSource),
}

impl Ir {
    fn read(bytes: &[u8], location: &str) -> Result<Self, PsError> {
        let tag = peek_tag(&mut io::Cursor::new(bytes))
            .map_err(|_| failed(format!("the ZKIR of {location} is not a tagged ZKIR")))?;
        match tag.as_str() {
            "ir-source[v2]" | "ir-source[v2-generic]" => zkir::IrSource::load_from_tagged(io::Cursor::new(bytes))
                .map(Ir::V2)
                .map_err(|e| failed(format!("the ZKIR of {location} does not read as ZKIR v2: {e}"))),
            "ir-source[v3-generic]" => tagged_deserialize::<zkir_v3::IrSource>(&mut &bytes[..])
                .map(Ir::V3)
                .map_err(|e| failed(format!("the ZKIR of {location} does not read as ZKIR v3: {e}"))),
            other => Err(failed(format!(
                "the ZKIR of {location} is {other}, which the wallet does not prove"
            ))),
        }
    }

    fn rows(&self) -> u8 {
        match self {
            Ir::V2(ir) => ir.k(),
            Ir::V3(ir) => ir.k(),
        }
    }

    fn check(&self, preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, ProvingError> {
        match self {
            Ir::V2(ir) => preimage.check(ir),
            Ir::V3(ir) => preimage.check(ir),
        }
    }
}

/// The circuit's rows as a power of two (its `k`), read from its ZKIR (v2 or v3): the parameters its proof needs are
/// `bls_midnight_2p<k>`. Refused: bytes that are not a ZKIR of either version.
#[uniffi::export]
pub fn circuit_rows(ir: Vec<u8>) -> Result<u8, PsError> {
    Ok(Ir::read(&ir, "the circuit")?.rows())
}

fn within(what: &str, location: &str, size: usize, limit: u64) -> Result<(), PsError> {
    if size as u64 > limit {
        return Err(failed(format!(
            "the {what} of {location} is {size} bytes, above the wallet's limit of {limit}"
        )));
    }
    Ok(())
}

/// The preimage a page handed in, read; refused when it names another key location than the call.
pub(crate) fn read_preimage(bytes: &[u8], key_location: &str) -> Result<ProofPreimage, PsError> {
    within("preimage", key_location, bytes.len(), MAX_PREIMAGE_BYTES)?;
    let preimage: ProofPreimage = tagged_deserialize(&mut &bytes[..])
        .map_err(|_| failed("the proof's input is not a serialized proof preimage"))?;
    if preimage.key_location.0 != key_location {
        return Err(failed(format!(
            "the proof's input is for {}, not {key_location}",
            preimage.key_location.0
        )));
    }
    Ok(preimage)
}

/// Refused: key material a page supplied for one of the wallet's own key locations.
pub(crate) fn no_page_material(key_location: &str, supplied: bool) -> Result<(), PsError> {
    if supplied {
        return Err(failed(format!(
            "{key_location} is one of the wallet's own circuits: its key material is the wallet's"
        )));
    }
    Ok(())
}

/// The ZKIR a page supplied for a key location of its own, within its limit; refused when it supplied none.
pub(crate) fn page_ir<'a>(key_location: &str, supplied: Option<&'a [u8]>) -> Result<&'a [u8], PsError> {
    let ir = supplied.ok_or_else(|| failed(format!("the wallet holds no ZKIR of {key_location}")))?;
    within("ZKIR", key_location, ir.len(), MAX_IR_BYTES)?;
    Ok(ir)
}

/// The prover key and the verifier key a page supplied, within their limits.
pub(crate) fn keys_within(key_location: &str, circuit: &CircuitMaterial) -> Result<(), PsError> {
    within(
        "prover key",
        key_location,
        circuit.prover_key.len(),
        MAX_PROVER_KEY_BYTES,
    )?;
    within(
        "verifier key",
        key_location,
        circuit.verifier_key.len(),
        MAX_VERIFIER_KEY_BYTES,
    )
}

/// The ZKIR of a check or a proof: the wallet's own for its own key locations, the page's for any other.
fn ir_of(key_location: &str, supplied: Option<&[u8]>, material: &ProvingMaterial) -> Result<Vec<u8>, PsError> {
    match MaterialResolver::file_root(key_location) {
        Some(root) => {
            no_page_material(key_location, supplied.is_some())?;
            material
                .file(&format!("{root}.bzkir"))
                .ok_or_else(|| failed(format!("the proving material lacks {root}.bzkir")))
        }
        None => Ok(page_ir(key_location, supplied)?.to_vec()),
    }
}

/// The ZKIR read, its rows within the limit.
pub(crate) fn read_ir(bytes: &[u8], key_location: &str) -> Result<Ir, PsError> {
    let ir = Ir::read(bytes, key_location)?;
    let rows = ir.rows();
    if rows > MAX_CIRCUIT_ROWS {
        return Err(failed(format!(
            "{key_location} is a circuit of 2^{rows} rows, above the wallet's limit of 2^{MAX_CIRCUIT_ROWS}"
        )));
    }
    Ok(ir)
}

/// The transcript checks of a proof's input (`ProvingProvider.check`): for each public-input block of the circuit, none
/// when the preimage holds it, or the number of zeros it is padded with when the preimage skipped it. `preimage` is
/// the ledger's tagged `ProofPreimage` the page handed in; `ir` is the ZKIR the page supplied for `key_location`, and
/// none for the wallet's own key locations, whose ZKIR comes from `material`.
///
/// Refused: a preimage that does not read or names another key location, a ZKIR supplied for one of the wallet's own
/// key locations or missing for another, material above the limits, a ZKIR of neither version, a preimage the circuit
/// does not accept.
#[uniffi::export]
pub fn check_circuit(
    preimage: Vec<u8>,
    key_location: String,
    ir: Option<Vec<u8>>,
    material: Arc<ProvingMaterial>,
) -> Result<Vec<Option<u64>>, PsError> {
    let preimage = read_preimage(&preimage, &key_location)?;
    let ir = read_ir(&ir_of(&key_location, ir.as_deref(), &material)?, &key_location)?;
    let skips = ir.check(&preimage).map_err(|e| {
        failed(format!(
            "the proof's input does not satisfy the circuit {key_location}: {e}"
        ))
    })?;
    Ok(skips.into_iter().map(|skip| skip.map(|n| n as u64)).collect())
}

/// The page's key material for its one key location.
struct Supplied<'a> {
    location: &'a str,
    material: &'a CircuitMaterial,
}

impl Resolver for Supplied<'_> {
    async fn resolve_key(&self, key: KeyLocation) -> io::Result<Option<ProvingKeyMaterial>> {
        Ok((key.0 == self.location).then(|| ProvingKeyMaterial {
            prover_key: self.material.prover_key.clone(),
            verifier_key: self.material.verifier_key.clone(),
            ir_source: self.material.ir.clone(),
        }))
    }
}

/// A non-negative decimal integer below the field's modulus, as the field element the ledger's package makes of a
/// `bigint` (`overwriteBindingInput`).
pub(crate) fn field_of_decimal(text: &str) -> Result<Fr, PsError> {
    let refuse =
        || failed("overwriteBindingInput is not a field element: a non-negative integer below the field's modulus");
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(refuse());
    }
    // Little-endian, 32 bytes: each digit multiplies by ten and adds.
    let mut value = [0u8; 32];
    for digit in text.bytes().map(|b| u32::from(b - b'0')) {
        let mut carry = digit;
        for byte in value.iter_mut() {
            let next = u32::from(*byte) * 10 + carry;
            *byte = (next & 0xff) as u8;
            carry = next >> 8;
        }
        if carry != 0 {
            return Err(refuse());
        }
    }
    Fr::from_le_bytes(&value).ok_or_else(refuse)
}

/// A proof of a proof's input (`ProvingProvider.prove`): the ledger's tagged `Proof`, verified against the verifier key
/// before it is returned. `preimage` is the ledger's tagged `ProofPreimage` the page handed in; `overwrite_binding_input`
/// (a decimal integer) replaces its binding input when given; `circuit` is the page's key material for `key_location`,
/// and none for the wallet's own key locations, which are proved from `material`. `material` holds the parameters the
/// circuit's rows need (`bls_midnight_2p<k>`), and for the wallet's own key locations their files. `threads` (1 to 256)
/// is the size of the prover's thread pools. Blocks the calling thread until the proof is made.
///
/// Refused as `checkCircuit`, and: `threads` out of range, a binding input that is not a field element, material that
/// lacks a file the proof needs (named), a proof the prover cannot make or that does not verify.
#[uniffi::export]
pub fn prove_circuit(
    preimage: Vec<u8>,
    key_location: String,
    overwrite_binding_input: Option<String>,
    circuit: Option<CircuitMaterial>,
    material: Arc<ProvingMaterial>,
    threads: u32,
) -> Result<Vec<u8>, PsError> {
    if !(1..=MAX_THREADS).contains(&threads) {
        return Err(failed(format!(
            "threads must be between 1 and {MAX_THREADS}, got {threads}"
        )));
    }
    let mut preimage = read_preimage(&preimage, &key_location)?;
    if let Some(text) = overwrite_binding_input {
        preimage.binding_input = field_of_decimal(&text)?;
    }
    let own = MaterialResolver::file_root(&key_location).is_some();
    if let Some(supplied) = &circuit {
        keys_within(&key_location, supplied)?;
    }
    let ir = read_ir(
        &ir_of(&key_location, circuit.as_ref().map(|c| &c.ir[..]), &material)?,
        &key_location,
    )?;
    let resolver = MaterialResolver::new(&material);
    let made = with_threads(threads, || {
        futures::executor::block_on(async {
            match (&ir, &circuit) {
                // The wallet's own circuits are ZKIR v2, proved as `prove` proves them.
                (Ir::V2(_), None) if own => {
                    zkir::LocalProvingProvider {
                        rng: OsRng,
                        params: &resolver,
                        resolver: &resolver,
                    }
                    .prove(&preimage, None)
                    .await
                }
                (Ir::V2(_), Some(supplied)) => {
                    let supplied = Supplied {
                        location: &key_location,
                        material: supplied,
                    };
                    zkir::LocalProvingProvider {
                        rng: OsRng,
                        params: &resolver,
                        resolver: &supplied,
                    }
                    .prove(&preimage, None)
                    .await
                }
                (Ir::V3(_), Some(supplied)) => {
                    let supplied = Supplied {
                        location: &key_location,
                        material: supplied,
                    };
                    preimage
                        .prove::<zkir_v3::IrSource>(OsRng, &resolver, &supplied)
                        .await
                        .map(|(proof, _)| proof)
                }
                _ => Err(ProvingError::msg("no key material")),
            }
        })
    })?;
    let proof = made.map_err(|e| {
        failed(resolver.lacking().unwrap_or_else(|| {
            if own {
                format!("the prover could not prove {key_location}")
            } else if circuit.is_none() {
                format!("the wallet holds no prover key and verifier key of {key_location}")
            } else {
                let mut why = e.to_string();
                why.truncate(300);
                format!("the prover could not prove {key_location}: {why}")
            }
        }))
    })?;
    let mut bytes = Vec::new();
    tagged_serialize(&proof, &mut bytes).map_err(|_| failed("the proof could not be serialized"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binding_input_is_a_field_element() {
        assert_eq!(field_of_decimal("0").unwrap(), Fr::from(0u64));
        assert_eq!(
            field_of_decimal("1234567890123").unwrap(),
            Fr::from(1_234_567_890_123u64)
        );
        for text in ["", "-1", "1.5", "0x10", " 1"] {
            assert!(field_of_decimal(text).is_err(), "{text:?}");
        }
        // 2^256 does not fit; the modulus itself is not a field element.
        let two_256 = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert!(field_of_decimal(two_256).is_err());
        let modulus = "52435875175126190479447740508185965837690552500527637822603658699938581184513";
        assert!(field_of_decimal(modulus).is_err());
        let below = "52435875175126190479447740508185965837690552500527637822603658699938581184512";
        assert_eq!(field_of_decimal(below).unwrap(), -Fr::from(1u64));
    }

    #[test]
    fn the_wallets_own_locations_take_no_page_material() {
        let material = ProvingMaterial::new(vec![]).unwrap();
        assert!(is_wallet_circuit("midnight/dust/spend".into()));
        assert!(!is_wallet_circuit("contract:00/increment?vk=00".into()));
        let refused = ir_of("midnight/zswap/spend", Some(&[1, 2, 3]), &material);
        assert!(
            matches!(refused, Err(PsError::Failed { reason }) if reason.contains("one of the wallet's own circuits"))
        );
        let refused = ir_of("contract:00/increment", None, &material);
        assert!(matches!(refused, Err(PsError::Failed { reason }) if reason.contains("holds no ZKIR")));
        let refused = ir_of("midnight/zswap/spend", None, &material);
        assert!(matches!(refused, Err(PsError::Failed { reason }) if reason.contains("lacks zswap/10/spend.bzkir")));
    }

    #[test]
    fn material_above_the_limits_is_refused_with_its_size() {
        let refused = within("prover key", "contract:00/big", 180 << 20, MAX_PROVER_KEY_BYTES);
        assert!(
            matches!(refused, Err(PsError::Failed { reason }) if reason.contains("188743680 bytes, above the wallet's limit of 33554432"))
        );
        assert!(within("ZKIR", "contract:00/small", 100, MAX_IR_BYTES).is_ok());
        assert!(matches!(circuit_rows(vec![1, 2, 3]), Err(PsError::Failed { .. })));
    }
}
