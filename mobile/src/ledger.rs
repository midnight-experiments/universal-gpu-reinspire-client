//! The ledger's functions the sync needs, from `midnight-ledger-v9` 1.0.2 (the release the prover's package
//! `@midnightntwrk/ledger-v9` 1.0.2 is built from; the web wallet's 1.0.1 differs only in contract-call partitioning),
//! as the web wallet calls them through its package:
//!
//! - shielded: `coinCommitment(coin, coinPublicKey)` (the scan kernel's `commitment`) and `coinNullifier(coin, keys)`;
//! - Dust: `dustFirstNonce`, `dustCommitment`, `dustNullifier`, `successorDustUtxo` and `updatedValue`, the Dust
//!   parameters an argument (`DustParameters`, from the Dust manifest);
//! - the tree hashes of the Zswap commitment tree, the Dust commitment tree and the Dust generation tree, as UmbraDB's
//!   `src/ledger/merkle-hash.ts` takes them from the package: `treeLeaf` (`degradeToTransient` of a stored value, the
//!   scan kernel's `leaf`), `treeNode` (`transientHash` of two nodes, the kernel's `hash2`) and `dustGenerationValue`
//!   (what a generation tree's position stores, `generationValue`).
//!
//! The package takes times as `Date` and keeps whole seconds; here they are seconds since 1970.

use crate::{PsError, WalletKeys, bytes32, decimal_u128, field, field_bytes};
use base_crypto::hash::HashOutput;
use base_crypto::time::{Duration, Timestamp};
use coin_structure::coin::{Info, Nonce, ShieldedTokenType};
use coin_structure::transfer::SenderEvidence;
use ledger::dust::{self as dust, DustPublicKey, InitialNonce};
use std::borrow::Cow;
use std::sync::Arc;
use transient_crypto::hash::degrade_to_transient;

/// A shielded coin, as the package's `ShieldedCoinInfo`: its nonce (32 bytes), its token type (32 bytes) and its value
/// (a decimal string; a `u128` in the ledger).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct ShieldedCoin {
    pub nonce: Vec<u8>,
    pub token_type: Vec<u8>,
    pub value: String,
}

/// A Dust output with its place in the Dust commitment tree, as the package's `QualifiedDustOutput`.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct QualifiedDustOutput {
    /// Its value when it was made, in specks (a decimal string; a `u128` in the ledger).
    pub initial_value: String,
    /// The owner's Dust public key, 32 bytes little-endian.
    pub owner: Vec<u8>,
    /// Its nonce, a field element, 32 bytes little-endian.
    pub nonce: Vec<u8>,
    /// Its place in its chain: 0 for the first coin of a Night output.
    pub seq: u32,
    /// When it was made, in seconds since 1970.
    pub ctime: u64,
    /// The initial nonce of the Night output behind it, 32 bytes.
    pub backing_night: Vec<u8>,
    /// Its position in the Dust commitment tree.
    pub mt_index: u64,
}

/// A Night output's Dust generation, as the package's `DustGenerationInfo`.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct DustGenerationInfo {
    /// The Night's value, in stars (a decimal string; a `u128` in the ledger).
    pub value: String,
    /// The owner's Dust public key, 32 bytes little-endian.
    pub owner: Vec<u8>,
    /// The Night output's initial nonce, 32 bytes.
    pub nonce: Vec<u8>,
    /// When the Night was spent, in seconds since 1970; `nil` while it is unspent (the ledger's `Timestamp::MAX`).
    pub dtime: Option<u64>,
}

/// The Dust parameters, as the package's `new DustParameters(nightDustRatio, generationDecayRate,
/// dustGracePeriodSeconds)` takes them from the Dust manifest.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct DustParameters {
    pub night_dust_ratio: u64,
    pub generation_decay_rate: u32,
    pub dust_grace_period_seconds: u64,
}

fn hash_output(bytes: &[u8], what: &str) -> Result<HashOutput, PsError> {
    Ok(HashOutput(bytes32(bytes, what)?))
}

pub(crate) fn coin_info(coin: &ShieldedCoin) -> Result<Info, PsError> {
    Ok(Info {
        value: decimal_u128(&coin.value, "a coin's value")?,
        type_: ShieldedTokenType(hash_output(&coin.token_type, "a coin's token type")?),
        nonce: Nonce(hash_output(&coin.nonce, "a coin's nonce")?),
    })
}

/// A coin in the scan kernel's 80-byte layout: value (16, little-endian), token type (32), nonce (32).
fn kernel_coin(coin: &ShieldedCoin) -> Result<[u8; pss_kernel::COIN_BYTES], PsError> {
    let info = coin_info(coin)?;
    let mut out = [0u8; pss_kernel::COIN_BYTES];
    pss_kernel::write_coin(&info, &mut out);
    Ok(out)
}

pub(crate) fn qualified(output: &QualifiedDustOutput) -> Result<dust::QualifiedDustOutput, PsError> {
    Ok(dust::QualifiedDustOutput {
        initial_value: decimal_u128(&output.initial_value, "a Dust output's initial value")?,
        owner: DustPublicKey(field(&output.owner, "a Dust output's owner")?),
        nonce: field(&output.nonce, "a Dust output's nonce")?,
        seq: output.seq,
        ctime: Timestamp::from_secs(output.ctime),
        backing_night: InitialNonce(hash_output(&output.backing_night, "a Dust output's backing Night")?),
        mt_index: output.mt_index,
    })
}

fn qualified_record(output: &dust::QualifiedDustOutput) -> QualifiedDustOutput {
    QualifiedDustOutput {
        initial_value: output.initial_value.to_string(),
        owner: field_bytes(output.owner.0),
        nonce: field_bytes(output.nonce),
        seq: output.seq,
        ctime: output.ctime.to_secs(),
        backing_night: output.backing_night.0.0.to_vec(),
        mt_index: output.mt_index,
    }
}

pub(crate) fn generation(info: &DustGenerationInfo) -> Result<dust::DustGenerationInfo, PsError> {
    Ok(dust::DustGenerationInfo {
        value: decimal_u128(&info.value, "a generation's Night value")?,
        owner: DustPublicKey(field(&info.owner, "a generation's owner")?),
        nonce: InitialNonce(hash_output(&info.nonce, "a generation's nonce")?),
        dtime: info.dtime.map_or(Timestamp::MAX, Timestamp::from_secs),
    })
}

pub(crate) fn parameters(p: &DustParameters) -> Result<dust::DustParameters, PsError> {
    let grace = i128::from(p.dust_grace_period_seconds);
    Ok(dust::DustParameters {
        night_dust_ratio: p.night_dust_ratio,
        generation_decay_rate: p.generation_decay_rate,
        dust_grace_period: Duration::from_secs(grace),
    })
}

// ---- Shielded ----

/// `coinCommitment(coin, coinPublicKey)`: the coin's commitment for a 32-byte coin public key, 32 bytes.
#[uniffi::export]
pub fn coin_commitment(coin: ShieldedCoin, coin_public_key: Vec<u8>) -> Result<Vec<u8>, PsError> {
    let key = bytes32(&coin_public_key, "a coin public key")?;
    Ok(pss_kernel::commitment_of(&kernel_coin(&coin)?, &key).to_vec())
}

/// `coinNullifier(coin, coinSecretKey)` with the wallet's coin secret key: the coin's nullifier, 32 bytes.
#[uniffi::export]
pub fn coin_nullifier(coin: ShieldedCoin, keys: Arc<WalletKeys>) -> Result<Vec<u8>, PsError> {
    let evidence = SenderEvidence::User(Cow::Borrowed(&keys.zswap().coin_secret_key));
    Ok(coin_info(&coin)?.nullifier(&evidence).0.0.to_vec())
}

// ---- Dust ----

/// `dustFirstNonce(backingNight, dustPublicKey)`: the nonce of the first Dust coin of a Night output, 32 bytes
/// little-endian.
#[uniffi::export]
pub fn dust_first_nonce(backing_night: Vec<u8>, owner: Vec<u8>) -> Result<Vec<u8>, PsError> {
    let night = InitialNonce(hash_output(&backing_night, "a backing Night")?);
    let owner = DustPublicKey(field(&owner, "a Dust public key")?);
    Ok(field_bytes(dust::dust_first_nonce(&night, &owner)))
}

/// `dustCommitment(output)`: the Dust output's commitment, 32 bytes little-endian (the value its position of the Dust
/// commitment tree stores).
#[uniffi::export]
pub fn dust_commitment(output: QualifiedDustOutput) -> Result<Vec<u8>, PsError> {
    Ok(field_bytes(qualified(&output)?.commitment().0))
}

/// `dustNullifier(output, dustSecretKey)` with the wallet's Dust secret key: the nullifier a spend of the output
/// publishes, 32 bytes little-endian.
#[uniffi::export]
pub fn dust_nullifier(output: QualifiedDustOutput, keys: Arc<WalletKeys>) -> Result<Vec<u8>, PsError> {
    let output = qualified(&output)?;
    Ok(field_bytes(output.nullifier(keys.dust()?).0))
}

/// `successorDustUtxo(output, now, subtractFee, newCommitmentIndex, generation, dustSecretKey, parameters)` with the
/// wallet's Dust secret key: the output a spend at `now` (seconds) paying `subtract_fee` specks (a decimal string)
/// makes, at position `new_commitment_index`.
#[uniffi::export]
pub fn successor_dust_utxo(
    output: QualifiedDustOutput,
    now: u64,
    subtract_fee: String,
    new_commitment_index: u64,
    generation_info: DustGenerationInfo,
    keys: Arc<WalletKeys>,
    dust_parameters: DustParameters,
) -> Result<QualifiedDustOutput, PsError> {
    let next = dust::successor_utxo(
        &qualified(&output)?,
        &Timestamp::from_secs(now),
        decimal_u128(&subtract_fee, "a fee")?,
        new_commitment_index,
        &generation(&generation_info)?,
        keys.dust()?,
        &parameters(&dust_parameters)?,
    );
    Ok(qualified_record(&next))
}

/// `updatedValue(ctime, initialValue, generation, now, parameters)`: what a Dust output made at `ctime` (seconds) with
/// `initial_value` specks (a decimal string) is worth at `now` (seconds), in specks, a decimal string.
#[uniffi::export]
pub fn updated_value(
    ctime: u64,
    initial_value: String,
    generation_info: DustGenerationInfo,
    now: u64,
    dust_parameters: DustParameters,
) -> Result<String, PsError> {
    let output = dust::DustOutput {
        initial_value: decimal_u128(&initial_value, "a Dust output's initial value")?,
        owner: DustPublicKey(Default::default()),
        nonce: Default::default(),
        seq: 0,
        ctime: Timestamp::from_secs(ctime),
    };
    let value = output.updated_value(
        &generation(&generation_info)?,
        Timestamp::from_secs(now),
        &parameters(&dust_parameters)?,
    );
    Ok(value.to_string())
}

// ---- Tree hashes ----

/// The leaf of a stored value in any of the three trees (a coin commitment, a Dust commitment, a generation value):
/// `degradeToTransient`, its bytes 0 to 30 as a field element, 32 bytes little-endian. The scan kernel's `leaf`.
#[uniffi::export]
pub fn tree_leaf(value: Vec<u8>) -> Result<Vec<u8>, PsError> {
    Ok(field_bytes(degrade_to_transient(hash_output(
        &value,
        "a stored value",
    )?)))
}

/// The node above two nodes (32 bytes little-endian each): `transientHash` of the two, the ledger's
/// `transient_hash(&[left, right])`; refuses a value that is not a field element. The scan kernel's `hash2`.
#[uniffi::export]
pub fn tree_node(left: Vec<u8>, right: Vec<u8>) -> Result<Vec<u8>, PsError> {
    Ok(field_bytes(pss_kernel::hash2(
        field(&left, "a left node")?,
        field(&right, "a right node")?,
    )))
}

/// What a position of the Dust generation tree stores for a generation (`generationValue` of UmbraDB's
/// `src/ledger/merkle-hash.ts`): the ledger's `DustGenerationInfo::merkle_hash`, 32 bytes whose byte 31 is zero.
#[uniffi::export]
pub fn dust_generation_value(generation_info: DustGenerationInfo) -> Result<Vec<u8>, PsError> {
    Ok(generation(&generation_info)?.merkle_hash().0.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_that_is_not_a_decimal_integer_is_refused() {
        let coin = |value: &str| ShieldedCoin {
            nonce: vec![0; 32],
            token_type: vec![0; 32],
            value: value.into(),
        };
        for bad in ["", "-1", "1e3", " 1", "0x10", "340282366920938463463374607431768211456"] {
            assert!(coin_commitment(coin(bad), vec![0; 32]).is_err(), "{bad:?}");
        }
        assert!(coin_commitment(coin("340282366920938463463374607431768211455"), vec![0; 32]).is_ok());
    }

    #[test]
    fn a_node_that_is_not_a_field_element_is_refused() {
        assert!(tree_node(vec![0xff; 32], vec![0; 32]).is_err());
        assert!(tree_node(vec![0; 31], vec![0; 32]).is_err());
        assert_eq!(tree_node(vec![0; 32], vec![0; 32]).unwrap().len(), 32);
    }
}
