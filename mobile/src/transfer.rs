//! The unproved transaction of a shielded transfer, its fee paid with a Dust coin, built as the web wallet's
//! `src/send/` builds it (`umbra-web-client`): `draftTransfer` of `transfer.ts`, `shieldedTransfer` of `shielded.ts`,
//! `dustLocalState` and `payFeeWithDust` of `dust.ts`, `updatesAround` and `serializeCollapsedUpdate` of `updates.ts`.
//! The ledger crate `midnight-ledger-v9` 1.0.2 is called with the same functions, in the same order, as the web
//! wallet calls them through its package `@midnightntwrk/ledger-v9`.
//!
//! 1. **The shielded part**: each coin is spent from a one-use Zswap local state built from its path alone (the updates
//!    left of its position, the coin, the updates right of it), whose root must be the root of the wallet's last sync;
//!    then the payment, encrypted to the recipient, and the change back to this wallet.
//! 2. **The fee**: the Dust coin is spent from a one-use Dust local state built from its two paths (the generation tree
//!    and the commitment tree), whose roots must be the Dust sync's. The spend goes in an intent of its own, at the
//!    segment the caller gives (1 for a shielded transfer; 2 for an unshielded one, whose offer is in the intent at
//!    segment 1, see `unshielded.rs`), dated at the Dust sync's block time; its fee is raised until it covers the merged
//!    transaction's `feesWithMargin(parameters, 5)`.
//!
//! What Swift passes is public: the coins to spend with their paths and the root, the Dust coin with its two paths and
//! roots, the recipient's address, the amount, the ledger parameters and the time. The secret keys stay in
//! `WalletKeys`.
//!
//! **The unproved transaction is a secret.** The inputs of its proofs hold the coin secret key (each Zswap spend) and
//! the Dust secret key (the Dust spend), which the prover needs. Its bytes go to the prover and nowhere else: never to a
//! log, a file, a screenshot, or a server other than the prover the wallet's owner runs.

use crate::keys::{prefix, scale_compact};
use crate::ledger::{coin_info, generation, parameters, qualified};
use crate::{
    DustGenerationInfo, DustParameters, PsError, QualifiedDustOutput, ShieldedCoin, WalletKeys, bytes32, decimal_u128,
    failed, field, to_hex,
};
use base_crypto::time::Timestamp;
use bech32::Bech32m;
use bech32::primitives::decode::CheckedHrpstring;
use coin_structure::coin::{Info, PublicKey as CoinPublicKey, ShieldedTokenType};
use ledger::dust::{DustActions, DustLocalState};
use ledger::structure::{
    Intent, LedgerParameters, LedgerState, ProofMarker, ProofPreimageMarker, Signature, Transaction,
};
use ledger::verify::WellFormedStrictness;
use rand::{CryptoRng, Rng};
use serialize::{Deserializable, Serializable, tagged_deserialize, tagged_serialize};
use std::sync::Arc;
use storage::arena::Sp;
use storage::db::InMemoryDB;
use transient_crypto::commitment::{PedersenRandomness, PureGeneratorPedersen};
use transient_crypto::curve::Fr;
use transient_crypto::encryption;
use transient_crypto::merkle_tree::MerkleTreeCollapsedUpdate;
use zswap::local::State as ZswapLocalState;
use zswap::{Offer, Output};

/// The depth of the three trees (Zswap commitments, Dust commitments, Dust generations): a path has 32 siblings.
const TREE_DEPTH: usize = 32;
/// How long the transfer's intent stays valid, as the web wallet's `INTENT_TTL_MS`: 30 minutes.
pub(crate) const INTENT_TTL_SECONDS: u64 = 30 * 60;
/// Blocks of fee-price rise the fee allows for, as the web wallet's `FEE_BLOCKS_MARGIN` (the wallet SDK's default).
pub(crate) const FEE_BLOCKS_MARGIN: usize = 5;
/// The time a transfer is given before its Dust spend's declared time is too old for the chain: a minute in hand for
/// the proofs and the block, as `draftTransfer`.
pub(crate) const DUST_TIME_IN_HAND_SECONDS: u64 = 60;
/// The Zswap offer's segment and the fee intent's segment, as the web wallet's `0` and `{ tag: "specific", value: 1 }`.
const OFFER_SEGMENT: u16 = 0;
const FEE_SEGMENT: u16 = 1;

/// The unproved transaction, as the package's `UnprovenTransaction`.
pub(crate) type UnprovenTransaction = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;

/// A coin the transfer spends: the coin, its position in the Zswap commitment tree, and its path to the root of the
/// wallet's last sync: 32 siblings, from the leaf's level up, 32 bytes little-endian each (an empty subtree is 32 zero
/// bytes), as the web wallet's `MerklePath.siblings`.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SpendableCoin {
    pub coin: ShieldedCoin,
    pub position: u64,
    pub siblings: Vec<Vec<u8>>,
}

/// The shielded side of a transfer: the coins to spend, all of the request's token type, in the order they are spent
/// (the web wallet's `chooseCoins` order), and the root of the wallet's last shielded sync that every path leads to.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct ShieldedSpend {
    pub coins: Vec<SpendableCoin>,
    /// The Zswap commitment tree's root, 32 bytes little-endian (the manifest's `paths.root`).
    pub root: Vec<u8>,
    /// The height of that root.
    pub height: u64,
}

/// The Dust coin that pays the fee, as the web wallet's `FeeChain`: a chain's last coin, its Night record, and both its
/// paths, read at one height of the Dust sync, with that height's roots, block time and Dust parameters.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct DustFee {
    /// The chain's last coin; its owner is the wallet's Dust public key.
    pub coin: QualifiedDustOutput,
    /// The Night record behind it (`generationInfo` of the chain's first-coin record).
    pub generation_info: DustGenerationInfo,
    /// The record's position in the generation tree: the chain's index.
    pub generation_index: u64,
    /// The coin's path in the Dust commitment tree, and the record's in the generation tree: 32 siblings each, as
    /// `SpendableCoin.siblings`.
    pub commitment_siblings: Vec<Vec<u8>>,
    pub generation_siblings: Vec<Vec<u8>>,
    /// The two trees' roots at `height`, 32 bytes little-endian (the manifest's `paths.root` and
    /// `generation-paths.root`).
    pub commitment_root: Vec<u8>,
    pub generation_root: Vec<u8>,
    /// The height both paths lead to, and its block time in seconds since 1970: the Dust spend's declared time.
    pub height: u64,
    pub block_time: u64,
    pub parameters: DustParameters,
}

/// What the person asks for, as the web wallet's `TransferRequest`.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct TransferRequest {
    /// The token type, 32 bytes.
    pub token_type: Vec<u8>,
    /// Base units, a decimal string.
    pub amount: String,
    /// The recipient's address, bech32m: a shielded one (`mn_shield-addr…`) for `draftTransfer`, an unshielded one
    /// (`mn_addr…`) for `draftUnshieldedTransfer`.
    pub to: String,
}

/// A coin the transfer spends, for the review: its position, its value (a decimal string) and the nullifier its spend
/// publishes (32 bytes).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct TransferInput {
    pub position: u64,
    pub value: String,
    pub nullifier: Vec<u8>,
}

/// What a review screen shows, in public values only: the web wallet's `TransferReview` figures of a draft, and what
/// `shieldedTransfer` and `payFeeWithDust` return beside them. Times are seconds since 1970.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct TransferReview {
    pub token_type: Vec<u8>,
    pub amount: String,
    /// The recipient's address, trimmed.
    pub to: String,
    pub inputs: Vec<TransferInput>,
    /// The payment's coin commitment, 32 bytes.
    pub payment_commitment: Vec<u8>,
    /// The change back to this wallet (a decimal string) and its coin commitment; `nil` when the coins hold the amount
    /// exactly.
    pub change: Option<String>,
    pub change_commitment: Option<Vec<u8>>,
    /// The height whose Zswap root every input states, and that root (32 bytes little-endian).
    pub root_height: u64,
    pub root: Vec<u8>,
    /// The fee, in specks (a decimal string), and how many rounds it took to settle.
    pub fee: String,
    pub fee_rounds: u32,
    /// The Dust chain that pays, by its generation index; the height and time its spend is dated at.
    pub fee_chain: u64,
    pub dust_height: u64,
    pub dust_time: u64,
    /// Until when the chain takes the Dust spend: its declared time plus the grace period.
    pub good_until: u64,
    /// When the transfer's intent stops being valid.
    pub ttl: u64,
}

/// A transfer built and not proved: the unproved transaction and its review.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct TransferDraft {
    /// The unproved transaction, the ledger's tagged serialization (the package's
    /// `Transaction.deserialize("signature", "pre-proof", "pre-binding", bytes)` reads it): what the prover takes. **A
    /// secret**: it holds the coin secret key and the Dust secret key (see the module's description).
    pub transaction: Vec<u8>,
    pub review: TransferReview,
}

/// `draftTransfer(platform, keys, shielded, dust, settings, request, ledgerParameters)` up to the unproved transaction:
/// the coins of `shielded` spent, `request.amount` paid to `request.to` and the rest returned, the fee paid by the Dust
/// coin of `dust`, on network `network_id`. `ledger_parameters` are the parameters in force, serialized (the core's
/// parameters route, as the last sync read it); `now` is the time in seconds since 1970. The intent is valid for 30
/// minutes from `now`. Refuses, with the reason, as the web wallet does: a wallet with no Dust key, an address of
/// another network, coins of more than one token type, an amount not between 1 and the coins' total, a path that does
/// not lead to its root, a Dust coin whose paths are too old for the chain to take a spend dated then (less than a
/// minute left of the grace period), a fee the coin cannot pay.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn draft_transfer(
    keys: Arc<WalletKeys>,
    shielded: ShieldedSpend,
    dust: DustFee,
    network_id: String,
    request: TransferRequest,
    ledger_parameters: Vec<u8>,
    now: u64,
) -> Result<TransferDraft, PsError> {
    draft_transfer_with(
        &keys,
        &shielded,
        &dust,
        &network_id,
        &request,
        &ledger_parameters,
        now,
        &mut rand::rngs::OsRng,
    )
}

/// `draft_transfer` with the randomness the ledger draws (the spends' and outputs' commitments' randomness, the new
/// coins' nonces, the ciphertexts, the intent's binding commitment) taken from `rng`. The bindings use the system's
/// random source; a test gives a fixed stream, so two builds of the same inputs are equal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draft_transfer_with<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    shielded: &ShieldedSpend,
    dust: &DustFee,
    network_id: &str,
    request: &TransferRequest,
    ledger_parameters: &[u8],
    now: u64,
    rng: &mut R,
) -> Result<TransferDraft, PsError> {
    keys.dust()
        .map_err(|_| failed("the wallet has no Dust key: it cannot pay a fee"))?;
    let token_type = bytes32(&request.token_type, "a token type")?;
    let amount = decimal_u128(&request.amount, "the amount")?;

    // The coins, their paths, the payment and the change.
    let recipient = decode_shielded_address(&request.to, network_id)?;
    if shielded.coins.iter().any(|c| c.coin.token_type[..] != token_type[..]) {
        return Err(failed("a coin to spend is not of the token type asked for"));
    }
    let transfer = shielded_transfer(keys, shielded, &recipient, amount, rng)?;
    let base = UnprovenTransaction::new(
        network_id,
        storage::storage::HashMap::new(),
        Some(transfer.offer.clone()),
        storage::storage::HashMap::new(),
    );

    // The fee, from the Dust coin given.
    let ttl = now.saturating_add(INTENT_TTL_SECONDS);
    let (paid, good_until) = pay_fee(
        keys,
        network_id,
        &base,
        dust,
        ledger_parameters,
        now,
        ttl,
        FEE_SEGMENT,
        rng,
    )?;

    let mut transaction = Vec::new();
    tagged_serialize(&paid.transaction, &mut transaction).map_err(failed)?;
    Ok(TransferDraft {
        transaction,
        review: TransferReview {
            token_type: token_type.to_vec(),
            amount: amount.to_string(),
            to: request.to.trim().to_string(),
            inputs: transfer.inputs,
            payment_commitment: transfer.payment_commitment,
            change: transfer.change.as_ref().map(|(value, _)| value.to_string()),
            change_commitment: transfer.change.map(|(_, commitment)| commitment),
            root_height: shielded.height,
            root: shielded.root.clone(),
            fee: paid.fee.to_string(),
            fee_rounds: paid.rounds,
            fee_chain: dust.generation_index,
            dust_height: dust.height,
            dust_time: dust.block_time,
            good_until,
            ttl,
        },
    })
}

// ---- The shielded part (`shielded.ts`) ----

/// A shielded address's two keys, as `decodeShieldedAddress(address, network)`: bech32m with the prefix of `network`,
/// 64 bytes of data.
struct Recipient {
    coin_public_key: CoinPublicKey,
    encryption_public_key: encryption::PublicKey,
}

fn decode_shielded_address(address: &str, network_id: &str) -> Result<Recipient, PsError> {
    let expected = prefix("shield-addr", network_id);
    let checked = CheckedHrpstring::new::<Bech32m>(address.trim())
        .map_err(|_| failed("the recipient is not a bech32m address"))?;
    let found = checked.hrp().to_lowercase();
    if found != expected {
        return Err(failed(format!("the address starts with {found}, not {expected}")));
    }
    let bytes: Vec<u8> = checked.byte_iter().collect();
    if bytes.len() != 64 {
        return Err(failed("the address does not hold a shielded address's two keys"));
    }
    let coin_public_key = CoinPublicKey(base_crypto::hash::HashOutput(bytes32(
        &bytes[..32],
        "a coin public key",
    )?));
    let encryption_public_key = <encryption::PublicKey as Deserializable>::deserialize(&mut &bytes[32..], 0)
        .map_err(|_| failed("the address's encryption public key is not a point"))?;
    Ok(Recipient {
        coin_public_key,
        encryption_public_key,
    })
}

struct ShieldedTransfer {
    offer: Offer<transient_crypto::proofs::ProofPreimage, InMemoryDB>,
    inputs: Vec<TransferInput>,
    payment_commitment: Vec<u8>,
    change: Option<(u128, Vec<u8>)>,
}

/// `shieldedTransfer(ledger, kernel, keys, wallet, { coins, recipient, amount })`: the offer that spends the coins (of
/// one token type), pays `amount` to `recipient` and returns the rest.
fn shielded_transfer<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    shielded: &ShieldedSpend,
    recipient: &Recipient,
    amount: u128,
    rng: &mut R,
) -> Result<ShieldedTransfer, PsError> {
    let first = shielded.coins.first().ok_or_else(|| failed("no coin to spend"))?;
    if shielded
        .coins
        .iter()
        .any(|c| c.coin.token_type != first.coin.token_type)
    {
        return Err(failed("the coins are of more than one token type"));
    }
    let mut total: u128 = 0;
    for coin in &shielded.coins {
        total = total
            .checked_add(decimal_u128(&coin.coin.value, "a coin's value")?)
            .ok_or_else(|| failed("the coins' total does not fit in 128 bits"))?;
    }
    if amount == 0 || amount > total {
        return Err(failed(format!(
            "the amount {amount} is not between 1 and the coins' {total}"
        )));
    }
    let root = field(&shielded.root, "the Zswap root")?;
    let token_type = ShieldedTokenType(base_crypto::hash::HashOutput(bytes32(
        &first.coin.token_type,
        "a token type",
    )?));
    let mut offer: Option<Offer<_, InMemoryDB>> = None;
    let mut inputs = Vec::new();
    for coin in &shielded.coins {
        let input = input_of(keys, coin, root, rng)?;
        let nullifier = input.nullifier.0.0.to_vec();
        let part = Offer::new(vec![input], vec![], vec![]).ok_or_else(|| failed("an empty offer"))?;
        offer = Some(match offer {
            None => part,
            Some(offer) => merge(&offer, &part)?,
        });
        inputs.push(TransferInput {
            position: coin.position,
            value: coin.coin.value.clone(),
            nullifier,
        });
    }
    let offer = offer.ok_or_else(|| failed("no coin to spend"))?;

    let pay = new_coin_info(token_type, amount, rng);
    let pay_out = Output::new(
        rng,
        &pay,
        Some(OFFER_SEGMENT),
        &recipient.coin_public_key,
        Some(recipient.encryption_public_key),
    )
    .map_err(|_| failed("the payment's output cannot be made"))?;
    let payment_commitment = pay_out.coin_com.0.0.to_vec();
    let mut offer = merge(
        &offer,
        &Offer::new(vec![], vec![pay_out], vec![]).ok_or_else(|| failed("an empty offer"))?,
    )?;
    let mut change = None;
    if amount < total {
        let back = new_coin_info(token_type, total - amount, rng);
        let back_out = Output::new(
            rng,
            &back,
            Some(OFFER_SEGMENT),
            &keys.zswap().coin_public_key(),
            Some(keys.zswap().enc_public_key()),
        )
        .map_err(|_| failed("the change's output cannot be made"))?;
        change = Some((total - amount, back_out.coin_com.0.0.to_vec()));
        offer = merge(
            &offer,
            &Offer::new(vec![], vec![back_out], vec![]).ok_or_else(|| failed("an empty offer"))?,
        )?;
    }
    let delta: i128 = offer
        .deltas
        .iter_deref()
        .filter(|d| d.token_type == token_type)
        .map(|d| d.value)
        .sum();
    if delta != 0 {
        return Err(failed(format!("the offer is not balanced in its token: {delta}")));
    }
    Ok(ShieldedTransfer {
        offer,
        inputs,
        payment_commitment,
        change,
    })
}

/// `createShieldedCoinInfo(type, value)`: a new coin with a random nonce.
fn new_coin_info<R: Rng + CryptoRng + ?Sized>(token_type: ShieldedTokenType, value: u128, rng: &mut R) -> Info {
    Info {
        type_: token_type,
        value,
        nonce: rng.r#gen(),
    }
}

fn merge(
    a: &Offer<transient_crypto::proofs::ProofPreimage, InMemoryDB>,
    b: &Offer<transient_crypto::proofs::ProofPreimage, InMemoryDB>,
) -> Result<Offer<transient_crypto::proofs::ProofPreimage, InMemoryDB>, PsError> {
    a.merge(b).map_err(|_| failed("the offers do not merge"))
}

/// `inputOf(ledger, keys, coin, path)`: the coin spent from a one-use local state built from its path, whose root must
/// be `root`.
fn input_of<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    coin: &SpendableCoin,
    root: Fr,
    rng: &mut R,
) -> Result<zswap::Input<transient_crypto::proofs::ProofPreimage, InMemoryDB>, PsError> {
    let info = coin_info(&coin.coin)?;
    let (left, right) = updates_around(coin.position, &coin.siblings)?;
    let mut local = ZswapLocalState::<InMemoryDB>::new();
    if let Some(left) = left {
        local = local
            .apply_collapsed_update(&left)
            .map_err(|_| failed("a coin's path does not apply"))?;
    }
    if local.first_free != coin.position {
        return Err(failed(format!(
            "the local state's next position is {}, not {}",
            local.first_free, coin.position
        )));
    }
    local = local
        .insert_coin(keys.zswap(), info)
        .map_err(|_| failed("the coin does not insert"))?;
    for update in &right {
        local = local
            .apply_collapsed_update(update)
            .map_err(|_| failed("a coin's path does not apply"))?;
    }
    if local.merkle_tree.root().map(|r| r.0) != Some(root) {
        return Err(failed(format!(
            "the local state of position {} does not give the path's root",
            coin.position
        )));
    }
    let (_, input) = local
        .spend(rng, keys.zswap(), &info.qualify(coin.position), Some(OFFER_SEGMENT))
        .map_err(|_| failed(format!("the coin at position {} cannot be spent", coin.position)))?;
    Ok(input)
}

// ---- The paths as collapsed updates (`updates.ts`) ----

/// `updatesAround(position, siblings)`: the update over positions 0 … position − 1 whose hashes are the left siblings,
/// highest first, and one single-hash update per right sibling that is not empty, lowest first.
fn updates_around(
    position: u64,
    siblings: &[Vec<u8>],
) -> Result<(Option<MerkleTreeCollapsedUpdate>, Vec<MerkleTreeCollapsedUpdate>), PsError> {
    if siblings.len() != TREE_DEPTH {
        return Err(failed(format!(
            "a path has {TREE_DEPTH} siblings, not {}",
            siblings.len()
        )));
    }
    let values = siblings
        .iter()
        .map(|s| bytes32(s, "a sibling"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut left_hashes = Vec::new();
    for level in (0..TREE_DEPTH).rev() {
        if (position >> level) & 1 == 1 {
            left_hashes.push(values[level]);
        }
    }
    let mut right = Vec::new();
    for (level, value) in values.iter().enumerate() {
        if (position >> level) & 1 == 0 && value.iter().any(|b| *b != 0) {
            let start = ((position >> level) ^ 1) << level;
            right.push(collapsed_update(start, start + (1u64 << level) - 1, &[*value])?);
        }
    }
    let left = if position > 0 {
        Some(collapsed_update(0, position - 1, &left_hashes)?)
    } else {
        None
    };
    Ok((left, right))
}

/// `MerkleTreeCollapsedUpdate.deserialize(serializeCollapsedUpdate(update))`: the update read from its tagged bytes,
/// `"midnight:merkle-tree-collapsed-update[v1]:" compact(start) compact(end) compact(count) compact(hash)…`.
fn collapsed_update(start: u64, end: u64, hashes: &[[u8; 32]]) -> Result<MerkleTreeCollapsedUpdate, PsError> {
    let compact_u64 = |v: u64| {
        let mut le = [0u8; 32];
        le[..8].copy_from_slice(&v.to_le_bytes());
        scale_compact(&le)
    };
    let mut bytes = b"midnight:merkle-tree-collapsed-update[v1]:".to_vec();
    bytes.extend(compact_u64(start));
    bytes.extend(compact_u64(end));
    bytes.extend(compact_u64(hashes.len() as u64));
    for hash in hashes {
        bytes.extend(scale_compact(hash));
    }
    tagged_deserialize(&mut &bytes[..])
        .map_err(|_| failed("a path's update does not deserialize: a sibling is not a field element"))
}

// ---- The fee (`dust.ts`) ----

/// The fee step of `draftTransfer`: `base` with its fee paid by the Dust coin of `dust`, in an intent at `segment`
/// valid until `ttl`, priced under `ledger_parameters` (serialized). Returns the paid transaction and until when the
/// chain takes its Dust spend (the declared time plus the grace period). Refused, as `draftTransfer` refuses: Dust paths
/// with less than a minute left of the grace period at `now`, a Dust coin that is not this wallet's or whose paths do
/// not lead to their roots, ledger parameters that do not deserialize, a fee the coin cannot pay.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pay_fee<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    network_id: &str,
    base: &UnprovenTransaction,
    dust: &DustFee,
    ledger_parameters: &[u8],
    now: u64,
    ttl: u64,
    segment: u16,
    rng: &mut R,
) -> Result<(PaidTransaction, u64), PsError> {
    let grace = dust.parameters.dust_grace_period_seconds;
    let good_until = dust.block_time.saturating_add(grace);
    if now.saturating_add(DUST_TIME_IN_HAND_SECONDS) > good_until {
        return Err(failed(format!(
            "the Dust paths are of {} (seconds since 1970), too old for the chain to take a spend dated then: sync again",
            dust.block_time
        )));
    }
    let from = fee_chain(keys, dust)?;
    let local = dust_local_state(keys, dust)?;
    let parameters: LedgerParameters = tagged_deserialize(&mut &ledger_parameters[..])
        .map_err(|_| failed("the ledger parameters do not deserialize"))?;
    let paid = pay_fee_with_dust(keys, network_id, base, &local, &from, ttl, &parameters, segment, rng)?;
    Ok((paid, good_until))
}

/// The coin that pays, with what it is worth at the declared time, as the web wallet's `FeeChain`.
pub(crate) struct FeeChain {
    coin: ledger::dust::QualifiedDustOutput,
    value: u128,
    ctime: Timestamp,
}

/// As `feeChains` takes a chain: a coin of this wallet made before the declared time, and its value then.
pub(crate) fn fee_chain(keys: &WalletKeys, dust: &DustFee) -> Result<FeeChain, PsError> {
    let owner = keys
        .dust_public_key()
        .ok_or_else(|| failed("the wallet holds no Dust key"))?;
    if dust.coin.owner != owner {
        return Err(failed("the Dust coin is not this wallet's"));
    }
    if dust.coin.ctime > dust.block_time {
        return Err(failed("the Dust coin was made after the height its paths were read at"));
    }
    let coin = qualified(&dust.coin)?;
    let ctime = Timestamp::from_secs(dust.block_time);
    let value = ledger::dust::DustOutput::from(coin).updated_value(
        &generation(&dust.generation_info)?,
        ctime,
        &parameters(&dust.parameters)?,
    );
    Ok(FeeChain { coin, value, ctime })
}

/// `dustLocalState(ledger, keys, wallet, chain)`: the one-use local state that holds the coin and its Night record,
/// each between the updates its path gives, whose roots must be the Dust sync's.
pub(crate) fn dust_local_state(keys: &WalletKeys, dust: &DustFee) -> Result<DustLocalState<InMemoryDB>, PsError> {
    let secret = keys.dust()?;
    let coin = qualified(&dust.coin)?;
    let mut local = DustLocalState::<InMemoryDB>::new(parameters(&dust.parameters)?);

    // The generation tree: the Night record at its index.
    let (left, right) = updates_around(dust.generation_index, &dust.generation_siblings)?;
    if let Some(left) = left {
        local = local
            .apply_generation_collapsed_update(&left)
            .map_err(|_| failed("the generation path does not apply"))?;
    }
    if local.generating_tree_first_free != dust.generation_index {
        return Err(failed(format!(
            "the local generation tree's next index is {}, not {}",
            local.generating_tree_first_free, dust.generation_index
        )));
    }
    local = local
        .insert_generation_info(
            dust.generation_index,
            generation(&dust.generation_info)?,
            Some(coin.backing_night),
        )
        .map_err(|_| failed("the Night record does not insert"))?;
    for update in &right {
        local = local
            .apply_generation_collapsed_update(update)
            .map_err(|_| failed("the generation path does not apply"))?;
    }
    if local.generating_tree.root().map(|r| r.0) != Some(field(&dust.generation_root, "the generation root")?) {
        return Err(failed(
            "the local generation tree does not give the root of the wallet's last Dust sync",
        ));
    }
    if local.generation_info(&coin).is_none() {
        return Err(failed("the local state does not tie the coin to its Night record"));
    }

    // The commitment tree: the coin at its position.
    let (left, right) = updates_around(coin.mt_index, &dust.commitment_siblings)?;
    if let Some(left) = left {
        local = local
            .apply_commitment_collapsed_update(&left)
            .map_err(|_| failed("the commitment path does not apply"))?;
    }
    if local.commitment_tree_first_free != coin.mt_index {
        return Err(failed(format!(
            "the local commitment tree's next position is {}, not {}",
            local.commitment_tree_first_free, coin.mt_index
        )));
    }
    local = local
        .insert_commitment(coin.mt_index, coin, true)
        .map_err(|_| failed("the Dust coin does not insert"))?;
    for update in &right {
        local = local
            .apply_commitment_collapsed_update(update)
            .map_err(|_| failed("the commitment path does not apply"))?;
    }
    if local.commitment_tree.root().map(|r| r.0) != Some(field(&dust.commitment_root, "the commitment root")?) {
        return Err(failed(
            "the local commitment tree does not give the root of the wallet's last Dust sync",
        ));
    }
    local
        .add_utxo(&coin.nullifier(secret), &coin, None)
        .map_err(|_| failed("the Dust coin does not add"))
}

pub(crate) struct PaidTransaction {
    pub(crate) transaction: UnprovenTransaction,
    pub(crate) fee: u128,
    pub(crate) rounds: u32,
}

/// The unproved intent that pays a fee, as the web wallet's `FeeIntent`: the transaction holding it alone, the fee
/// paid (specks) and the rounds it took.
pub(crate) struct FeeIntent {
    pub(crate) balancing: UnprovenTransaction,
    pub(crate) fee: u128,
    pub(crate) rounds: u32,
}

/// Why a fee intent was not made: the Dust coin holds less than the fee (the web wallet's `DustTooLow`), or another
/// failure.
pub(crate) enum FeeIntentError {
    DustTooLow(String),
    Failed(PsError),
}

/// `dustFeeIntent(ledger, keys, { network, local, from, ttl, segment, price })`: an intent at `segment`, valid until
/// `ttl`, whose Dust actions, dated at the declared time, spend the coin for a fee raised in up to six rounds until it
/// covers `price` of the transaction holding the intent alone (the caller prices the whole the intent joins).
#[allow(clippy::too_many_arguments)]
pub(crate) fn dust_fee_intent<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    network_id: &str,
    local: &DustLocalState<InMemoryDB>,
    from: &FeeChain,
    ttl: u64,
    segment: u16,
    mut price: impl FnMut(&UnprovenTransaction) -> Result<u128, PsError>,
    rng: &mut R,
) -> Result<FeeIntent, FeeIntentError> {
    let secret = keys.dust().map_err(FeeIntentError::Failed)?;
    let mut v_fee: u128 = 0;
    for round in 1..=6 {
        if v_fee > from.value {
            return Err(FeeIntentError::DustTooLow(format!(
                "the fee, {v_fee} specks, is more than the Dust coin holds at the declared time ({})",
                from.value
            )));
        }
        let (_, spend) = local.spend(secret, &from.coin, v_fee, from.ctime).map_err(|e| {
            FeeIntentError::Failed(match e {
                ledger::dust::DustSpendError::NotEnoughDust { available, required } => failed(format!(
                    "the Dust coin holds {available} specks at the declared time, less than the fee's {required}"
                )),
                _ => failed("the Dust coin cannot be spent"),
            })
        })?;
        let mut intent = Intent::<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>::new(
            rng,
            None,
            None,
            vec![],
            vec![],
            vec![],
            None,
            Timestamp::from_secs(ttl),
        );
        intent.dust_actions = Some(Sp::new(DustActions {
            spends: vec![spend].into(),
            registrations: vec![].into(),
            ctime: from.ctime,
        }));
        let balancing = UnprovenTransaction::new(
            network_id,
            [(segment, intent)].into_iter().collect(),
            None,
            storage::storage::HashMap::new(),
        );
        let fee = price(&balancing).map_err(FeeIntentError::Failed)?;
        if v_fee >= fee {
            return Ok(FeeIntent {
                balancing,
                fee: v_fee,
                rounds: round,
            });
        }
        v_fee = fee;
    }
    Err(FeeIntentError::Failed(failed(
        "the Dust fee did not settle in six rounds",
    )))
}

/// `payFeeWithDust(ledger, keys, { network, base, local, from, ttl, parameters, segment })`: `base` with its fee paid
/// by the coin, in an intent of its own at `segment` (`dust_fee_intent`), priced on the proof-erased merge, as the
/// wallet SDK prices an unproven transaction.
#[allow(clippy::too_many_arguments)]
fn pay_fee_with_dust<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    network_id: &str,
    base: &UnprovenTransaction,
    local: &DustLocalState<InMemoryDB>,
    from: &FeeChain,
    ttl: u64,
    parameters: &LedgerParameters,
    segment: u16,
    rng: &mut R,
) -> Result<PaidTransaction, PsError> {
    let erased_base = base.erase_proofs();
    let price = |balancing: &UnprovenTransaction| {
        erased_base
            .merge(&balancing.erase_proofs())
            .map_err(|_| failed("the fee's intent does not merge"))?
            .fees_with_margin(parameters, FEE_BLOCKS_MARGIN)
            .map_err(|e| failed(format!("the fee cannot be computed: {e:?}")))
    };
    let paid = dust_fee_intent(keys, network_id, local, from, ttl, segment, price, rng).map_err(|e| match e {
        FeeIntentError::DustTooLow(reason) => failed(reason),
        FeeIntentError::Failed(e) => e,
    })?;
    let transaction = base
        .merge(&paid.balancing)
        .map_err(|_| failed("the fee's intent does not merge"))?;
    Ok(PaidTransaction {
        transaction,
        fee: paid.fee,
        rounds: paid.rounds,
    })
}

/// A proved, signed and bound transaction (bytes of a `Transaction<Signature, ProofMarker, PureGeneratorPedersen>`, as
/// `prove` and the ledger package's `serialize()` give them).
type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

/// The transaction's hash, as the web wallet reads it once the transfer is proved (`finished.transactionHash()` in
/// `src/send/transfer.ts`) and marks the coins it spent with: the ledger package's `Transaction.transactionHash()`
/// (`ledger-wasm/src/tx.rs` at tag `ledger-9.1.0.2`), the hex of the serialized `TransactionHash`, which is the SHA-256
/// of the transaction's tagged serialization. Refused, as the package refuses: bytes that are not a proved, signed and
/// bound transaction.
#[uniffi::export]
pub fn transaction_hash(proved: Vec<u8>) -> Result<String, PsError> {
    let transaction: Proved = tagged_deserialize(&mut &proved[..])
        .map_err(|_| failed("the bytes are not a proved, signed and bound transaction"))?;
    let mut hash = Vec::new();
    Serializable::serialize(&transaction.transaction_hash(), &mut hash)
        .map_err(|_| failed("the transaction's hash could not be serialized"))?;
    Ok(to_hex(&hash))
}

/// The strictness of `checkWellFormed` in `src/send/prove.ts`: the ledger's default (balancing enforced, signatures
/// verified, limits enforced, contract proofs verified) with the Dust spends' proofs not verified. The web wallet's
/// package builds the ledger without its `proof-verifying` feature, so its check never verifies them; this library
/// builds the ledger with it, where `verify_native_proofs` gates the Dust spends' proofs alone, which the ledger checks
/// against the Dust roots the state holds at each spend's declared time, and a blank state holds none. The Zswap
/// offers' proofs are verified in both.
pub(crate) fn wallet_check_strictness() -> WellFormedStrictness {
    let mut strictness = WellFormedStrictness::default();
    strictness.verify_native_proofs = false;
    strictness
}

/// The wallet's check of a proved, signed and bound transaction before it goes to the node, as the web wallet's
/// `checkWellFormed(ledger, transaction, network, parameters, now)` (`src/send/prove.ts`, the wallet SDK's
/// `validateTransaction`): well formed against a blank ledger state of `network_id` holding `ledger_parameters` (the
/// parameters in force, serialized: the core's parameters route, as the last sync read it), at `now` (seconds since
/// 1970), with balancing enforced, signatures verified, limits enforced and contract proofs verified. A blank state
/// holds no roots, so the roots a transaction's spends state are checked only by the chain, and with them the Dust
/// spends' proofs (see `wallet_check_strictness`); the Zswap proofs are verified here. Refused with the ledger's
/// reason: bytes that are not a proved, signed and bound transaction, parameters that do not deserialize, a
/// transaction of another network, unbalanced, past its time to live or its Dust spend's grace period, over a limit, or
/// with a signature or a Zswap proof that does not verify.
#[uniffi::export]
pub fn check_well_formed(
    proved: Vec<u8>,
    network_id: String,
    ledger_parameters: Vec<u8>,
    now: u64,
) -> Result<(), PsError> {
    let transaction: Proved = tagged_deserialize(&mut &proved[..])
        .map_err(|_| failed("the bytes are not a proved, signed and bound transaction"))?;
    let parameters: LedgerParameters = tagged_deserialize(&mut &ledger_parameters[..])
        .map_err(|_| failed("the ledger parameters do not deserialize"))?;
    let mut state = LedgerState::<InMemoryDB>::new(network_id);
    state.parameters = Sp::new(parameters);
    transaction
        .well_formed(&state, wallet_check_strictness(), Timestamp::from_secs(now))
        .map(|_| ())
        .map_err(|e| failed(format!("the transaction is not well formed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_around_follow_the_web_wallet() {
        let sibling = |v: u8| {
            let mut s = vec![0u8; 32];
            s[0] = v;
            s
        };
        let mut siblings = vec![vec![0u8; 32]; TREE_DEPTH];
        // Position 5 = 0b101: left siblings at levels 2 and 0; right sibling at level 1 (non-zero) and the empty ones.
        siblings[0] = sibling(1);
        siblings[1] = sibling(2);
        siblings[2] = sibling(3);
        let (left, right) = updates_around(5, &siblings).unwrap();
        let left = left.unwrap();
        assert_eq!((left.start, left.end), (0, 4));
        assert_eq!(right.len(), 1);
        assert_eq!((right[0].start, right[0].end), (6, 7));
        assert!(updates_around(5, &siblings[..31]).is_err());
        let (left, right) = updates_around(0, &vec![vec![0u8; 32]; TREE_DEPTH]).unwrap();
        assert!(left.is_none() && right.is_empty());
    }

    #[test]
    fn a_sibling_that_is_not_a_field_element_is_refused() {
        let mut siblings = vec![vec![0u8; 32]; TREE_DEPTH];
        siblings[1] = vec![0xff; 32];
        assert!(updates_around(1, &siblings).is_err());
    }
}
