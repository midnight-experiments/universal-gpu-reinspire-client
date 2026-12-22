//! Paying the fee of a dApp's transaction, as the web wallet's `src/send/balance.ts` (`umbra-web-client`, on spec
//! 00098): a contract deploy or call that the dApp built and proved, unbound, whose fee the wallet pays before it binds
//! the whole and hands it back unsubmitted. The ledger crate is called where the web wallet calls its package.
//!
//! 1. **Read** (`read_dapp_transaction`): the bytes as a proved, unbound ledger 9 transaction of the wallet's network,
//!    in standard form; its deploys and calls (and maintenance updates), in segment order; each segment's imbalances
//!    without fees, Dust's left out; the lowest segment from 1 it leaves free, fallible offers counted.
//! 2. **Draft** (`draft_dapp_fee`): refused for a maintenance update, a token owed or left over in any segment (only
//!    the Dust fee is paid), a Dust registration with a fee allowance whose key is not this wallet's Night key (the
//!    check can count Dust only for NIGHT this wallet holds), a registration with a fee allowance of this wallet's key
//!    whose NIGHT the wallet's rows hold without saying whether it already generates Dust (the server has no
//!    `core-dust-generations`), a registration of this wallet's key whose allowance is above the Dust its NIGHT has
//!    built up (the ledger's count, on the state the check holds), a wallet with no Dust key; then the Dust the
//!    dApp's transaction already carries (its Dust spends and its registrations' allowances: its Dust imbalance in
//!    segment 0 at its own fee, plus that fee, as midnight-wallet's `existingDust`) counts toward the fee on every
//!    pass, and the Dust chains that pay the rest are chosen as midnight-wallet chooses them (`fee.rs`), refused when
//!    none is free to pay or their paths are too old, and spent in an intent of its own at the free segment, for a fee
//!    that covers the fee with a 5-block margin of the finished whole, priced before the wallet proves: the dApp's
//!    part bound (the longest of 8 bindings), the wallet's
//!    part mock-proved and bound, merged. When the Dust carried covers the fee, no chain is taken and no intent is
//!    made (as midnight-wallet hands the transaction on with an empty balancing transaction): the draft's `balancing`
//!    is empty, and an empty pool is no refusal. Last, that whole (the dApp's part alone when there is no intent) is
//!    refused when it takes longer to dismiss than its size allows, as the node refuses it (Decision 13).
//! 3. **Prove** the fee intent with the wallet's own circuits, unsealed (`prove_unsealed` in `prove.rs`); nothing when
//!    `balancing` is empty.
//! 4. **Seal** (`seal_dapp_balance`): the proved fee intent merged with the dApp's transaction and bound (the dApp's
//!    transaction alone for an empty proved fee), drawn again (up to 8 times) while the bound whole does not pay what
//!    the node checks: its fee without margin, with every balance not below 0. The margin is priced into the fee at the
//!    draft and not checked again, as the node does not check it.
//! 5. **Check** (`check_dapp_balance`): well formed as the wallet's own transfers (`check_well_formed`), with the
//!    contracts' proofs not verified, as the web wallet checks a balanced transaction, against a blank state that
//!    holds the NIGHT this wallet's Dust registrations with a fee allowance count, each at the creation time its row
//!    gives, so the ledger counts the Dust that NIGHT generated toward each allowance, as the node does.
//!
//! Each refusal carries the DApp Connector's error code (`BalanceError`): `InvalidRequest` for what the dApp sent,
//! `InsufficientFunds` when the Dust chains cannot pay, `InternalError` for the rest, as the web wallet's `BalanceRefusal`.
//!
//! **The fee intent's unproved transaction is a secret**: its Dust spends' proof inputs hold the Dust secret key. Its
//! bytes go to the prover and nowhere else.

use crate::fee::{FeeIntentError, FeePool, FeeShare, dust_fee_intent};
use crate::transfer::{
    DUST_TIME_IN_HAND_SECONDS, DustFee, FEE_BLOCKS_MARGIN, INTENT_TTL_SECONDS, wallet_check_strictness,
};
use crate::{PsError, WalletKeys, bytes32, decimal_u128, failed, to_hex};
use base_crypto::time::Timestamp;
use coin_structure::coin::{NIGHT, TokenType};
use ledger::dust::DustNullifier;
use ledger::error::FeeCalculationError;
use ledger::verify::StateReference;
use ledger::structure::{
    ContractAction, IntentHash, LedgerParameters, LedgerState, ProofMarker, Signature, SignatureVerifyingKey,
    StandardTransaction, Transaction, Utxo, UtxoMeta, UtxoSpend, UtxoState,
};
use serialize::{Serializable, tagged_deserialize, tagged_serialize};
use std::sync::Arc;
use storage::arena::Sp;
use storage::db::InMemoryDB;
use transient_crypto::commitment::{PedersenRandomness, PureGeneratorPedersen};

/// A dApp's transaction as it comes to be balanced: proved, unbound (the package's `Transaction<SignatureEnabled,
/// Proof, PreBinding>`).
type Unbound = Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;
/// A proved, bound transaction.
type Bound = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

/// The intents' segments run from 1 to 65535; 0 is the guaranteed section's.
const LAST_SEGMENT: u16 = u16::MAX;
/// Bindings drawn of the dApp's part when pricing, and of the whole when sealing.
const BINDING_DRAWS: usize = 8;

/// Why a dApp's transaction cannot be balanced: the DApp Connector's error code (`InvalidRequest`,
/// `InsufficientFunds` or `InternalError`) and the reason, in words, never a secret.
#[derive(Debug, uniffi::Error)]
pub enum BalanceError {
    Refused { code: String, reason: String },
}

impl std::fmt::Display for BalanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BalanceError::Refused { code, reason } => write!(f, "{code}: {reason}"),
        }
    }
}

impl std::error::Error for BalanceError {}

fn refused(code: &str, reason: impl Into<String>) -> BalanceError {
    BalanceError::Refused {
        code: code.to_string(),
        reason: reason.into(),
    }
}

fn internal(error: PsError) -> BalanceError {
    refused("InternalError", error.to_string())
}

/// A contract call, as the approval names it.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct ContractCallSummary {
    /// The contract's address, hex.
    pub address: String,
    /// The entry point's name, or its bytes as hex when they are not text.
    pub entry_point: String,
}

/// A token a segment owes (`amount` below zero) or leaves over (above zero).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct TokenImbalance {
    pub segment: u16,
    /// `shielded` or `unshielded`.
    pub kind: String,
    /// 64 hex digits.
    pub token_type: String,
    /// Base units, decimal, with a `-` when owed.
    pub amount: String,
}

/// What `read_dapp_transaction` finds in a dApp's transaction.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct DappTransactionReading {
    /// The addresses of the contracts deployed, hex, in segment order.
    pub deploys: Vec<String>,
    pub calls: Vec<ContractCallSummary>,
    pub maintenance_updates: u32,
    /// Every imbalance but Dust's, for segment 0 and each segment the transaction uses.
    pub imbalances: Vec<TokenImbalance>,
    /// The lowest segment from 1 the transaction leaves free; none when it uses all.
    pub free_segment: Option<u16>,
    /// When its first intent expires, seconds since 1970; none without intents.
    pub earliest_ttl: Option<u64>,
}

/// What the approval of a balance shows, all public. When no chain is taken (the Dust the dApp's transaction carries
/// covers its fee), there is no fee intent: `fee_rounds`, `segment`, `dust_height` and `dust_time` are 0, `ttl` is the
/// dApp's transaction's earliest time to live, and `good_until` the earlier of that and the end of its own Dust
/// actions' window (their declared time plus the grace period of the ledger parameters given).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct DappFeeReview {
    /// The fee of the finished whole, specks, decimal.
    pub fee: String,
    /// What the Dust the dApp's transaction carries pays of the fee (its Dust spends and its registrations'
    /// allowances, at most the fee), specks, decimal; "0" when it carries none. The chains taken pay the rest.
    pub carried: String,
    /// How many passes the choice of the Dust took.
    pub fee_rounds: u32,
    /// The segment of the fee's intent.
    pub segment: u16,
    /// The Dust chains that pay, in the order taken, with what each pays (together the fee less `carried`).
    pub fee_chains: Vec<FeeShare>,
    /// The Dust sync's height and block time (seconds since 1970) the spends are dated at.
    pub dust_height: u64,
    pub dust_time: u64,
    /// Until when the chain takes the Dust spends (their declared time plus the grace period), seconds since 1970:
    /// the fee's and the dApp's own, the earlier.
    pub good_until: u64,
    /// The fee intent's time to live, seconds since 1970.
    pub ttl: u64,
    pub deploys: Vec<String>,
    pub calls: Vec<ContractCallSummary>,
}

/// A drafted balance: the fee intent's unproved transaction (a secret, for the prover only; empty when no chain is
/// taken, with nothing to prove: the seal then takes an empty proved fee) and its review.
#[derive(uniffi::Record)]
pub struct DappFeeDraft {
    pub balancing: Vec<u8>,
    pub review: DappFeeReview,
}

impl std::fmt::Debug for DappFeeDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DappFeeDraft")
            .field("balancing", &format_args!("<{} bytes>", self.balancing.len()))
            .field("review", &self.review)
            .finish()
    }
}

/// One of this wallet's unspent NIGHT outputs, as UmbraDB's unshielded rows give it (`outputs`, `changes`, the
/// `unshielded.changes` topic): what a Dust registration's fee allowance needs of the NIGHT it counts.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct NightOutput {
    /// The hash of the intent that made it, 32 bytes.
    pub intent_hash: Vec<u8>,
    /// Its number among that intent's outputs.
    pub output_no: u32,
    /// STAR, a decimal string.
    pub value: String,
    /// The time of the block that made it (the row's `blockTime`), milliseconds since 1970.
    pub block_time_ms: u64,
    /// The row's `registeredForDustGeneration`: whether the NIGHT already generates Dust; none when the server does not
    /// say (it has no `core-dust-generations`).
    pub registered_for_dust_generation: Option<bool>,
}

/// The finished transaction: proved, bound, its fee paid; with its hash and when its first intent expires.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SealedBalance {
    pub transaction: Vec<u8>,
    /// The hex of the serialized `TransactionHash`, as `transaction_hash`.
    pub hash: String,
    /// Seconds since 1970.
    pub earliest_ttl: u64,
}

// ---- 1. Read ----

/// `readProven`: the bytes as a proved, unbound ledger 9 transaction of `network_id`, in standard form.
fn read_unbound(bytes: &[u8], network_id: &str) -> Result<Unbound, BalanceError> {
    let transaction: Unbound = tagged_deserialize(&mut &bytes[..]).map_err(|e| {
        refused(
            "InvalidRequest",
            format!("the transaction is not a proven, unbound ledger 9 transaction: {e}"),
        )
    })?;
    let Transaction::Standard(standard) = &transaction else {
        return Err(refused(
            "InvalidRequest",
            "the transaction is not a standard transaction: there is nothing to balance",
        ));
    };
    if standard.network_id != network_id {
        return Err(refused(
            "InvalidRequest",
            format!(
                "the transaction is for the network {}, and the wallet is set to {network_id}",
                standard.network_id
            ),
        ));
    }
    Ok(transaction)
}

type Standard = StandardTransaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB>;

fn standard(transaction: &Unbound) -> &Standard {
    match transaction {
        Transaction::Standard(standard) => standard,
        Transaction::ClaimRewards(_) => unreachable!("read_unbound takes standard transactions only"),
    }
}

/// `contentsOf`: the deploys, the calls and the maintenance updates, in segment order.
fn contents(standard: &Standard) -> (Vec<String>, Vec<ContractCallSummary>, u32) {
    let mut deploys = Vec::new();
    let mut calls = Vec::new();
    let mut maintenance = 0u32;
    for segment in standard.fallible_segments() {
        let Some(intent) = standard.intents.get(&segment) else {
            continue;
        };
        for action in intent.actions.iter() {
            match &*action {
                ContractAction::Deploy(deploy) => deploys.push(to_hex(&deploy.address().0.0)),
                ContractAction::Maintain(_) => maintenance += 1,
                ContractAction::Call(call) => calls.push(ContractCallSummary {
                    address: to_hex(&call.address.0.0),
                    entry_point: String::from_utf8(call.entry_point.0.clone())
                        .unwrap_or_else(|_| to_hex(&call.entry_point.0)),
                }),
            }
        }
    }
    (deploys, calls, maintenance)
}

/// `tokenImbalances`: every imbalance but Dust's, for segment 0 and each segment the transaction uses.
fn imbalances(transaction: &Unbound, standard: &Standard) -> Result<Vec<TokenImbalance>, BalanceError> {
    let balance = transaction
        .balance(None)
        .map_err(|e| refused("InvalidRequest", format!("the transaction cannot be balanced: {e:?}")))?;
    let mut out = Vec::new();
    for segment in std::iter::once(0).chain(standard.fallible_segments()) {
        for ((token, at), amount) in &balance {
            if *at != segment || *amount == 0 {
                continue;
            }
            let (kind, raw) = match token {
                TokenType::Dust => continue,
                TokenType::Shielded(t) => ("shielded", t.0.0),
                TokenType::Unshielded(t) => ("unshielded", t.0.0),
            };
            out.push(TokenImbalance {
                segment,
                kind: kind.to_string(),
                token_type: to_hex(&raw),
                amount: amount.to_string(),
            });
        }
    }
    Ok(out)
}

/// `freeSegment`: the lowest segment from 1 that the transaction does not use.
fn free_segment(standard: &Standard) -> Option<u16> {
    let used = standard.fallible_segments();
    (1..=LAST_SEGMENT).find(|s| !used.contains(s))
}

/// `earliestTtl`: when the transaction's first intent expires, seconds since 1970.
fn earliest_ttl<B: storage::Storable<InMemoryDB> + Clone>(
    intents: &storage::storage::HashMap<
        u16,
        ledger::structure::Intent<Signature, ProofMarker, B, InMemoryDB>,
        InMemoryDB,
    >,
) -> Option<u64> {
    intents.iter().map(|entry| entry.1.ttl.to_secs()).min()
}

/// Reads a dApp's transaction: proved and unbound, of `network_id`, in standard form (each refused with
/// `InvalidRequest`); what it does to contracts, its imbalances in tokens other than Dust, the segment its fee can take.
#[uniffi::export]
pub fn read_dapp_transaction(transaction: Vec<u8>, network_id: String) -> Result<DappTransactionReading, BalanceError> {
    let unbound = read_unbound(&transaction, &network_id)?;
    let standard = standard(&unbound);
    let (deploys, calls, maintenance_updates) = contents(standard);
    Ok(DappTransactionReading {
        deploys,
        calls,
        maintenance_updates,
        imbalances: imbalances(&unbound, standard)?,
        free_segment: free_segment(standard),
        earliest_ttl: earliest_ttl(&standard.intents),
    })
}

// ---- 2. Draft ----

fn imbalance_text(i: &TokenImbalance) -> String {
    let owed = i.amount.strip_prefix('-');
    format!(
        "{} of the {} token {} in segment {}",
        owed.map_or_else(|| format!("leaves over {}", i.amount), |o| format!("owes {o}")),
        i.kind,
        i.token_type,
        i.segment
    )
}

/// Seconds since 1970 as `Date.toISOString` writes them.
fn iso(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    // Days to a civil date (H. Hinnant's `civil_from_days`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn parameters_of(ledger_parameters: &[u8]) -> Result<LedgerParameters, BalanceError> {
    tagged_deserialize(&mut &ledger_parameters[..])
        .map_err(|_| refused("InternalError", "the ledger parameters do not deserialize"))
}

/// Decision 13: the refusal, `InvalidRequest` with both times, of a whole that takes longer to dismiss than its size
/// allows, which the node refuses (`well_formed` prices with `fees(parameters, true)`): the dApp's part at its longest
/// binding (`bound`), merged with the chosen fee intent mock-proved (proofs of the real size, the largest binding
/// commitment), or alone when there is none. Its time to dismiss is the same for every binding, and the longest is
/// allowed the most, so a whole refused here is refused for every binding the seal could draw. The times are written
/// as the ledger writes them, as the unshielded send's (`over_the_dismiss_limit`).
fn within_time_to_dismiss(
    bound: &Bound,
    balancing: Option<&crate::transfer::UnprovenTransaction>,
    parameters: &LedgerParameters,
) -> Result<(), BalanceError> {
    let merged;
    let whole = match balancing {
        Some(intent) => {
            let mocked = intent.mock_prove().map_err(|e| {
                refused(
                    "InternalError",
                    format!("the fee's intent could not be mock-proved: {e:?}"),
                )
            })?;
            merged = bound
                .merge(&mocked)
                .map_err(|e| refused("InternalError", format!("the fee's intent does not merge: {e:?}")))?;
            &merged
        }
        None => bound,
    };
    match whole.fees(parameters, true) {
        Ok(_) => Ok(()),
        Err(FeeCalculationError::OutsideTimeToDismiss {
            time_to_dismiss,
            allowed_time_to_dismiss,
            ..
        }) => Err(refused(
            "InvalidRequest",
            format!(
                "this transaction would take {time_to_dismiss:?} to dismiss, more than the \
                 {allowed_time_to_dismiss:?} the ledger allows for its size"
            ),
        )),
        Err(e) => Err(refused("InternalError", format!("the fee cannot be computed: {e:?}"))),
    }
}

/// The longest of `BINDING_DRAWS` bindings of `unbound`.
fn longest_binding(unbound: &Unbound) -> Result<Bound, BalanceError> {
    let mut best: Option<(usize, Bound)> = None;
    for _ in 0..BINDING_DRAWS {
        let bound = unbound.seal(rand::rngs::OsRng);
        let mut bytes = Vec::new();
        tagged_serialize(&bound, &mut bytes)
            .map_err(|_| refused("InternalError", "a binding could not be serialized"))?;
        if best.as_ref().is_none_or(|(size, _)| bytes.len() > *size) {
            best = Some((bytes.len(), bound));
        }
    }
    Ok(best.expect("BINDING_DRAWS is above zero").1)
}

/// The nullifiers the Dust spends of `standard` publish.
fn dust_spent(standard: &Standard) -> Vec<DustNullifier> {
    standard
        .intents
        .iter()
        .filter_map(|entry| entry.1.dust_actions.clone())
        .flat_map(|actions| {
            actions
                .spends
                .iter()
                .map(|spend| spend.old_nullifier)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// When the chain stops taking the Dust actions of `standard`: the earliest of their declared times plus the grace
/// period of `parameters` (the ledger's `OutOfDustValidityWindow`), seconds since 1970; none without Dust actions.
fn dust_limit(standard: &Standard, parameters: &LedgerParameters) -> Option<u64> {
    standard
        .intents
        .iter()
        .filter_map(|entry| {
            entry
                .1
                .dust_actions
                .as_ref()
                .map(|actions| (actions.ctime + parameters.dust.dust_grace_period).to_secs())
        })
        .min()
}

/// The refusal when no Dust chain is free to pay and the Dust the dApp's transaction carries does not cover its fee.
const NO_DUST_COIN: &str = "no Dust coin of this wallet can pay a fee now: each is waiting for a sync to read its \
                            paths, or pays a transaction already handed out";

/// The Dust `dapp` already carries toward its fee, as midnight-wallet's `existingDust` (`computeBalancingRecipe`): its
/// Dust imbalance in segment 0 at its own fee `fee` (`feeImbalance`), plus that fee. That is what its Dust spends pay
/// and its registrations allow (`allow_fee_payment`); the fee, which the ledger takes from that imbalance alone,
/// cancels.
fn carried_dust(dapp: &Unbound, fee: u128) -> Result<u128, BalanceError> {
    let balance = dapp
        .balance(Some(fee))
        .map_err(|e| refused("InvalidRequest", format!("the transaction cannot be balanced: {e:?}")))?;
    let imbalance = balance.get(&(TokenType::Dust, 0)).copied().unwrap_or(0);
    i128::try_from(fee)
        .ok()
        .and_then(|fee| imbalance.checked_add(fee))
        .and_then(|carried| u128::try_from(carried).ok())
        .ok_or_else(|| refused("InternalError", "the Dust the transaction carries cannot be computed"))
}

/// A Dust registration that lets a fee be paid (`allow_fee_payment` above 0): its segment, its key and the allowance
/// (specks).
struct Allowance {
    segment: u16,
    key: SignatureVerifyingKey,
    allowance: u128,
}

/// The registrations of `standard` that allow a fee payment, in segment order.
fn allowances<P: ledger::structure::ProofKind<InMemoryDB>, B: storage::Storable<InMemoryDB> + Clone>(
    standard: &StandardTransaction<Signature, P, B, InMemoryDB>,
) -> Vec<Allowance> {
    let mut out = Vec::new();
    let mut intents: Vec<(u16, _)> = standard.intents.iter().map(|entry| (*entry.0, entry.1.clone())).collect();
    intents.sort_by_key(|(segment, _)| *segment);
    for (segment, intent) in intents {
        let Some(actions) = intent.dust_actions.as_ref() else {
            continue;
        };
        for registration in actions.registrations.iter_deref() {
            if registration.allow_fee_payment == 0 {
                continue;
            }
            out.push(Allowance {
                segment,
                key: registration.night_key.clone(),
                allowance: registration.allow_fee_payment,
            });
        }
    }
    out
}

/// The inputs whose Dust the ledger counts toward the fee allowances of `key`'s registrations in `standard`
/// (`generationless_fee_availability`): the NIGHT inputs `key` owns in the guaranteed unshielded offer of each intent
/// with such a registration, each intent once, however many registrations it holds.
fn counted_inputs<P: ledger::structure::ProofKind<InMemoryDB>, B: storage::Storable<InMemoryDB> + Clone>(
    standard: &StandardTransaction<Signature, P, B, InMemoryDB>,
    key: &SignatureVerifyingKey,
) -> Vec<UtxoSpend> {
    let mut out = Vec::new();
    for entry in standard.intents.iter() {
        let intent = entry.1.clone();
        let registers = intent.dust_actions.as_ref().is_some_and(|actions| {
            actions.registrations.iter_deref().any(|r| r.allow_fee_payment > 0 && r.night_key == *key)
        });
        if !registers {
            continue;
        }
        for offer in intent.guaranteed_unshielded_offer.iter() {
            out.extend(offer.inputs.iter_deref().filter(|input| input.owner == *key && input.type_ == NIGHT).cloned());
        }
    }
    out
}

/// This wallet's Night verifying key, as a registration names it; none for a wallet opened from a Zswap seed.
fn night_key(keys: &WalletKeys) -> Option<SignatureVerifyingKey> {
    keys.night().ok().map(|(key, _)| SignatureVerifyingKey::Schnorr(key.verifying_key()))
}

/// A verifying key as hex: a BIP-340 key's 32 bytes, an ECDSA key's 33 (compressed), as the ledger serializes them.
fn key_hex(key: &SignatureVerifyingKey) -> String {
    let mut bytes = Vec::new();
    let _ = match key {
        SignatureVerifyingKey::Schnorr(key) => Serializable::serialize(key, &mut bytes),
        SignatureVerifyingKey::ECDSA(key) => Serializable::serialize(key, &mut bytes),
    };
    to_hex(&bytes)
}

/// A row of `NightOutput`, read.
struct NightRow {
    intent_hash: IntentHash,
    output_no: u32,
    value: u128,
    /// The block's time in whole seconds, rounded down, as the ledger's `UtxoMeta.ctime` holds it.
    ctime: Timestamp,
    generating: Option<bool>,
}

fn night_rows(night: &[NightOutput]) -> Result<Vec<NightRow>, BalanceError> {
    night
        .iter()
        .map(|row| {
            Ok(NightRow {
                intent_hash: IntentHash(base_crypto::hash::HashOutput(bytes32(
                    &row.intent_hash,
                    "a NIGHT row's intent hash",
                )?)),
                output_no: row.output_no,
                value: decimal_u128(&row.value, "a NIGHT row's value")?,
                ctime: Timestamp::from_secs(row.block_time_ms / 1000),
                generating: row.registered_for_dust_generation,
            })
        })
        .collect::<Result<_, PsError>>()
        .map_err(internal)
}

/// The row that holds `input`: the same intent hash, output number and value.
fn row_of<'a>(rows: &'a [NightRow], input: &UtxoSpend) -> Option<&'a NightRow> {
    rows.iter().find(|row| {
        row.intent_hash == input.intent_hash && row.output_no == input.output_no && row.value == input.value
    })
}

/// The refusal of a registration with a fee allowance whose key is not this wallet's (Decision 10).
const NOT_HELD: &str = "this transaction registers NIGHT this wallet does not hold for a fee allowance";

/// The refusal of a registration with a fee allowance whose NIGHT the rows hold without the flag (Decision 11).
const NO_GENERATION_FLAG: &str =
    "the server does not say which NIGHT already generates Dust, so this transaction's fee allowance cannot be checked";

/// The refusal of a registration of this wallet's key whose allowance is above what its NIGHT has generated.
const ABOVE_BUILT_UP: &str = "this transaction's fee allowance is more than its NIGHT has generated";

/// The refusals of the Dust registrations with a fee allowance, before anything is priced or held: one whose key is not
/// this wallet's, with NIGHT inputs of that key or none (the check counts Dust only for NIGHT this wallet's rows hold,
/// and the ledger counts 0 for a key with none, so it never passes); then one whose NIGHT `night`, this wallet's rows,
/// hold without saying whether it already generates Dust (the ledger counts NIGHT that does as 0); then one whose
/// allowance is above the Dust its NIGHT has built up by the registration's time, as the ledger counts it
/// (`StateReference::generationless_fee_availability_check`, which calls `generationless_fee_availability`) on the
/// state the check runs on (`held_state`): no input counted, or NIGHT the rows do not hold or hold as generating,
/// counts 0.
fn refuse_allowances(
    keys: &WalletKeys,
    standard: &Standard,
    night: &[NightOutput],
    network_id: &str,
    parameters: &LedgerParameters,
) -> Result<(), BalanceError> {
    let allowances = allowances(standard);
    if allowances.is_empty() {
        return Ok(());
    }
    let own = night_key(keys);
    if let Some(foreign) = allowances.iter().find(|a| Some(&a.key) != own.as_ref()) {
        return Err(refused(
            "InvalidRequest",
            format!(
                "{NOT_HELD}: its Dust registration in segment {} lets {} specks of the fee be paid from the NIGHT of \
                 the key {}, which is not this wallet's",
                foreign.segment,
                foreign.allowance,
                key_hex(&foreign.key)
            ),
        ));
    }
    // No registration of another key: this wallet has a Night key.
    let Some(own) = own else {
        return Ok(());
    };
    let rows = night_rows(night)?;
    let unflagged = counted_inputs(standard, &own)
        .iter()
        .any(|input| row_of(&rows, input).is_some_and(|row| row.generating.is_none()));
    if unflagged {
        return Err(refused("InvalidRequest", NO_GENERATION_FLAG));
    }
    let state = held_state(network_id, parameters.clone(), registered_night(keys, standard, night)?);
    let mut intents: Vec<(u16, _)> = standard.intents.iter().map(|entry| (*entry.0, entry.1.clone())).collect();
    intents.sort_by_key(|(segment, _)| *segment);
    for (segment, intent) in intents {
        let Some(actions) = intent.dust_actions.as_ref() else {
            continue;
        };
        // The ledger counts each registration of a key against the same NIGHT of its intent: counted once.
        let Some(asked) = actions
            .registrations
            .iter_deref()
            .filter(|r| r.allow_fee_payment > 0 && r.night_key == own)
            .map(|r| r.allow_fee_payment)
            .max()
        else {
            continue;
        };
        let mut available = 0u128;
        let _ = state.generationless_fee_availability_check(&intent.erase_proofs().erase_signatures(), &own, |got| {
            available = got;
            Ok(())
        });
        if available < asked {
            return Err(refused(
                "InvalidRequest",
                format!(
                    "{ABOVE_BUILT_UP}: its Dust registration in segment {segment} lets {asked} specks of the fee be \
                     paid, and the NIGHT of this wallet it counts has generated {available}"
                ),
            ));
        }
    }
    Ok(())
}

/// The state the wallet's check runs on: blank, under `parameters`, holding `held` (`registered_night`).
fn held_state(network_id: &str, parameters: LedgerParameters, held: Vec<(Utxo, UtxoMeta)>) -> LedgerState<InMemoryDB> {
    let mut state = LedgerState::<InMemoryDB>::new(network_id);
    state.parameters = Sp::new(parameters);
    if !held.is_empty() {
        let mut utxos = state.utxo.utxos.clone();
        for (utxo, meta) in held {
            utxos = utxos.insert(utxo, meta);
        }
        state.utxo = Sp::new(UtxoState { utxos });
    }
    state
}

/// The NIGHT that this wallet's registrations with a fee allowance in `standard` count, as the check's state holds
/// it: each such input of this wallet's key that `night` holds, unspent, as not generating Dust, at its row's creation
/// time. An input the rows do not hold, or hold as generating or without saying, is left out and counts 0, as in a
/// blank state (on chain, the ledger leaves NIGHT that generates out, `dust.rs:1316-1325`).
fn registered_night<P: ledger::structure::ProofKind<InMemoryDB>, B: storage::Storable<InMemoryDB> + Clone>(
    keys: &WalletKeys,
    standard: &StandardTransaction<Signature, P, B, InMemoryDB>,
    night: &[NightOutput],
) -> Result<Vec<(Utxo, UtxoMeta)>, BalanceError> {
    let Some(own) = night_key(keys) else {
        return Ok(Vec::new());
    };
    let inputs = counted_inputs(standard, &own);
    if inputs.is_empty() {
        return Ok(Vec::new());
    }
    let rows = night_rows(night)?;
    Ok(inputs
        .iter()
        .filter_map(|input| {
            row_of(&rows, input)
                .filter(|row| row.generating == Some(false))
                .map(|row| (Utxo::from(input.clone()), UtxoMeta { ctime: row.ctime }))
        })
        .collect())
}

/// `draftBalance`: reads, checks and prices a dApp's transaction, refused for every reason it cannot be balanced, in
/// the web wallet's order. `dust` is every Dust chain free to pay (empty when none is), among which the chains that pay
/// the fee less the Dust the transaction carries are chosen as midnight-wallet chooses them; `ledger_parameters` the
/// parameters in force (serialized); `now` seconds since 1970. The fee intent is dated at the Dust sync's block time
/// and valid for 30 minutes from `now`. When the Dust carried covers the fee (or the fee is 0), no chain is taken, no
/// intent is made and `balancing` is empty, as midnight-wallet hands the transaction on: no refusal for an empty pool
/// or for paths too old, which only a chain taken needs. `night` is this wallet's unspent NIGHT, as its unshielded rows
/// give it (all of it, or at least the NIGHT the transaction's registrations with a fee allowance spend): a
/// registration with a fee allowance whose NIGHT the rows hold without the flag `registered_for_dust_generation` is
/// refused, as is one whose key is not this wallet's and one whose allowance is above the Dust its NIGHT has built up
/// (as the check would count it), after the token check and before anything is priced or held.
#[uniffi::export]
pub fn draft_dapp_fee(
    keys: Arc<WalletKeys>,
    transaction: Vec<u8>,
    network_id: String,
    dust: Vec<DustFee>,
    night: Vec<NightOutput>,
    ledger_parameters: Vec<u8>,
    now: u64,
) -> Result<DappFeeDraft, BalanceError> {
    let parameters = parameters_of(&ledger_parameters)?;
    let dapp = read_unbound(&transaction, &network_id)?;
    let standard = standard(&dapp);
    let (deploys, calls, maintenance) = contents(standard);
    if maintenance > 0 {
        return Err(refused(
            "InvalidRequest",
            "maintenance updates are not implemented by this wallet yet",
        ));
    }
    let tokens = imbalances(&dapp, standard)?;
    if !tokens.is_empty() {
        let list: Vec<String> = tokens.iter().map(imbalance_text).collect();
        return Err(refused(
            "InvalidRequest",
            format!(
                "balancing token inputs and outputs is not implemented by this wallet yet: the transaction {}",
                list.join("; ")
            ),
        ));
    }
    refuse_allowances(&keys, standard, &night, &network_id, &parameters)?;
    if keys.dust().is_err() {
        return Err(refused(
            "InternalError",
            "the wallet was opened from a Zswap seed: it has no Dust key to pay a fee",
        ));
    }
    // The chains the dApp's transaction spends are not taken again.
    let pool = FeePool::of(&keys, &dust)
        .and_then(|pool| pool.without_spent(&keys, &dust_spent(standard)))
        .map_err(internal)?;
    let bound = longest_binding(&dapp)?;
    // The whole without the fee's intent: the dApp's part bound.
    let base_fee = bound
        .fees_with_margin(&parameters, FEE_BLOCKS_MARGIN)
        .map_err(|e| refused("InternalError", format!("the fee cannot be computed: {e:?}")))?;
    let carried = carried_dust(&dapp, base_fee)?;
    // A chain is taken only when the Dust carried falls short of the fee (the choice's first pass).
    let short = carried < base_fee;
    if short && !pool.chains.is_empty() && now.saturating_add(DUST_TIME_IN_HAND_SECONDS) > pool.good_until {
        return Err(refused(
            "InternalError",
            format!(
                "the Dust paths are of {}, too old for the chain to take a spend dated then: sync again",
                iso(pool.block_time)
            ),
        ));
    }
    let segment = match free_segment(standard) {
        Some(segment) => segment,
        // No intent is added: midnight-wallet hands the transaction on.
        None if !short => 0,
        None => {
            return Err(refused(
                "InvalidRequest",
                "the transaction uses every segment: no intent can be added to pay its fee",
            ));
        }
    };
    let ttl = now.saturating_add(INTENT_TTL_SECONDS);
    // The whole as it will be: the dApp's part bound, the wallet's mock-proved (proofs of the real size) and bound.
    // `mock_prove` binds with a fixed seed and the largest binding commitment, so one draw is the longest.
    let price = |balancing: &crate::transfer::UnprovenTransaction| -> Result<u128, PsError> {
        let mocked = balancing
            .mock_prove()
            .map_err(|e| failed(format!("the fee's intent could not be mock-proved: {e:?}")))?;
        bound
            .merge(&mocked)
            .map_err(|e| failed(format!("the fee's intent does not merge: {e:?}")))?
            .fees_with_margin(&parameters, FEE_BLOCKS_MARGIN)
            .map_err(|e| failed(format!("the fee cannot be computed: {e:?}")))
    };
    let paid = dust_fee_intent(
        &keys,
        &network_id,
        &pool,
        ttl,
        segment,
        base_fee,
        carried,
        price,
        &mut rand::rngs::OsRng,
    )
    .map_err(|e| match e {
        FeeIntentError::DustTooLow(_) if pool.chains.is_empty() => refused("InsufficientFunds", NO_DUST_COIN),
        FeeIntentError::DustTooLow(reason) => refused(
            "InsufficientFunds",
            format!("no Dust coin of this wallet holds the fee: {reason}"),
        ),
        FeeIntentError::Failed(e) => internal(e),
    })?;
    // Once the fee is chosen, a whole that takes longer to dismiss than its size allows is refused `InvalidRequest`
    // with both times, before anything is approved or proved (Decision 13). This note is not in the doc comment above,
    // which the bindings carry, so that they and the API's checksum stay as they were.
    within_time_to_dismiss(&bound, paid.balancing.as_ref(), &parameters)?;
    let (balancing, segment, dust_height, dust_time, good_until, ttl) = match &paid.balancing {
        Some(intent) => {
            let mut balancing = Vec::new();
            tagged_serialize(intent, &mut balancing)
                .map_err(|_| refused("InternalError", "the fee's intent could not be serialized"))?;
            // The dApp's own Dust actions, if any, can end before the fee's.
            let good_until =
                dust_limit(standard, &parameters).map_or(pool.good_until, |limit| limit.min(pool.good_until));
            (balancing, segment, pool.height, pool.block_time, good_until, ttl)
        }
        // No chain taken, no intent: the Dust carried covers the fee (or the fee is 0). Nothing is dated or placed;
        // the chain takes the dApp's transaction until its earliest time to live, and its own Dust actions until
        // their declared time plus the grace period.
        None => {
            let Some(ttl) = earliest_ttl(&standard.intents) else {
                return Err(refused(
                    "InternalError",
                    "the transaction's fee is 0 and it holds no intent: there is nothing to seal",
                ));
            };
            let good_until = dust_limit(standard, &parameters).map_or(ttl, |limit| limit.min(ttl));
            (Vec::new(), 0, 0, 0, good_until, ttl)
        }
    };
    Ok(DappFeeDraft {
        balancing,
        review: DappFeeReview {
            fee: paid.fee.to_string(),
            carried: carried.min(paid.fee).to_string(),
            fee_rounds: paid.rounds,
            segment,
            fee_chains: paid.shares,
            dust_height,
            dust_time,
            good_until,
            ttl,
            deploys,
            calls,
        },
    })
}

// ---- 4. Seal ----

/// Where `sealed` does not pay what the node checks (`Transaction::well_formed` with the default strictness): its fee
/// without margin (`fees(parameters, true)`) and, with it, every token's balance in every segment not below 0
/// (`balancing_check`), the first shortfall in words, segment 0 first; none when it pays. A fee that cannot be
/// computed is a reason too: its time to dismiss is checked against what its size allows, and the size moves with the
/// binding, so another binding may pass. A call's verifier key is priced at the default size, as the contracts' states
/// are not held.
fn unpaid(sealed: &Bound, parameters: &LedgerParameters) -> Option<String> {
    let fee = match sealed.fees(parameters, true) {
        Ok(fee) => fee,
        Err(e) => return Some(format!("the fee cannot be computed: {e:?}")),
    };
    let balance = match sealed.balance(Some(fee)) {
        Ok(balance) => balance,
        Err(e) => return Some(format!("the finished transaction cannot be balanced: {e:?}")),
    };
    let mut short: Vec<((TokenType, u16), i128)> = balance.into_iter().filter(|(_, amount)| *amount < 0).collect();
    short.sort_by_key(|((_, segment), _)| *segment);
    short.first().map(|((token, segment), amount)| match token {
        TokenType::Dust if *segment == 0 => format!(
            "the Dust the finished transaction pays, {} specks, is below its fee without margin, {fee}",
            i128::try_from(fee).map_or_else(|_| "?".to_string(), |fee| (fee + amount).to_string())
        ),
        TokenType::Dust => format!(
            "the finished transaction overspends the dust token by {} in segment {segment}",
            amount.unsigned_abs()
        ),
        TokenType::Shielded(t) => format!(
            "the finished transaction overspends the shielded token {} by {} in segment {segment}",
            to_hex(&t.0.0),
            amount.unsigned_abs()
        ),
        TokenType::Unshielded(t) => format!(
            "the finished transaction overspends the unshielded token {} by {} in segment {segment}",
            to_hex(&t.0.0),
            amount.unsigned_abs()
        ),
    })
}

/// `sealBalance` after the proof: the proved fee intent (`prove_unsealed`'s bytes) merged with the dApp's transaction
/// and bound, a binding drawn again (up to 8 times) while the bound whole does not pay what the node checks under
/// `ledger_parameters` (`unpaid`: its fee without margin, within its time to dismiss, with every balance not below 0).
/// The fee was priced with the 5-block margin at the draft; the margin is not checked here, as the node does not check
/// it. `fee` (specks, the draft's) is read as before and decides nothing: what the spends pay is in the transaction. An
/// empty `proved_fee` (a draft whose `balancing` is empty: the Dust the dApp's transaction carries pays its fee) binds
/// the dApp's transaction alone, under the same check.
#[uniffi::export]
pub fn seal_dapp_balance(
    transaction: Vec<u8>,
    proved_fee: Vec<u8>,
    fee: String,
    network_id: String,
    ledger_parameters: Vec<u8>,
) -> Result<SealedBalance, BalanceError> {
    let parameters = parameters_of(&ledger_parameters)?;
    let dapp = read_unbound(&transaction, &network_id)?;
    let proved: Option<Unbound> = if proved_fee.is_empty() {
        None
    } else {
        Some(
            tagged_deserialize(&mut &proved_fee[..])
                .map_err(|_| refused("InternalError", "the fee's intent is not a proved, unbound transaction"))?,
        )
    };
    fee.parse::<u128>()
        .map_err(|_| refused("InternalError", "the fee is not a whole number of specks"))?;
    let merged = match &proved {
        Some(proved) => dapp
            .merge(proved)
            .map_err(|e| refused("InternalError", format!("the fee's intent does not merge: {e:?}")))?,
        None => dapp,
    };
    let mut short = String::new();
    for _ in 0..BINDING_DRAWS {
        let sealed: Bound = merged.seal(rand::rngs::OsRng);
        if let Some(reason) = unpaid(&sealed, &parameters) {
            short = reason;
        } else {
            let mut bytes = Vec::new();
            tagged_serialize(&sealed, &mut bytes)
                .map_err(|_| refused("InternalError", "the finished transaction could not be serialized"))?;
            let mut hash = Vec::new();
            Serializable::serialize(&sealed.transaction_hash(), &mut hash)
                .map_err(|_| refused("InternalError", "the transaction's hash could not be serialized"))?;
            let Transaction::Standard(standard) = &sealed else {
                return Err(refused(
                    "InternalError",
                    "the finished transaction is not a standard one",
                ));
            };
            let earliest_ttl = earliest_ttl(&standard.intents)
                .ok_or_else(|| refused("InternalError", "the finished transaction holds no intent"))?;
            return Ok(SealedBalance {
                transaction: bytes,
                hash: to_hex(&hash),
                earliest_ttl,
            });
        }
    }
    Err(refused("InternalError", short))
}

// ---- 5. Check ----

/// The check of a balanced transaction: `check_well_formed` (a blank state of `network_id` holding
/// `ledger_parameters`, at `now`, balancing enforced, signatures and the Zswap proofs verified) with the contracts'
/// proofs not verified, as the web wallet's `checkHandBack`. The state holds the NIGHT this wallet's Dust registrations
/// with a fee allowance count (`registered_night`): each such input of this wallet's Night key (in the guaranteed part)
/// that `night`, this wallet's unspent NIGHT as its unshielded rows give it, holds as not generating Dust, created at
/// its row's block time in whole seconds, rounded down (the ledger's `UtxoMeta.ctime`, from the same block's
/// milliseconds). The ledger then counts the Dust that NIGHT generated toward each allowance, as the node does against
/// its UTXO set, and refuses an allowance it falls short of (`InsufficientDustForRegistrationFee`).
#[uniffi::export]
pub fn check_dapp_balance(
    keys: Arc<WalletKeys>,
    proved: Vec<u8>,
    night: Vec<NightOutput>,
    network_id: String,
    ledger_parameters: Vec<u8>,
    now: u64,
) -> Result<(), BalanceError> {
    let transaction: Bound = tagged_deserialize(&mut &proved[..]).map_err(|_| {
        refused(
            "InternalError",
            "the bytes are not a proved, signed and bound transaction",
        )
    })?;
    let parameters = parameters_of(&ledger_parameters)?;
    let held = match &transaction {
        Transaction::Standard(standard) => registered_night(&keys, standard, &night)?,
        _ => Vec::new(),
    };
    let state = held_state(&network_id, parameters, held);
    let mut strictness = wallet_check_strictness();
    strictness.verify_contract_proofs = false;
    transaction
        .well_formed(&state, strictness, Timestamp::from_secs(now))
        .map(|_| ())
        .map_err(|e| refused("InternalError", format!("the transaction is not well formed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_writes_dates_as_to_iso_string() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00.000Z");
        assert_eq!(iso(1_796_169_620), "2026-12-02T00:00:20.000Z");
    }

    #[test]
    fn an_imbalance_is_named_as_the_web_wallet_names_it() {
        let owed = TokenImbalance {
            segment: 1,
            kind: "shielded".into(),
            token_type: "ab".repeat(32),
            amount: "-5".into(),
        };
        assert_eq!(
            imbalance_text(&owed),
            format!("owes 5 of the shielded token {} in segment 1", "ab".repeat(32))
        );
        let over = TokenImbalance {
            amount: "7".into(),
            ..owed
        };
        assert!(imbalance_text(&over).starts_with("leaves over 7 of the shielded token"));
    }

    /// Dust a dApp's transaction carries (spec 00105, Decision 6), made locally: the transfer fixture's made-up
    /// wallet (`tests/transfer/reference.json`) and the two Dust chains of its fourth case on the synthetic chain of
    /// `tests/transfer/state.bin` (generation index 1, 10 NIGHT, about 7.1 DUST at the declared time; index 3,
    /// 0.1 NIGHT, about 0.07 DUST); the example dApp's deploy (`tests/circuits/reference.json`, proved and unbound,
    /// its intent at segment 1). The dApp's part that carries Dust is an intent at segment 2 whose Dust actions spend
    /// one of the wallet's chains, made as the wallet makes its fee intent (`fee_intent`) and given proofs of the real
    /// size that do not verify (`MockProofs`, as the ledger's `mock_prove`). The node's part: the finished transaction
    /// is well formed on the synthetic chain with the ledger's default strictness but for the Dust spends' proofs
    /// (balancing and fees enforced, signatures and bindings verified), and applied. Nothing here is a real wallet's.
    ///
    /// Also Decisions 9 to 11, on the same fixture: the seal's check (a fee intent a byte's price below the fee with
    /// margin), and Dust registrations with a fee allowance (an intent at segment 2 that moves NIGHT and registers its
    /// key, signed as the ledger checks it, the NIGHT a made-up output of the synthetic chain).
    mod carried {
        use super::*;
        use crate::check::case_dust_fees;
        use crate::fee::{FeePool, fee_intent};
        use crate::transfer::{INTENT_TTL_SECONDS, UnprovenTransaction};
        use base_crypto::hash::HashOutput;
        use base_crypto::schnorr::SigningKey;
        use ledger::dust::{DustActions, DustPublicKey, DustRegistration};
        use ledger::semantics::{TransactionContext, TransactionResult};
        use ledger::structure::{Intent, LedgerState, ProofPreimageMarker, UnshieldedOffer, UtxoOutput};
        use ledger::verify::WellFormedStrictness;
        use serde_json::Value;
        use std::future::Future;
        use std::task::{Context, Poll, Waker};
        use transient_crypto::curve::Fr;
        use transient_crypto::proofs::{
            KeyLocation, Proof, ProofPreimage, ProvingError, ProvingKeyMaterial, ProvingProvider, Resolver,
        };

        /// Proofs of the real size that do not verify, for Dust spends only, as the ledger's own `MockProver`.
        struct MockProofs;

        impl Resolver for MockProofs {
            async fn resolve_key(&self, _key: KeyLocation) -> std::io::Result<Option<ProvingKeyMaterial>> {
                Ok(None)
            }
        }

        impl ProvingProvider for MockProofs {
            async fn check(&self, _preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, ProvingError> {
                Ok(Vec::new())
            }

            async fn prove(self, preimage: &ProofPreimage, _binding: Option<Fr>) -> Result<Proof, ProvingError> {
                assert_eq!(preimage.key_location.0, "midnight/dust/spend", "only Dust spends are mock-proved");
                Ok(Proof(vec![0xde; ledger::dust::DUST_SPEND_PROOF_SIZE]))
            }

            fn split(&mut self) -> Self {
                MockProofs
            }

            fn resolver(&self) -> &impl Resolver {
                self
            }
        }

        /// `unproved` with mock proofs, unbound: what `prove_unsealed` gives, but for the proofs.
        fn mock_proved(unproved: &UnprovenTransaction) -> Unbound {
            let mut proving =
                std::pin::pin!(unproved.prove(MockProofs, &onchain_runtime::cost_model::INITIAL_COST_MODEL));
            let mut context = Context::from_waker(Waker::noop());
            for _ in 0..1_000 {
                if let Poll::Ready(proved) = proving.as_mut().poll(&mut context) {
                    return proved.expect("mock-proved");
                }
            }
            panic!("mock proving did not finish");
        }

        fn bytes_of(transaction: &Unbound) -> Vec<u8> {
            let mut bytes = Vec::new();
            tagged_serialize(transaction, &mut bytes).unwrap();
            bytes
        }

        /// The wallet, its two chains, the ledger parameters, the time and the block's time.
        struct Fixture {
            keys: Arc<WalletKeys>,
            /// Chain 1, about 7.1 DUST at the declared time.
            large: DustFee,
            /// Chain 3, about 0.07 DUST.
            small: DustFee,
            parameters: Vec<u8>,
            network: String,
            now: u64,
            tblock: u64,
        }

        fn fixture() -> Fixture {
            let wallet: Value = serde_json::from_str(include_str!("../tests/transfer/reference.json")).unwrap();
            let chains = case_dust_fees(&wallet, &wallet["cases"][3]).unwrap();
            let chain = |index| chains.iter().find(|c| c.generation_index == index).unwrap().clone();
            Fixture {
                keys: WalletKeys::from_secret(wallet["secret"].as_str().unwrap().into()).unwrap(),
                large: chain(1),
                small: chain(3),
                parameters: hex::decode(wallet["ledgerParameters"].as_str().unwrap()).unwrap(),
                network: wallet["network"].as_str().unwrap().into(),
                now: wallet["now"].as_u64().unwrap(),
                tblock: wallet["tblock"].as_u64().unwrap(),
            }
        }

        /// The dApp's deploy carrying the whole value of `chain` at the declared time: the deploy merged with an intent
        /// at segment 2 that spends it, mock-proved. The bytes, and what the spend carries (specks).
        fn deploy_carrying(f: &Fixture, chain: &DustFee) -> (Vec<u8>, u128) {
            let circuits: Value = serde_json::from_str(include_str!("../tests/circuits/reference.json")).unwrap();
            let deploy = hex::decode(circuits["unbalanced"][0].as_str().unwrap()).unwrap();
            let pool = FeePool::of(&f.keys, std::slice::from_ref(chain)).unwrap();
            let carries = pool.chains[0].value;
            assert!(carries > 0);
            let part = fee_intent(
                &f.keys,
                &f.network,
                &pool,
                &[(0, carries)],
                f.now + INTENT_TTL_SECONDS,
                2,
                &mut rand::rngs::OsRng,
            )
            .unwrap();
            let dapp = read_unbound(&deploy, &f.network).unwrap().merge(&mock_proved(&part)).unwrap();
            (bytes_of(&dapp), carries)
        }

        /// The Dust spends of the intent at `segment` of a transaction, proofs erased: each one's fee, in order.
        fn spends_at(
            transaction: &Transaction<Signature, (), transient_crypto::commitment::Pedersen, InMemoryDB>,
            segment: u16,
        ) -> Vec<u128> {
            let Transaction::Standard(standard) = transaction else {
                panic!("a standard transaction")
            };
            let intent = standard.intents.get(&segment).expect("an intent at the segment");
            intent
                .dust_actions
                .as_ref()
                .map(|actions| actions.spends.iter().map(|spend| spend.v_fee).collect())
                .unwrap_or_default()
        }

        /// What the node does: well formed on the synthetic chain at the block's time with the ledger's default
        /// strictness, the Dust spends' proofs not verified (they are mock; nor are their roots, which only that check
        /// reads); then applied. The state after.
        fn applied(f: &Fixture, sealed: &[u8]) -> LedgerState<InMemoryDB> {
            applied_holding(f, sealed, &[])
        }

        /// `applied`, on the synthetic chain holding the NIGHT outputs `held` besides, taken from its reserve pool (the
        /// ledger keeps the NIGHT supply whole).
        fn applied_holding(f: &Fixture, sealed: &[u8], held: &[(Utxo, UtxoMeta)]) -> LedgerState<InMemoryDB> {
            let mut state: LedgerState<InMemoryDB> = tagged_deserialize(
                &mut std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/transfer/state.bin"))
                    .unwrap()
                    .as_slice(),
            )
            .unwrap();
            let mut utxos = state.utxo.utxos.clone();
            for (utxo, meta) in held {
                assert_eq!(utxo.type_, NIGHT);
                state.reserve_pool = state.reserve_pool.checked_sub(utxo.value).unwrap();
                utxos = utxos.insert(utxo.clone(), meta.clone());
            }
            state.utxo = Sp::new(UtxoState { utxos });
            let tx: Bound = tagged_deserialize(&mut &sealed[..]).unwrap();
            let mut strictness = WellFormedStrictness::default();
            strictness.verify_native_proofs = false;
            assert!(strictness.enforce_balancing && strictness.verify_signatures);
            let tblock = Timestamp::from_secs(f.tblock);
            let verified = tx
                .well_formed(&state, strictness, tblock)
                .unwrap_or_else(|e| panic!("the finished transaction: {e:?}"));
            let context = TransactionContext {
                ref_state: state.clone(),
                block_context: onchain_runtime::context::BlockContext {
                    tblock,
                    tblock_err: 0,
                    parent_block_hash: Default::default(),
                    last_block_time: Timestamp::from_secs(f.tblock - 6),
                },
                whitelist: None,
            };
            let (after, result) = state.apply(&verified, &context);
            assert!(matches!(result, TransactionResult::Success(_)), "{result:?}");
            after
        }

        fn spent(f: &Fixture, state: &LedgerState<InMemoryDB>, chain: &DustFee) -> bool {
            let nullifier = crate::dust_nullifier(chain.coin.clone(), f.keys.clone()).unwrap();
            state
                .dust
                .utxo
                .nullifiers
                .member(&ledger::dust::DustNullifier(Fr::from_le_bytes(&nullifier).unwrap()))
        }

        /// The use case: the deploy carries chain 3's whole value, about 0.07 DUST, toward its fee. It counts on every
        /// pass: chain 1 pays the fee less it, and the review says what the carried Dust pays. Sealed, checked and
        /// applied with balancing and fees enforced; both chains are spent. Chain 3, given among the chains free to
        /// pay, is not taken again. With no chain free but chain 3, the shortfall is refused in the words for no chain.
        #[test]
        fn dust_the_dapps_transaction_carries_pays_part_of_the_fee_and_the_chains_the_rest() {
            let f = fixture();
            let (dapp, carries) = deploy_carrying(&f, &f.small);
            // Given among the chains free to pay or not, the chain the dApp's part spends is not taken again.
            for free in [vec![f.large.clone()], vec![f.small.clone(), f.large.clone()]] {
                let made = draft_dapp_fee(
                    f.keys.clone(),
                    dapp.clone(),
                    f.network.clone(),
                    free.clone(),
                    vec![],
                    f.parameters.clone(),
                    f.now,
                )
                .unwrap_or_else(|e| panic!("{} chain(s) free: {e}", free.len()));
                let r = &made.review;
                let fee: u128 = r.fee.parse().unwrap();
                assert!(fee > carries, "the fee, {fee}, is more than the {carries} carried");
                assert_eq!(r.carried, carries.to_string());
                assert_eq!(
                    r.fee_chains,
                    [FeeShare {
                        chain: 1,
                        pays: (fee - carries).to_string()
                    }]
                );
                assert_eq!(r.segment, 3);
                assert!(r.fee_rounds >= 1);
                assert_eq!((r.dust_height, r.dust_time), (f.large.height, f.large.block_time));

                // The fee's intent spends chain 1 for the fee less the carried Dust; with the dApp's spend, the fee.
                let intent: UnprovenTransaction = tagged_deserialize(&mut made.balancing.as_slice()).unwrap();
                assert_eq!(spends_at(&intent.erase_proofs(), 3), [fee - carries]);
                let proved = bytes_of(&mock_proved(&intent));
                let sealed =
                    seal_dapp_balance(dapp.clone(), proved, r.fee.clone(), f.network.clone(), f.parameters.clone())
                        .unwrap();
                check_dapp_balance(
                    f.keys.clone(),
                    sealed.transaction.clone(),
                    vec![],
                    f.network.clone(),
                    f.parameters.clone(),
                    f.now,
                )
                .unwrap();
                let tx: Bound = tagged_deserialize(&mut sealed.transaction.as_slice()).unwrap();
                assert_eq!(spends_at(&tx.erase_proofs(), 2), [carries]);
                assert_eq!(spends_at(&tx.erase_proofs(), 3), [fee - carries]);
                let after = applied(&f, &sealed.transaction);
                assert!(spent(&f, &after, &f.small) && spent(&f, &after, &f.large));
            }

            // Under ledger parameters with a grace period of 1,000 s, the carried spend's window ends first (the
            // chain's is read from its Dust sync's parameters), and the review's limit is that window's end.
            let mut short_grace: LedgerParameters = tagged_deserialize(&mut f.parameters.as_slice()).unwrap();
            short_grace.dust.dust_grace_period = base_crypto::time::Duration::from_secs(1_000);
            let mut short_bytes = Vec::new();
            tagged_serialize(&short_grace, &mut short_bytes).unwrap();
            let free = vec![f.large.clone()];
            let r = draft_dapp_fee(f.keys.clone(), dapp.clone(), f.network.clone(), free, vec![], short_bytes, f.now)
                .unwrap()
                .review;
            assert_eq!(f.small.block_time, f.large.block_time);
            assert!(f.large.block_time + f.large.parameters.dust_grace_period_seconds > f.large.block_time + 1_000);
            assert_eq!(r.good_until, f.large.block_time + 1_000);

            // No chain free, or only the one the dApp's part spends: the words for no chain.
            for free in [vec![], vec![f.small.clone()]] {
                assert_eq!(
                    draft_dapp_fee(
                        f.keys.clone(),
                        dapp.clone(),
                        f.network.clone(),
                        free,
                        vec![],
                        f.parameters.clone(),
                        f.now
                    )
                    .map(|made| made.review)
                    .unwrap_err()
                    .to_string(),
                    "InsufficientFunds: no Dust coin of this wallet can pay a fee now: each is waiting for a sync to \
                     read its paths, or pays a transaction already handed out"
                );
            }
        }

        /// The deploy carries chain 1's whole value, more than its fee: no chain is taken, no pass runs and no intent
        /// is made, whether a chain is free or none is; the review's fee is the dApp's transaction's own, all of it
        /// paid by the carried Dust. The dApp's transaction is sealed alone (an empty proved fee), checked and applied
        /// with balancing and fees enforced; chain 3 is not spent. A wallet opened from a Zswap seed is still refused.
        #[test]
        fn dust_the_dapps_transaction_carries_that_covers_its_fee_takes_no_chain() {
            let f = fixture();
            let (dapp, carries) = deploy_carrying(&f, &f.large);
            let earliest = read_dapp_transaction(dapp.clone(), f.network.clone())
                .unwrap()
                .earliest_ttl
                .unwrap();
            let params: LedgerParameters = tagged_deserialize(&mut f.parameters.as_slice()).unwrap();
            for free in [vec![], vec![f.small.clone()]] {
                let made = draft_dapp_fee(
                    f.keys.clone(),
                    dapp.clone(),
                    f.network.clone(),
                    free.clone(),
                    vec![],
                    f.parameters.clone(),
                    f.now,
                )
                .unwrap_or_else(|e| panic!("{} chain(s) free: {e}", free.len()));
                let r = made.review;
                let fee: u128 = r.fee.parse().unwrap();
                assert!(fee > 0 && fee < carries, "the fee, {fee}, against the {carries} carried");
                assert_eq!(r.carried, r.fee);
                assert!(made.balancing.is_empty());
                assert!(r.fee_chains.is_empty());
                assert_eq!((r.fee_rounds, r.segment, r.dust_height, r.dust_time), (0, 0, 0, 0));
                // The carried spend is dated at the Dust sync's block time; its window ends after the deploy's TTL.
                let grace = u64::try_from(params.dust.dust_grace_period.as_seconds()).unwrap();
                assert!(f.large.block_time + grace > earliest);
                assert_eq!((r.good_until, r.ttl), (earliest, earliest));

                let sealed =
                    seal_dapp_balance(dapp.clone(), Vec::new(), r.fee.clone(), f.network.clone(), f.parameters.clone())
                        .unwrap();
                assert_eq!(sealed.earliest_ttl, earliest);
                check_dapp_balance(
                    f.keys.clone(),
                    sealed.transaction.clone(),
                    vec![],
                    f.network.clone(),
                    f.parameters.clone(),
                    f.now,
                )
                .unwrap();
                let after = applied(&f, &sealed.transaction);
                assert!(spent(&f, &after, &f.large));
                assert!(!spent(&f, &after, &f.small));
            }

            // A grace period of 1,000 s: the carried spend's window ends before the deploy's TTL, and the review's
            // limit is that window's end.
            let mut short_grace = params.clone();
            short_grace.dust.dust_grace_period = base_crypto::time::Duration::from_secs(1_000);
            let mut short_bytes = Vec::new();
            tagged_serialize(&short_grace, &mut short_bytes).unwrap();
            let r = draft_dapp_fee(f.keys.clone(), dapp.clone(), f.network.clone(), vec![], vec![], short_bytes, f.now)
                .unwrap()
                .review;
            assert!(f.large.block_time + 1_000 < earliest);
            assert_eq!((r.good_until, r.ttl), (f.large.block_time + 1_000, earliest));

            let zswap_seed = WalletKeys::from_secret("07".repeat(32)).unwrap();
            assert_eq!(
                draft_dapp_fee(zswap_seed, dapp, f.network.clone(), vec![], vec![], f.parameters.clone(), f.now)
                    .map(|made| made.review)
                    .unwrap_err()
                    .to_string(),
                "InternalError: the wallet was opened from a Zswap seed: it has no Dust key to pay a fee"
            );
        }

        /// A transaction with no intent, under ledger parameters whose prices are 0: nothing to pay and nothing to
        /// seal (the seal needs an intent for the transaction's time to live), so the draft refuses it.
        #[test]
        fn a_transaction_with_no_intent_and_nothing_to_pay_is_refused_at_the_draft() {
            use base_crypto::cost_model::FixedPoint;

            let f = fixture();
            let mut free: LedgerParameters = tagged_deserialize(&mut f.parameters.as_slice()).unwrap();
            free.fee_prices.overall_price = FixedPoint::ZERO;
            let mut free_bytes = Vec::new();
            tagged_serialize(&free, &mut free_bytes).unwrap();
            let empty = UnprovenTransaction::new(
                f.network.as_str(),
                storage::storage::HashMap::new(),
                None,
                storage::storage::HashMap::new(),
            );
            let bytes = bytes_of(&mock_proved(&empty));
            assert_eq!(read_dapp_transaction(bytes.clone(), f.network.clone()).unwrap().earliest_ttl, None);
            assert_eq!(
                draft_dapp_fee(
                    f.keys.clone(),
                    bytes,
                    f.network.clone(),
                    vec![f.large.clone()],
                    vec![],
                    free_bytes,
                    f.now
                )
                .map(|made| made.review)
                    .unwrap_err()
                    .to_string(),
                "InternalError: the transaction's fee is 0 and it holds no intent: there is nothing to seal"
            );
        }

        // ---- Decisions 9 to 11 ----

        /// The example dApp's deploy, proved and unbound, its intent at segment 1.
        fn example_deploy() -> Vec<u8> {
            let circuits: Value = serde_json::from_str(include_str!("../tests/circuits/reference.json")).unwrap();
            hex::decode(circuits["unbalanced"][0].as_str().unwrap()).unwrap()
        }

        fn refusal(result: Result<DappFeeDraft, BalanceError>) -> (String, String) {
            match result {
                Err(BalanceError::Refused { code, reason }) => (code, reason),
                Ok(made) => panic!("not refused: {:?}", made.review),
            }
        }

        /// A NIGHT output of `owner`'s key, `value` STAR, the output 0 of the intent whose hash is 32 bytes `hash`, as
        /// a spend of it names it.
        fn night_of(owner: &SigningKey, value: u128, hash: u8) -> UtxoSpend {
            UtxoSpend {
                value,
                owner: SignatureVerifyingKey::Schnorr(owner.verifying_key()),
                type_: NIGHT,
                intent_hash: IntentHash(HashOutput([hash; 32])),
                output_no: 0,
            }
        }

        /// This wallet's row of `night`, made by a block at `ms` milliseconds since 1970.
        fn row_of_night(night: &UtxoSpend, ms: u64, generating: Option<bool>) -> NightOutput {
            NightOutput {
                intent_hash: night.intent_hash.0.0.to_vec(),
                output_no: night.output_no,
                value: night.value.to_string(),
                block_time_ms: ms,
                registered_for_dust_generation: generating,
            }
        }

        /// The Dust `value` STAR of NIGHT generates in `seconds` whole seconds, as the ledger counts it toward a fee
        /// allowance (`generationless_fee_availability`): capped at the NIGHT's share of Dust.
        fn generated(parameters: &LedgerParameters, value: u128, seconds: u128) -> u128 {
            (seconds * value * u128::from(parameters.dust.generation_decay_rate))
                .min(value * u128::from(parameters.dust.night_dust_ratio))
        }

        /// `ledger_parameters` with the least time to dismiss raised to 1 s, so that a measurement's draft is not
        /// refused for its time to dismiss (Decision 13) and reaches the seal; the fee does not move with it.
        fn with_a_second_to_dismiss(ledger_parameters: &[u8]) -> Vec<u8> {
            let mut params: LedgerParameters = tagged_deserialize(&mut &ledger_parameters[..]).unwrap();
            params.limits.min_time_to_dismiss =
                base_crypto::cost_model::CostDuration::from_picoseconds(1_000_000_000_000);
            let mut bytes = Vec::new();
            tagged_serialize(&params, &mut bytes).unwrap();
            bytes
        }

        /// A party to a Dust registration: its Night key, the NIGHT of it the intent spends, and its fee allowance.
        struct Registering<'a> {
            key: &'a SigningKey,
            night: Vec<UtxoSpend>,
            allowance: u128,
        }

        /// The example deploy merged with an intent at segment 2, valid 30 minutes from the fixture's time, whose
        /// guaranteed offer spends each party's NIGHT and pays each back to its owner's address, and whose Dust
        /// actions, dated at `declared` (seconds), register each party's key for the wallet's Dust address with its
        /// allowance; signed by each party, one signature over the intent's data for its inputs and its registration,
        /// as the ledger checks them. It holds no proof; mock-proved, unbound.
        fn deploy_registering(f: &Fixture, parties: &[Registering], declared: u64) -> Vec<u8> {
            let mut inputs: Vec<(UtxoSpend, usize)> = parties
                .iter()
                .enumerate()
                .flat_map(|(i, p)| p.night.iter().map(move |n| (n.clone(), i)))
                .collect();
            inputs.sort_by(|a, b| a.0.cmp(&b.0));
            let mut outputs: Vec<UtxoOutput> = inputs
                .iter()
                .map(|(n, _)| UtxoOutput {
                    value: n.value,
                    owner: Utxo::from(n.clone()).owner,
                    type_: NIGHT,
                })
                .collect();
            outputs.sort();
            let dust_address = DustPublicKey::from(f.keys.dust().unwrap().clone());
            let offer = |signatures: Vec<Signature>| {
                (!inputs.is_empty()).then(|| {
                    Sp::new(UnshieldedOffer::<Signature, InMemoryDB> {
                        inputs: inputs.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>().into(),
                        outputs: outputs.clone().into(),
                        signatures: signatures.into(),
                    })
                })
            };
            let actions = |signatures: Option<&[Signature]>| {
                Some(Sp::new(DustActions {
                    spends: vec![].into(),
                    registrations: parties
                        .iter()
                        .enumerate()
                        .map(|(i, p)| DustRegistration {
                            night_key: SignatureVerifyingKey::Schnorr(p.key.verifying_key()),
                            dust_address: Some(Sp::new(dust_address.clone())),
                            allow_fee_payment: p.allowance,
                            signature: signatures.map(|s| Sp::new(s[i].clone())),
                        })
                        .collect::<Vec<_>>()
                        .into(),
                    ctime: Timestamp::from_secs(declared),
                }))
            };
            let mut intent = Intent::<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>::new(
                &mut rand::rngs::OsRng,
                None,
                None,
                vec![],
                vec![],
                vec![],
                None,
                Timestamp::from_secs(f.now + INTENT_TTL_SECONDS),
            );
            intent.guaranteed_unshielded_offer = offer(vec![]);
            intent.dust_actions = actions(None);
            let data = intent.erase_proofs().erase_signatures().data_to_sign(2);
            let signatures: Vec<Signature> = parties
                .iter()
                .map(|p| Signature::Schnorr(p.key.sign(&mut rand::rngs::OsRng, &data)))
                .collect();
            intent.guaranteed_unshielded_offer = offer(inputs.iter().map(|(_, i)| signatures[*i].clone()).collect());
            intent.dust_actions = actions(Some(&signatures));
            let part = UnprovenTransaction::new(
                f.network.as_str(),
                [(2u16, intent)].into_iter().collect(),
                None,
                storage::storage::HashMap::new(),
            );
            bytes_of(&read_unbound(&example_deploy(), &f.network).unwrap().merge(&mock_proved(&part)).unwrap())
        }

        /// Decision 9: the seal checks what the node checks, the finished whole's fee without margin with every
        /// balance, and not its fee with the 5-block margin, which the draft still prices. Drafts of the deploy with
        /// chain 1: the price keeps the margin (the fee is at least the lowest fee with margin of its whole, as bound
        /// 400 times, less one byte's price, which is above the whole's highest fee without margin). About one draft
        /// in 18 falls one byte's price short of its whole's fee with margin at the longest binding (its final intent
        /// is a byte longer than the one priced, F1); the first such draft is sealed 100 times, as it pays the fee
        /// without margin (the old check refused a seal whose 8 bindings were all of the longest size, about one in
        /// five); the sealed wholes of the longest size pay one byte's price less than their own fee with margin, and
        /// one of them is checked and taken by the node. The deploy with no fee intent is refused, in words that give
        /// what it pays and its fee without margin.
        #[test]
        fn a_fee_a_bytes_price_below_the_fee_with_margin_is_sealed_as_the_node_takes_it() {
            let f = fixture();
            let params: LedgerParameters = tagged_deserialize(&mut f.parameters.as_slice()).unwrap();
            let deploy = example_deploy();
            let dapp = read_unbound(&deploy, &f.network).unwrap();
            // The whole bound `n` times: its fee with margin by size (a binding moves the size by a byte or two), and
            // the highest fee without margin.
            let bindings = |intent: &UnprovenTransaction, n: usize| {
                let merged = dapp.merge(&mock_proved(intent)).unwrap();
                let mut by_size = std::collections::BTreeMap::new();
                let mut plain = 0u128;
                for _ in 0..n {
                    let bound: Bound = merged.seal(rand::rngs::OsRng);
                    let mut bytes = Vec::new();
                    tagged_serialize(&bound, &mut bytes).unwrap();
                    by_size.insert(bytes.len(), bound.fees_with_margin(&params, FEE_BLOCKS_MARGIN).unwrap());
                    plain = plain.max(bound.fees(&params, true).unwrap());
                }
                (by_size, plain)
            };
            let draft = || {
                let made = draft_dapp_fee(
                    f.keys.clone(),
                    deploy.clone(),
                    f.network.clone(),
                    vec![f.large.clone()],
                    vec![],
                    f.parameters.clone(),
                    f.now,
                )
                .unwrap();
                let fee: u128 = made.review.fee.parse().unwrap();
                let drafted: UnprovenTransaction = tagged_deserialize(&mut made.balancing.as_slice()).unwrap();
                (made, fee, drafted)
            };
            let (_, fee, drafted) = draft();
            let (by_size, plain) = bindings(&drafted, 400);
            let sizes: Vec<(usize, u128)> = by_size.iter().map(|(s, m)| (*s, *m)).collect();
            // One byte's price with the margin: the largest step between two sizes a byte apart (steps differ by a
            // speck in rounding).
            let byte = sizes
                .windows(2)
                .filter(|w| w[1].0 == w[0].0 + 1)
                .map(|w| w[1].1 - w[0].1)
                .max()
                .expect("two bindings a byte apart");
            assert!(byte > 0);
            // The price keeps the margin: the drafted fee is at least the lowest fee with margin less a byte's price
            // (the draft prices the longest of 8 bindings of the dApp's part), above every fee without margin.
            let lowest = sizes[0].1;
            assert!(lowest - byte > plain, "the fees with margin {sizes:?}, without {plain}");
            assert!(fee + byte >= lowest, "the fee {fee} against the fees with margin {sizes:?}");

            // A draft one byte's price short of its whole's fee with margin at the longest of 40 bindings.
            let mut found = None;
            for _ in 0..400 {
                let (made, fee, drafted) = draft();
                let (by_size, plain) = bindings(&drafted, 40);
                let highest = *by_size.values().max().unwrap();
                if highest > fee && highest - fee <= byte {
                    found = Some((made, fee, drafted, plain));
                    break;
                }
            }
            let (made, fee, drafted, plain) = found.expect("a draft a byte's price below its whole's fee with margin");
            assert!(plain <= fee, "the fee without margin, {plain}, is above the draft's fee, {fee}");
            assert_eq!(made.review.carried, "0");
            let proved = bytes_of(&mock_proved(&drafted));
            let mut short = None;
            for _ in 0..100 {
                let sealed = seal_dapp_balance(
                    deploy.clone(),
                    proved.clone(),
                    made.review.fee.clone(),
                    f.network.clone(),
                    f.parameters.clone(),
                )
                .unwrap();
                let tx: Bound = tagged_deserialize(&mut sealed.transaction.as_slice()).unwrap();
                assert!(tx.fees(&params, true).unwrap() <= fee);
                assert_eq!(spends_at(&tx.erase_proofs(), made.review.segment), [fee]);
                let margined = tx.fees_with_margin(&params, FEE_BLOCKS_MARGIN).unwrap();
                assert!(margined <= fee + byte, "{margined} against {fee} and a byte's price {byte}");
                if margined > fee {
                    short = Some(sealed);
                }
            }
            let sealed = short.expect("a sealed whole that pays less than its fee with margin");
            check_dapp_balance(
                f.keys.clone(),
                sealed.transaction.clone(),
                vec![],
                f.network.clone(),
                f.parameters.clone(),
                f.now,
            )
            .unwrap();
            assert!(spent(&f, &applied(&f, &sealed.transaction), &f.large));

            // Nothing paid: refused with what the whole pays and its fee without margin.
            let unpaid = seal_dapp_balance(deploy, Vec::new(), "0".into(), f.network.clone(), f.parameters.clone())
                .unwrap_err()
                .to_string();
            let prefix =
                "InternalError: the Dust the finished transaction pays, 0 specks, is below its fee without margin, ";
            assert!(
                unpaid.strip_prefix(prefix).is_some_and(|rest| rest.parse::<u128>().is_ok_and(|fee| fee > 0)),
                "{unpaid}"
            );
        }

        /// Decision 9: a binding whose time to dismiss is above what its size allows does not end the seal, as the
        /// node may take another binding of the same whole: the seal draws again. Under the fixture's parameters with
        /// the time to dismiss allowed per byte set so that only the whole's longest binding is within it (the least
        /// time 0), 40 seals of a fee intent that pays enough each end in a whole of the longest size.
        #[test]
        fn a_binding_too_slow_to_dismiss_for_its_size_is_drawn_again() {
            let mut f = fixture();
            let mut params: LedgerParameters = tagged_deserialize(&mut f.parameters.as_slice()).unwrap();
            let deploy = example_deploy();
            let pool = FeePool::of(&f.keys, std::slice::from_ref(&f.large)).unwrap();
            let pays = 4 * 1_000_000_000_000_000u128;
            let ttl = f.now + INTENT_TTL_SECONDS;
            let intent = fee_intent(&f.keys, &f.network, &pool, &[(0, pays)], ttl, 2, &mut rand::rngs::OsRng).unwrap();
            let merged = read_unbound(&deploy, &f.network).unwrap().merge(&mock_proved(&intent)).unwrap();
            // The whole's time to dismiss, the same for every binding, and its longest binding.
            let (mut cost, mut longest, mut sizes) = (None, 0usize, std::collections::BTreeSet::new());
            for _ in 0..200 {
                let bound: Bound = merged.seal(rand::rngs::OsRng);
                let time = bound.time_to_dismiss(&params).unwrap().into_picoseconds();
                assert!(cost.is_none_or(|cost| cost == time));
                cost = Some(time);
                let size = Serializable::serialized_size(&bound);
                sizes.insert(size);
                longest = longest.max(size);
            }
            let cost = cost.unwrap();
            assert!(sizes.len() > 1, "{sizes:?}");
            let per_byte = cost.div_ceil(longest as u64);
            assert!(per_byte * longest as u64 >= cost && per_byte * (longest as u64 - 1) < cost);
            params.limits.min_time_to_dismiss = base_crypto::cost_model::CostDuration::from_picoseconds(0);
            params.limits.time_to_dismiss_per_byte = base_crypto::cost_model::CostDuration::from_picoseconds(per_byte);
            f.parameters.clear();
            tagged_serialize(&params, &mut f.parameters).unwrap();
            let proved = bytes_of(&mock_proved(&intent));
            for _ in 0..40 {
                let sealed = seal_dapp_balance(
                    deploy.clone(),
                    proved.clone(),
                    pays.to_string(),
                    f.network.clone(),
                    f.parameters.clone(),
                )
                .unwrap();
                let tx: Bound = tagged_deserialize(&mut sealed.transaction.as_slice()).unwrap();
                assert_eq!(Serializable::serialized_size(&tx), longest);
            }
        }

        /// Decision 10, on Decision 6's use case: the deploy registers 1,000 NIGHT of this wallet, made by a block at
        /// .500 s 10 s before the registration's declared time, with an allowance of all the Dust it generated in
        /// those 10 whole seconds, less than the fee. The draft nets the allowance and chain 1 pays the rest. The check
        /// against a blank state refuses the allowance (0 available); given the NIGHT's row, it passes, for a block at
        /// .500 s and at .999 s, the second rounded down as the ledger's `ctime` holds it; a row a second later
        /// (rounding .500 up) refuses it with one second's Dust less, and the check counts 0 for a row marked
        /// generating, one without the flag, one of another value, and a wallet whose key is not the registration's.
        /// The node takes it on the synthetic chain holding the NIGHT at that second.
        #[test]
        fn a_registration_of_this_wallets_night_with_an_allowance_is_checked_at_its_creation_time() {
            let f = fixture();
            let params: LedgerParameters = tagged_deserialize(&mut f.parameters.as_slice()).unwrap();
            let (key, _) = f.keys.night().unwrap();
            let declared = f.large.block_time;
            let made = declared - 10;
            let value = 1_000 * ledger::structure::STARS_PER_NIGHT;
            let night = night_of(key, value, 0x11);
            let allowance = generated(&params, value, 10);
            let dapp = deploy_registering(
                &f,
                &[Registering {
                    key,
                    night: vec![night.clone()],
                    allowance,
                }],
                declared,
            );
            let row = |ms: u64, generating: Option<bool>| row_of_night(&night, ms, generating);
            let rows = vec![row(made * 1000 + 500, Some(false))];

            let drafted = draft_dapp_fee(
                f.keys.clone(),
                dapp.clone(),
                f.network.clone(),
                vec![f.large.clone()],
                rows.clone(),
                f.parameters.clone(),
                f.now,
            )
            .unwrap();
            let r = &drafted.review;
            let fee: u128 = r.fee.parse().unwrap();
            assert!(allowance > 0 && fee > allowance, "the allowance, {allowance}, pays part of the fee, {fee}");
            assert_eq!(r.carried, allowance.to_string());
            assert_eq!(
                r.fee_chains,
                [FeeShare {
                    chain: 1,
                    pays: (fee - allowance).to_string()
                }]
            );
            let intent: UnprovenTransaction = tagged_deserialize(&mut drafted.balancing.as_slice()).unwrap();
            let sealed = seal_dapp_balance(
                dapp,
                bytes_of(&mock_proved(&intent)),
                r.fee.clone(),
                f.network.clone(),
                f.parameters.clone(),
            )
            .unwrap();
            let check = |keys: &Arc<WalletKeys>, rows: Vec<NightOutput>| {
                check_dapp_balance(
                    keys.clone(),
                    sealed.transaction.clone(),
                    rows,
                    f.network.clone(),
                    f.parameters.clone(),
                    f.now,
                )
                .map_err(|e| e.to_string())
            };
            let short = |available: u128| -> Result<(), String> {
                Err(format!(
                    "InternalError: the transaction is not well formed: insufficient dust to cover registration fee \
                     allowance: {available} available, {allowance} requested"
                ))
            };
            // Before: a blank state holds no NIGHT, so the allowance has 0 available.
            assert_eq!(check(&f.keys, vec![]), short(0));
            // With the row: a block at .500 or .999 s is in the second the ledger holds, rounded down.
            assert_eq!(check(&f.keys, rows.clone()), Ok(()));
            assert_eq!(check(&f.keys, vec![row(made * 1000 + 999, Some(false))]), Ok(()));
            // A second later, as rounding .500 up gives: one second's Dust short.
            assert_eq!(
                check(&f.keys, vec![row((made + 1) * 1000, Some(false))]),
                short(generated(&params, value, 9))
            );
            // Generating (counted 0 on chain), without the flag (the draft refuses it), another value: counted 0.
            for other in [
                row(made * 1000 + 500, Some(true)),
                row(made * 1000 + 500, None),
                NightOutput {
                    value: (value + 1).to_string(),
                    ..rows[0].clone()
                },
            ] {
                assert_eq!(check(&f.keys, vec![other]), short(0));
            }
            // A wallet whose Night key is not the registration's counts nothing for it.
            let stranger = WalletKeys::from_mnemonic(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".into(),
            )
            .unwrap();
            assert_eq!(check(&stranger, rows.clone()), short(0));
            // The node takes it on the synthetic chain holding the NIGHT, created at that second.
            let after = applied_holding(
                &f,
                &sealed.transaction,
                &[(
                    Utxo::from(night.clone()),
                    UtxoMeta {
                        ctime: Timestamp::from_secs(made),
                    },
                )],
            );
            assert!(spent(&f, &after, &f.large));
            assert!(after.utxo.utxos.get(&Utxo::from(night)).is_none());
        }

        /// Decision 10: a registration with a fee allowance whose key is not this wallet's is refused at the draft,
        /// `InvalidRequest`, in the web wallet's words, before anything is priced or held: with NIGHT inputs of that
        /// key, with none, and beside a registration of this wallet's own NIGHT. A wallet with no Night key refuses its
        /// own key's as well. A registration of another key with no allowance is drafted.
        #[test]
        fn a_registration_with_a_fee_allowance_of_another_key_is_refused_at_the_draft() {
            let f = fixture();
            let (own, _) = f.keys.night().unwrap();
            let other = SigningKey::from_bytes(&[0x42; 32]).unwrap();
            let declared = f.large.block_time;
            let own_night = night_of(own, 1_000 * ledger::structure::STARS_PER_NIGHT, 0x11);
            let other_night = night_of(&other, 2_000 * ledger::structure::STARS_PER_NIGHT, 0x22);
            let rows = vec![row_of_night(&own_night, (declared - 10) * 1000, Some(false))];
            let draft = |keys: &Arc<WalletKeys>, dapp: Vec<u8>| {
                draft_dapp_fee(
                    keys.clone(),
                    dapp,
                    f.network.clone(),
                    vec![f.large.clone()],
                    rows.clone(),
                    f.parameters.clone(),
                    f.now,
                )
            };
            let words = |key: &SigningKey| {
                let mut bytes = Vec::new();
                Serializable::serialize(&key.verifying_key(), &mut bytes).unwrap();
                assert_eq!(bytes.len(), 32);
                (
                    "InvalidRequest".to_string(),
                    format!(
                        "this transaction registers NIGHT this wallet does not hold for a fee allowance: its Dust \
                         registration in segment 2 lets 1000 specks of the fee be paid from the NIGHT of the key {}, \
                         which is not this wallet's",
                        hex::encode(&bytes)
                    ),
                )
            };
            for parties in [
                vec![Registering {
                    key: &other,
                    night: vec![other_night.clone()],
                    allowance: 1_000,
                }],
                vec![Registering {
                    key: &other,
                    night: vec![],
                    allowance: 1_000,
                }],
                vec![
                    Registering {
                        key: own,
                        night: vec![own_night.clone()],
                        allowance: 1_000,
                    },
                    Registering {
                        key: &other,
                        night: vec![],
                        allowance: 1_000,
                    },
                ],
            ] {
                assert_eq!(
                    refusal(draft(&f.keys, deploy_registering(&f, &parties, declared))),
                    words(&other)
                );
            }
            // A wallet with no Night key (opened from a Zswap seed) holds no NIGHT, its own key's included.
            let own_only = deploy_registering(
                &f,
                &[Registering {
                    key: own,
                    night: vec![own_night.clone()],
                    allowance: 1_000,
                }],
                declared,
            );
            let zswap_seed = WalletKeys::from_secret("07".repeat(32)).unwrap();
            assert_eq!(refusal(draft(&zswap_seed, own_only.clone())), words(own));
            draft(&f.keys, own_only).unwrap();
            // No allowance: nothing for the check to count, drafted.
            let no_allowance = deploy_registering(
                &f,
                &[Registering {
                    key: &other,
                    night: vec![other_night],
                    allowance: 0,
                }],
                declared,
            );
            assert_eq!(draft(&f.keys, no_allowance).unwrap().review.carried, "0");
        }

        /// Decision 11: the rows of this wallet's NIGHT that a registration with a fee allowance counts, without the
        /// flag `registered_for_dust_generation` (a server without `core-dust-generations`): the draft refuses,
        /// `InvalidRequest`, before anything is priced or held, with no chain given or one. With the flag false it
        /// drafts; true, the NIGHT already generates and counts 0, refused as an allowance above what it built up. A
        /// row without the flag for NIGHT no allowance counts refuses nothing.
        #[test]
        fn without_the_flag_on_its_rows_an_allowance_of_this_wallets_night_is_refused_at_the_draft() {
            let f = fixture();
            let (own, _) = f.keys.night().unwrap();
            let declared = f.large.block_time;
            let night = night_of(own, 1_000 * ledger::structure::STARS_PER_NIGHT, 0x11);
            let dapp = deploy_registering(
                &f,
                &[Registering {
                    key: own,
                    night: vec![night.clone()],
                    allowance: 1_000,
                }],
                declared,
            );
            let row = |generating| row_of_night(&night, (declared - 10) * 1000, generating);
            let draft = |dapp: &[u8], dust: Vec<DustFee>, rows: Vec<NightOutput>| {
                draft_dapp_fee(
                    f.keys.clone(),
                    dapp.to_vec(),
                    f.network.clone(),
                    dust,
                    rows,
                    f.parameters.clone(),
                    f.now,
                )
            };
            let words = (
                "InvalidRequest".to_string(),
                "the server does not say which NIGHT already generates Dust, so this transaction's fee allowance \
                 cannot be checked"
                    .to_string(),
            );
            for dust in [vec![], vec![f.large.clone()]] {
                assert_eq!(refusal(draft(&dapp, dust, vec![row(None)])), words);
            }
            draft(&dapp, vec![f.large.clone()], vec![row(Some(false))]).unwrap();
            assert_eq!(
                refusal(draft(&dapp, vec![f.large.clone()], vec![row(Some(true))])),
                (
                    "InvalidRequest".to_string(),
                    format!(
                        "{ABOVE_BUILT_UP}: its Dust registration in segment 2 lets 1000 specks of the fee be paid, \
                         and the NIGHT of this wallet it counts has generated 0"
                    )
                )
            );
            let unrelated = NightOutput {
                output_no: 7,
                ..row(None)
            };
            draft(&dapp, vec![f.large.clone()], vec![unrelated.clone(), row(Some(false))]).unwrap();
            draft(&example_deploy(), vec![f.large.clone()], vec![unrelated]).unwrap();
        }

        /// Decision 10, the allowance against what its NIGHT built up: on each case the draft refuses exactly when
        /// `check_dapp_balance` refuses the same deploy (sealed with a fee intent of its own that pays the whole fee),
        /// and both give the same Dust available, which the ledger's formula gives. Cases: one input with the
        /// allowance one speck under, equal to and one speck over what it built up in 10 s; three inputs of other
        /// values and ages; NIGHT made in the registration's second (dt 0) or after it; NIGHT old enough to be capped
        /// at its share of Dust; no NIGHT input; NIGHT the rows mark as generating. Under the fixture's parameters with
        /// the least time to dismiss raised to 1 s: with two NIGHT inputs or more, the deploy and its fee cost more to
        /// dismiss than their size allows (21.9 ms against 17.0 ms for two), which the cases, about the allowance and
        /// the Dust parameters, do not touch.
        #[test]
        fn the_draft_refuses_an_allowance_above_what_its_night_built_up_as_the_check_does() {
            let mut f = fixture();
            let mut params: LedgerParameters = tagged_deserialize(&mut f.parameters.as_slice()).unwrap();
            params.limits.min_time_to_dismiss =
                base_crypto::cost_model::CostDuration::from_picoseconds(1_000_000_000_000);
            f.parameters.clear();
            tagged_serialize(&params, &mut f.parameters).unwrap();
            let (own, _) = f.keys.night().unwrap();
            let declared = f.large.block_time;
            let pool = FeePool::of(&f.keys, std::slice::from_ref(&f.large)).unwrap();
            let stars = ledger::structure::STARS_PER_NIGHT;
            let a = night_of(own, 1_000 * stars, 0x11);
            let b = night_of(own, 250 * stars, 0x12);
            let c = night_of(own, 4_000 * stars, 0x13);
            let tiny = night_of(own, 3, 0x14);
            let at = |night: &UtxoSpend, seconds: u64| row_of_night(night, seconds * 1000 + 500, Some(false));
            let ten = generated(&params, a.value, 10);
            let three = ten + generated(&params, b.value, 25) + generated(&params, c.value, 3);
            let cap = tiny.value * u128::from(params.dust.night_dust_ratio);
            assert!(generated(&params, tiny.value, u128::from(declared)) == cap);
            assert!(generated(&params, tiny.value, 1) < cap);
            // (case, NIGHT spent, rows, allowance, Dust the ledger counts)
            let several = vec![a.clone(), b.clone(), c.clone()];
            let several_rows = vec![at(&a, declared - 10), at(&b, declared - 25), at(&c, declared - 3)];
            let cases: Vec<(&str, Vec<UtxoSpend>, Vec<NightOutput>, u128, u128)> = vec![
                ("a speck under", vec![a.clone()], vec![at(&a, declared - 10)], ten - 1, ten),
                ("equal", vec![a.clone()], vec![at(&a, declared - 10)], ten, ten),
                ("a speck over", vec![a.clone()], vec![at(&a, declared - 10)], ten + 1, ten),
                ("three inputs, equal", several.clone(), several_rows.clone(), three, three),
                ("three inputs, a speck over", several, several_rows, three + 1, three),
                ("dt 0", vec![a.clone()], vec![at(&a, declared)], 1, 0),
                ("made after", vec![a.clone()], vec![at(&a, declared + 5)], 1, 0),
                ("capped, equal", vec![tiny.clone()], vec![row_of_night(&tiny, 0, Some(false))], cap, cap),
                ("capped, a speck over", vec![tiny.clone()], vec![row_of_night(&tiny, 0, Some(false))], cap + 1, cap),
                ("no input", vec![], vec![], 1, 0),
                ("generating", vec![a.clone()], vec![row_of_night(&a, (declared - 10) * 1000, Some(true))], 1, 0),
            ];
            let pays = 4 * 1_000_000_000_000_000u128;
            let ttl = f.now + INTENT_TTL_SECONDS;
            let intent = fee_intent(&f.keys, &f.network, &pool, &[(0, pays)], ttl, 3, &mut rand::rngs::OsRng).unwrap();
            let proved = bytes_of(&mock_proved(&intent));
            let (mut passed, mut refused) = (0, 0);
            for (case, night, rows, allowance, available) in cases {
                let dapp = deploy_registering(&f, &[Registering { key: own, night, allowance }], declared);
                let drafted = draft_dapp_fee(
                    f.keys.clone(),
                    dapp.clone(),
                    f.network.clone(),
                    vec![f.large.clone()],
                    rows.clone(),
                    f.parameters.clone(),
                    f.now,
                )
                .map(|made| made.review);
                let sealed =
                    seal_dapp_balance(dapp, proved.clone(), pays.to_string(), f.network.clone(), f.parameters.clone())
                        .unwrap_or_else(|e| panic!("{case}: {e}"));
                let checked = check_dapp_balance(
                    f.keys.clone(),
                    sealed.transaction,
                    rows,
                    f.network.clone(),
                    f.parameters.clone(),
                    f.now,
                )
                .map_err(|e| e.to_string());
                match (drafted, checked) {
                    (Ok(_), Ok(())) => {
                        assert!(allowance <= available, "{case}");
                        passed += 1;
                    }
                    (Err(BalanceError::Refused { code, reason }), Err(check)) => {
                        assert!(allowance > available, "{case}");
                        assert_eq!(code, "InvalidRequest", "{case}");
                        assert_eq!(
                            reason,
                            format!(
                                "{ABOVE_BUILT_UP}: its Dust registration in segment 2 lets {allowance} specks of the \
                                 fee be paid, and the NIGHT of this wallet it counts has generated {available}"
                            ),
                            "{case}"
                        );
                        assert_eq!(
                            check,
                            format!(
                                "InternalError: the transaction is not well formed: insufficient dust to cover \
                                 registration fee allowance: {available} available, {allowance} requested"
                            ),
                            "{case}"
                        );
                        refused += 1;
                    }
                    (drafted, checked) => panic!("{case}: the draft {drafted:?} and the check {checked:?} disagree"),
                }
            }
            assert_eq!((passed, refused), (4, 7));
        }

        /// Decision 13: under the ledger's default parameters (`INITIAL_PARAMETERS`), the example deploy registering 2 of
        /// this wallet's NIGHT inputs with an allowance takes longer to dismiss, with its fee intent, than its size
        /// allows, which the node refuses: the draft refuses it `InvalidRequest` with both times, before anything is
        /// approved or proved. With 1 input it drafts, with a fee intent. The time to dismiss is the same on every
        /// draft. What the size allows (2 µs a byte) is at most the 16.836 ms of the whole's longest size, and now
        /// and then a few bytes' less, as the fee intent's Dust spend holds field elements drawn at random, which
        /// are written shorter when their top bytes are 0 (`ScaleBigInt`).
        #[test]
        fn a_deploy_registering_two_night_inputs_is_refused_at_the_draft_as_too_slow_to_dismiss() {
            let f = fixture();
            let params = ledger::structure::INITIAL_PARAMETERS;
            let mut defaults = Vec::new();
            tagged_serialize(&params, &mut defaults).unwrap();
            let (own, _) = f.keys.night().unwrap();
            let declared = f.large.block_time;
            let value = 1_000 * ledger::structure::STARS_PER_NIGHT;
            let draft = |n: u8| {
                let night: Vec<UtxoSpend> = (0..n).map(|i| night_of(own, value, 0x11 + i)).collect();
                let rows: Vec<NightOutput> = night
                    .iter()
                    .map(|night| row_of_night(night, (declared - 10) * 1000 + 500, Some(false)))
                    .collect();
                let allowance = u128::from(n) * generated(&params, value, 10);
                let dapp = deploy_registering(
                    &f,
                    &[Registering {
                        key: own,
                        night,
                        allowance,
                    }],
                    declared,
                );
                draft_dapp_fee(
                    f.keys.clone(),
                    dapp,
                    f.network.clone(),
                    vec![f.large.clone()],
                    rows,
                    defaults.clone(),
                    f.now,
                )
            };
            let one = draft(1).map_err(|e| e.to_string()).unwrap();
            assert!(!one.balancing.is_empty());
            match draft(2) {
                Err(BalanceError::Refused { code, reason }) => {
                    assert_eq!(code, "InvalidRequest");
                    let allowed = reason
                        .strip_prefix("this transaction would take 21.943ms to dismiss, more than the ")
                        .and_then(|rest| rest.strip_suffix("ms the ledger allows for its size"))
                        .unwrap_or_else(|| panic!("{reason}"));
                    let micros = match allowed.split_once('.') {
                        Some((ms, frac)) if frac.len() == 3 => format!("{ms}{frac}").parse::<u64>().ok(),
                        _ => None,
                    };
                    assert!(
                        micros.is_some_and(|micros| micros % 2 == 0 && (16_000..=16_836).contains(&micros)),
                        "{reason}"
                    );
                }
                other => panic!("{:?}", other.map(|made| made.review)),
            }
        }

        /// Measured, not asserted: whether the ledger's time to dismiss lets a deploy register 1, 2 or 3 of this
        /// wallet's NIGHT inputs with a fee allowance, its fee intent proved for real (the Dust spend's proof, the
        /// material in `PS_CLIENT_MATERIAL`) and mock-proved, under the ledger's default parameters
        /// (`INITIAL_PARAMETERS`). Prints for each: the bound whole's bytes, its time to dismiss, what its size allows
        /// (2 µs a byte, at least 15 ms), what `seal_dapp_balance` gives, and what `check_dapp_balance` gives on one
        /// binding of the same whole (bound here, as the seal refuses what the node would).
        #[cfg(feature = "prover")]
        #[test]
        #[ignore = "proves three fee intents: needs the proving material in PS_CLIENT_MATERIAL"]
        fn the_time_to_dismiss_of_one_two_or_three_registered_night_inputs_with_real_proofs() {
            use crate::{MaterialFile, ProvingMaterial, prove_unsealed, proving_material_files};

            let f = fixture();
            let folder = std::env::var("PS_CLIENT_MATERIAL").expect("PS_CLIENT_MATERIAL names the material's folder");
            let files = proving_material_files()
                .into_iter()
                .filter(|file| file.name.starts_with("dust/") || file.name.starts_with("bls_"))
                .map(|file| MaterialFile {
                    bytes: std::fs::read(format!("{folder}/{}", file.name)).unwrap(),
                    name: file.name,
                })
                .collect();
            let material = ProvingMaterial::new(files).unwrap();
            let params = ledger::structure::INITIAL_PARAMETERS;
            let mut defaults = Vec::new();
            tagged_serialize(&params, &mut defaults).unwrap();
            eprintln!("MEASURE the fixture's parameters are the defaults: {}", defaults == f.parameters);
            let (own, _) = f.keys.night().unwrap();
            let declared = f.large.block_time;
            let value = 1_000 * ledger::structure::STARS_PER_NIGHT;
            for n in 1..=3u8 {
                let nights: Vec<UtxoSpend> = (0..n).map(|i| night_of(own, value, 0x11 + i)).collect();
                let rows: Vec<NightOutput> =
                    nights.iter().map(|night| row_of_night(night, (declared - 10) * 1000 + 500, Some(false))).collect();
                let allowance = u128::from(n) * generated(&params, value, 10);
                let dapp = deploy_registering(&f, &[Registering { key: own, night: nights, allowance }], declared);
                let draft = |ledger_parameters: Vec<u8>| {
                    draft_dapp_fee(
                        f.keys.clone(),
                        dapp.clone(),
                        f.network.clone(),
                        vec![f.large.clone()],
                        rows.clone(),
                        ledger_parameters,
                        f.now,
                    )
                };
                eprintln!(
                    "MEASURE {n} input(s): the draft under the defaults (Decision 13): {}",
                    draft(defaults.clone()).map_or_else(|e| format!("refused: {e}"), |_| "drafts".to_string())
                );
                // Drafted with a second to dismiss, so that the seal and the check below are reached.
                let made = draft(with_a_second_to_dismiss(&defaults)).unwrap();
                let started = std::time::Instant::now();
                let real = prove_unsealed(made.balancing.clone().into(), material.clone(), 4).unwrap();
                let proving = started.elapsed();
                let mocked = bytes_of(&mock_proved(&tagged_deserialize(&mut made.balancing.as_slice()).unwrap()));
                assert_ne!(real, mocked, "the real proof is not the mock one");
                for (kind, proved) in [("real", real), ("mock", mocked)] {
                    let fee: Unbound = tagged_deserialize(&mut proved.as_slice()).unwrap();
                    let merged = read_unbound(&dapp, &f.network).unwrap().merge(&fee).unwrap();
                    let mut figures = std::collections::BTreeSet::new();
                    for _ in 0..20 {
                        let bound: Bound = merged.seal(rand::rngs::OsRng);
                        let size = Serializable::serialized_size(&bound);
                        let time = bound.time_to_dismiss(&params).unwrap();
                        let allowed = std::cmp::max(
                            params.limits.time_to_dismiss_per_byte * size as u64,
                            params.limits.min_time_to_dismiss,
                        );
                        figures.insert((size, format!("{time:?}"), format!("{allowed:?}")));
                    }
                    let sealed = seal_dapp_balance(
                        dapp.clone(),
                        proved.clone(),
                        made.review.fee.clone(),
                        f.network.clone(),
                        defaults.clone(),
                    );
                    let bound: Bound = merged.seal(rand::rngs::OsRng);
                    let mut bytes = Vec::new();
                    tagged_serialize(&bound, &mut bytes).unwrap();
                    let checked = check_dapp_balance(
                        f.keys.clone(),
                        bytes,
                        rows.clone(),
                        f.network.clone(),
                        defaults.clone(),
                        f.now,
                    )
                    .map_err(|e| e.to_string());
                    eprintln!(
                        "MEASURE {n} input(s), {kind} proofs (proved in {proving:?}): (bytes, time to dismiss, \
                         allowed) {figures:?}; seal {:?}; check {checked:?}",
                        sealed.as_ref().map(|_| ()).map_err(|e| e.to_string())
                    );
                }
            }
        }

        /// Measured, not asserted: the time to dismiss of the example deploy, and of the counter's call in its place,
        /// with 0 to 3 NIGHT inputs of this wallet in an intent of their own (each paid back to its owner) registered
        /// for the wallet's Dust address with a fee allowance, registered with an allowance of 0, or not registered,
        /// the fee intent drafted by `draft_dapp_fee` and mock-proved (proofs of the real size); and of plain NIGHT
        /// transfers of 1 to 5 inputs drafted by the library's unshielded send (`unshielded/reference.json`, the largest
        /// outputs first, one unit of change back). Each under the ledger's default parameters and under Preprod's,
        /// the core's parameters route (`GET /chain/parameters`) saved as the JSON file `PS_CLIENT_PREPROD_PARAMETERS`
        /// names. Prints for each: the bound whole's bytes over 20 bindings, its time to dismiss, what its size allows,
        /// how many of the 20 bindings are within it, the draft's, the seal's and the check's verdicts, and the compute
        /// time of the validation and of the guaranteed segment's application.
        #[test]
        #[ignore = "a measurement: prints, asserts nothing; needs Preprod's parameters in PS_CLIENT_PREPROD_PARAMETERS"]
        fn the_time_to_dismiss_of_night_inputs_by_part_under_the_default_and_preprods_parameters() {
            use base_crypto::cost_model::CostDuration;

            /// `base` merged with an intent at `segment`, valid 30 minutes from the fixture's time, whose guaranteed
            /// offer spends `nights` of `owner` and pays each back to it, registered for the wallet's Dust address with
            /// `allowance` (dated `declared`) when one is given, else with no Dust actions; signed by `owner`;
            /// mock-proved, unbound.
            fn spending(
                f: &Fixture,
                base: &[u8],
                segment: u16,
                owner: &SigningKey,
                nights: &[UtxoSpend],
                allowance: Option<u128>,
                declared: u64,
            ) -> Vec<u8> {
                let mut inputs = nights.to_vec();
                inputs.sort();
                let mut outputs: Vec<UtxoOutput> = inputs
                    .iter()
                    .map(|n| UtxoOutput {
                        value: n.value,
                        owner: Utxo::from(n.clone()).owner,
                        type_: NIGHT,
                    })
                    .collect();
                outputs.sort();
                let dust_address = DustPublicKey::from(f.keys.dust().unwrap().clone());
                let key = SignatureVerifyingKey::Schnorr(owner.verifying_key());
                let actions = |signature: Option<Signature>| {
                    allowance.map(|allowance| {
                        Sp::new(DustActions {
                            spends: vec![].into(),
                            registrations: vec![DustRegistration {
                                night_key: key.clone(),
                                dust_address: Some(Sp::new(dust_address.clone())),
                                allow_fee_payment: allowance,
                                signature: signature.map(Sp::new),
                            }]
                            .into(),
                            ctime: Timestamp::from_secs(declared),
                        })
                    })
                };
                let offer = |signatures: Vec<Signature>| {
                    Some(Sp::new(UnshieldedOffer::<Signature, InMemoryDB> {
                        inputs: inputs.clone().into(),
                        outputs: outputs.clone().into(),
                        signatures: signatures.into(),
                    }))
                };
                let mut intent = Intent::<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>::new(
                    &mut rand::rngs::OsRng,
                    None,
                    None,
                    vec![],
                    vec![],
                    vec![],
                    None,
                    Timestamp::from_secs(f.now + INTENT_TTL_SECONDS),
                );
                intent.guaranteed_unshielded_offer = offer(vec![]);
                intent.dust_actions = actions(None);
                let data = intent.erase_proofs().erase_signatures().data_to_sign(segment);
                let signature = Signature::Schnorr(owner.sign(&mut rand::rngs::OsRng, &data));
                intent.guaranteed_unshielded_offer = offer(vec![signature.clone(); inputs.len()]);
                intent.dust_actions = actions(Some(signature));
                let part = UnprovenTransaction::new(
                    f.network.as_str(),
                    [(segment, intent)].into_iter().collect(),
                    None,
                    storage::storage::HashMap::new(),
                );
                bytes_of(
                    &read_unbound(base, &f.network)
                        .unwrap()
                        .merge(&mock_proved(&part))
                        .unwrap(),
                )
            }

            fn ms(time: CostDuration) -> String {
                format!("{:.3} ms", time.into_picoseconds() as f64 / 1e9)
            }

            fn span<T: Ord + Copy>(values: &std::collections::BTreeSet<T>, show: impl Fn(T) -> String) -> String {
                let (low, high) = (*values.first().unwrap(), *values.last().unwrap());
                if low == high {
                    show(low)
                } else {
                    format!("{}–{}", show(low), show(high))
                }
            }

            /// 20 bindings of `merged` under `params`: bytes, time to dismiss, allowed, how many are within, and the
            /// compute time of the first one's validation and guaranteed application.
            fn figures(merged: &Unbound, params: &LedgerParameters) -> String {
                let mut sizes = std::collections::BTreeSet::<usize>::new();
                let mut times = std::collections::BTreeSet::<CostDuration>::new();
                let mut allowed = std::collections::BTreeSet::<CostDuration>::new();
                let mut within = 0;
                let mut parts = String::new();
                for draw in 0..20 {
                    let bound: Bound = merged.seal(rand::rngs::OsRng);
                    let size = Serializable::serialized_size(&bound);
                    let time = bound.time_to_dismiss(params).unwrap();
                    let allows = std::cmp::max(
                        params.limits.time_to_dismiss_per_byte * size as u64,
                        params.limits.min_time_to_dismiss,
                    );
                    within += usize::from(time <= allows);
                    sizes.insert(size);
                    times.insert(time);
                    allowed.insert(allows);
                    if draw == 0 {
                        let validation = bound.validation_cost(&params.cost_model);
                        let (guaranteed, _) = bound.application_cost(params).unwrap();
                        parts = format!(
                            "validation {} compute; guaranteed application {} compute, {} read",
                            ms(validation.compute_time),
                            ms(guaranteed.compute_time),
                            ms(guaranteed.read_time)
                        );
                    }
                }
                format!(
                    "bytes {} | time to dismiss {} | allowed {} | within {within}/20 | {parts}",
                    span(&sizes, |s| s.to_string()),
                    span(&times, ms),
                    span(&allowed, ms)
                )
            }

            let f = fixture();
            let file = std::env::var("PS_CLIENT_PREPROD_PARAMETERS")
                .expect("PS_CLIENT_PREPROD_PARAMETERS names the parameters route's JSON");
            let route: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
            let preprod_bytes = hex::decode(route["parameters"].as_str().unwrap().trim_start_matches("0x")).unwrap();
            let preprod: LedgerParameters = tagged_deserialize(&mut preprod_bytes.as_slice()).unwrap();
            let defaults = ledger::structure::INITIAL_PARAMETERS;
            let mut default_bytes = Vec::new();
            tagged_serialize(&defaults, &mut default_bytes).unwrap();
            let same = |a: &dyn std::fmt::Debug, b: &dyn std::fmt::Debug| format!("{a:?}") == format!("{b:?}");
            eprintln!(
                "MEASURE Preprod's parameters (route height {}): the same as the default's: whole {}, cost model {}, \
                 limits {}, Dust {}, fee prices {}",
                route["height"],
                preprod_bytes == default_bytes,
                same(&preprod.cost_model, &defaults.cost_model),
                same(&preprod.limits, &defaults.limits),
                same(&preprod.dust, &defaults.dust),
                same(&preprod.fee_prices, &defaults.fee_prices),
            );
            for (name, p) in [("default", &defaults), ("Preprod", &preprod)] {
                let m = &p.cost_model;
                let r = &m.runtime_cost_model;
                eprintln!(
                    "MEASURE {name} cost model: baseline {:?}, validation factor {:?}, guaranteed factor {:?}, \
                     transient hash {:?}, signature verify {:?}, synchronous 4k read {:?}, batched 4k read {:?}; \
                     limits: {:?} a byte, at least {:?}; Dust {:?}; fee prices {:?}",
                    m.baseline_cost,
                    m.validation_factor,
                    m.guaranteed_factor,
                    r.transient_hash,
                    r.signature_verify_constant,
                    r.read_time_synchronous_4k,
                    r.read_time_batched_4k,
                    p.limits.time_to_dismiss_per_byte,
                    p.limits.min_time_to_dismiss,
                    p.dust,
                    p.fee_prices,
                );
            }

            let circuits: Value = serde_json::from_str(include_str!("../tests/circuits/reference.json")).unwrap();
            let call = hex::decode(circuits["unbalanced"][1].as_str().unwrap()).unwrap();
            let deploy = example_deploy();
            let segment_of = |base: &[u8]| match read_unbound(base, &f.network).unwrap() {
                Transaction::Standard(standard) => free_segment(&standard).unwrap(),
                _ => panic!("a standard transaction"),
            };
            let (own, _) = f.keys.night().unwrap();
            let declared = f.large.block_time;
            let value = 1_000 * ledger::structure::STARS_PER_NIGHT;

            let unshielded: Value = serde_json::from_str(include_str!("../tests/unshielded/reference.json")).unwrap();
            let unshielded_keys = WalletKeys::from_secret(unshielded["secret"].as_str().unwrap().into()).unwrap();
            let case = &unshielded["cases"][3];
            let asked = crate::check::transfer_request(case).unwrap();
            let spend = crate::check::unshielded_spend(&unshielded, &asked.token_type).unwrap();
            let unshielded_dust = crate::check::case_dust_fees(&unshielded, case).unwrap();
            let unshielded_network = unshielded["network"].as_str().unwrap().to_string();
            let unshielded_now = unshielded["now"].as_u64().unwrap();
            let mut values: Vec<u128> = spend.outputs.iter().map(|o| o.value.parse().unwrap()).collect();
            values.sort();
            values.reverse();

            for (name, params, bytes) in [
                ("default", &defaults, &default_bytes),
                ("Preprod", &preprod, &preprod_bytes),
            ] {
                for (base_name, base) in [("deploy", &deploy), ("call", &call)] {
                    let segment = segment_of(base);
                    for (registration, counts) in [
                        ("with an allowance", &[0u8, 1, 2, 3][..]),
                        ("allowance 0", &[2, 3][..]),
                        ("not registered", &[2, 3][..]),
                    ] {
                        for &n in counts {
                            let nights: Vec<UtxoSpend> = (0..n).map(|i| night_of(own, value, 0x11 + i)).collect();
                            let rows: Vec<NightOutput> = nights
                                .iter()
                                .map(|night| row_of_night(night, (declared - 10) * 1000 + 500, Some(false)))
                                .collect();
                            let allowance = match registration {
                                "with an allowance" => Some(u128::from(n) * generated(params, value, 10)),
                                "allowance 0" => Some(0),
                                _ => None,
                            };
                            let dapp = if n == 0 {
                                base.clone()
                            } else {
                                spending(&f, base, segment, own, &nights, allowance, declared)
                            };
                            let label = format!("{name} | {base_name} | {n} input(s) {registration}");
                            let draft = |ledger_parameters: Vec<u8>| {
                                draft_dapp_fee(
                                    f.keys.clone(),
                                    dapp.clone(),
                                    f.network.clone(),
                                    vec![f.large.clone()],
                                    rows.clone(),
                                    ledger_parameters,
                                    f.now,
                                )
                            };
                            eprintln!(
                                "MEASURE {label} | the draft (Decision 13): {}",
                                draft(bytes.clone()).map_or_else(|e| format!("refused: {e}"), |_| "drafts".to_string())
                            );
                            // Drafted with a second to dismiss, so that the figures and the seal below are reached.
                            let made = match draft(with_a_second_to_dismiss(bytes)) {
                                Ok(made) => made,
                                Err(e) => {
                                    eprintln!("MEASURE {label} | draft refused: {e}");
                                    continue;
                                }
                            };
                            let mocked = bytes_of(&mock_proved(
                                &tagged_deserialize(&mut made.balancing.as_slice()).unwrap(),
                            ));
                            let fee: Unbound = tagged_deserialize(&mut mocked.as_slice()).unwrap();
                            let merged = read_unbound(&dapp, &f.network).unwrap().merge(&fee).unwrap();
                            let shown = figures(&merged, params);
                            let sealed = seal_dapp_balance(
                                dapp.clone(),
                                mocked.clone(),
                                made.review.fee.clone(),
                                f.network.clone(),
                                bytes.clone(),
                            )
                            .map(|_| ())
                            .map_err(|e| e.to_string());
                            let bound: Bound = merged.seal(rand::rngs::OsRng);
                            let mut whole = Vec::new();
                            tagged_serialize(&bound, &mut whole).unwrap();
                            let checked = check_dapp_balance(
                                f.keys.clone(),
                                whole,
                                rows.clone(),
                                f.network.clone(),
                                bytes.clone(),
                                f.now,
                            )
                            .map_err(|e| e.to_string());
                            eprintln!(
                                "MEASURE {label} | {shown} | fee {} specks | seal {sealed:?} | check {checked:?}",
                                made.review.fee
                            );
                        }
                    }
                }
                for k in [1usize, 2, 3, 4, 5] {
                    let request = crate::transfer::TransferRequest {
                        amount: (values[..k].iter().sum::<u128>() - 1).to_string(),
                        ..asked.clone()
                    };
                    let label = format!("{name} | NIGHT transfer | {k} input(s), change back");
                    let draft = match crate::unshielded::draft_unshielded_transfer_with(
                        &unshielded_keys,
                        &spend,
                        &unshielded_dust,
                        &unshielded_network,
                        &request,
                        bytes,
                        unshielded_now,
                        &mut rand::rngs::OsRng,
                    ) {
                        Ok(draft) => draft,
                        Err(e) => {
                            eprintln!("MEASURE {label} | not drafted: {e}");
                            continue;
                        }
                    };
                    assert_eq!(draft.review.outputs.len(), k);
                    assert!(draft.review.change.is_some());
                    let library = crate::unshielded::draft_unshielded_transfer(
                        unshielded_keys.clone(),
                        spend.clone(),
                        unshielded_dust.clone(),
                        unshielded_network.clone(),
                        request.clone(),
                        bytes.clone(),
                        unshielded_now,
                    )
                    .map(|_| ())
                    .map_err(|e| e.to_string());
                    let unproved: UnprovenTransaction = tagged_deserialize(&mut draft.transaction.as_slice()).unwrap();
                    let merged = mock_proved(&unproved);
                    eprintln!(
                        "MEASURE {label} | {} | fee {} specks | the library's draft {library:?}",
                        figures(&merged, params),
                        draft.review.fee
                    );
                }
            }
        }

        /// Measured, not asserted: finalized Preprod transactions, read from the JSON file `PS_CLIENT_PREPROD_TRANSACTIONS`
        /// names (each one's bytes as its block holds them, and the parameters the core's route gives after the block
        /// before it), under those parameters. Prints for each: its bytes, its time to dismiss, what its size allows,
        /// `fees(params, true)`, the compute time of its validation and of its guaranteed application, and what each
        /// intent holds (the unshielded inputs, outputs and signatures of its guaranteed and fallible offers, NIGHT
        /// among them; its Dust spends; its registrations, each with the NIGHT inputs of its key in the guaranteed offer;
        /// its contract actions).
        #[test]
        #[ignore = "a measurement: prints, asserts nothing; needs finalized transactions in PS_CLIENT_PREPROD_TRANSACTIONS"]
        fn the_time_to_dismiss_of_finalized_preprod_transactions() {
            let ms =
                |time: base_crypto::cost_model::CostDuration| format!("{:.3} ms", time.into_picoseconds() as f64 / 1e9);
            let file = std::env::var("PS_CLIENT_PREPROD_TRANSACTIONS")
                .expect("PS_CLIENT_PREPROD_TRANSACTIONS names the transactions' JSON");
            let rows: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
            for row in rows.as_array().unwrap() {
                let bytes = hex::decode(row["hex"].as_str().unwrap()).unwrap();
                let params: LedgerParameters =
                    tagged_deserialize(&mut hex::decode(row["parameters"].as_str().unwrap()).unwrap().as_slice())
                        .unwrap();
                let tx: Bound = tagged_deserialize(&mut bytes.as_slice()).unwrap();
                let size = Serializable::serialized_size(&tx);
                let time = tx.time_to_dismiss(&params).unwrap();
                let allowed = std::cmp::max(
                    params.limits.time_to_dismiss_per_byte * size as u64,
                    params.limits.min_time_to_dismiss,
                );
                let fees = tx.fees(&params, true).map_err(|e| format!("{e:?}"));
                let validation = tx.validation_cost(&params.cost_model);
                let (guaranteed, _) = tx.application_cost(&params).unwrap();
                let offer = |o: &UnshieldedOffer<Signature, InMemoryDB>| {
                    format!(
                        "{} in ({} NIGHT), {} out ({} NIGHT), {} signatures",
                        o.inputs.len(),
                        o.inputs.iter_deref().filter(|i| i.type_ == NIGHT).count(),
                        o.outputs.len(),
                        o.outputs.iter_deref().filter(|x| x.type_ == NIGHT).count(),
                        o.signatures.len()
                    )
                };
                let mut held = Vec::new();
                if let Transaction::Standard(standard) = &tx {
                    held.push(format!(
                        "zswap: guaranteed {}, fallible {}",
                        standard.guaranteed_coins.is_some(),
                        standard.fallible_coins.iter().count()
                    ));
                    let mut intents: Vec<(u16, _)> = standard
                        .intents
                        .iter()
                        .map(|entry| (*entry.0, entry.1.clone()))
                        .collect();
                    intents.sort_by_key(|(segment, _)| *segment);
                    for (segment, intent) in intents {
                        let registrations: Vec<String> = intent
                            .dust_actions
                            .iter()
                            .flat_map(|actions| actions.registrations.iter_deref().cloned().collect::<Vec<_>>())
                            .map(|r| {
                                let night = intent
                                    .guaranteed_unshielded_offer
                                    .iter()
                                    .flat_map(|o| o.inputs.iter_deref().cloned().collect::<Vec<_>>())
                                    .filter(|i| i.owner == r.night_key && i.type_ == NIGHT)
                                    .count();
                                format!(
                                    "registration (Dust address {}, allowance {}, {night} NIGHT inputs of its key)",
                                    r.dust_address.is_some(),
                                    r.allow_fee_payment
                                )
                            })
                            .collect();
                        let actions: Vec<&str> = intent
                            .actions
                            .iter_deref()
                            .map(|a| match a {
                                ContractAction::Call(_) => "call",
                                ContractAction::Deploy(_) => "deploy",
                                ContractAction::Maintain(_) => "maintain",
                            })
                            .collect();
                        held.push(format!(
                            "segment {segment}: guaranteed offer {:?}; fallible offer {:?}; {} Dust spends; {:?}; \
                             actions {actions:?}",
                            intent.guaranteed_unshielded_offer.as_ref().map(|o| offer(o)),
                            intent.fallible_unshielded_offer.as_ref().map(|o| offer(o)),
                            intent.dust_actions.as_ref().map_or(0, |a| a.spends.len()),
                            registrations
                        ));
                    }
                }
                eprintln!(
                    "MEASURE {} tx {} {} | bytes {size} | time to dismiss {} | allowed {} | fees(params, true) {fees:?} \
                     | validation {} compute; guaranteed application {} compute, {} read | {}",
                    row["height"],
                    row["txIndex"],
                    row["hash"].as_str().unwrap(),
                    ms(time),
                    ms(allowed),
                    ms(validation.compute_time),
                    ms(guaranteed.compute_time),
                    ms(guaranteed.read_time),
                    held.join(" / ")
                );
            }
        }
    }
}
