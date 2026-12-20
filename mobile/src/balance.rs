//! Paying the fee of a dApp's transaction, as the web wallet's `src/send/balance.ts` (`umbra-web-client`, on spec
//! 00098): a contract deploy or call that the dApp built and proved, unbound, whose fee the wallet pays before it binds
//! the whole and hands it back unsubmitted. The ledger crate is called where the web wallet calls its package.
//!
//! 1. **Read** (`read_dapp_transaction`): the bytes as a proved, unbound ledger 9 transaction of the wallet's network,
//!    in standard form; its deploys and calls (and maintenance updates), in segment order; each segment's imbalances
//!    without fees, Dust's left out; the lowest segment from 1 it leaves free, fallible offers counted.
//! 2. **Draft** (`draft_dapp_fee`): refused for a maintenance update, a token owed or left over in any segment (only
//!    the Dust fee is paid), a wallet with no Dust key, no Dust coin free to pay, Dust paths too old; then one Dust
//!    spend in an intent of its own at the free segment, its fee raised in up to six rounds until it covers the fee
//!    with a 5-block margin of the finished whole, priced before the wallet proves: the dApp's part bound (the longest
//!    of 8 bindings), the wallet's part mock-proved and bound, merged.
//! 3. **Prove** the fee intent with the wallet's own circuits, unsealed (`prove_unsealed` in `prove.rs`).
//! 4. **Seal** (`seal_dapp_balance`): the proved fee intent merged with the dApp's transaction and bound, drawn again
//!    (up to 8 times) while the fee does not cover the bound whole with margin.
//! 5. **Check** (`check_dapp_balance`): well formed as the wallet's own transfers (`check_well_formed`), with the
//!    contracts' proofs not verified, as the web wallet checks a balanced transaction.
//!
//! Each refusal carries the DApp Connector's error code (`BalanceError`): `InvalidRequest` for what the dApp sent,
//! `InsufficientFunds` when no Dust coin can pay, `InternalError` for the rest, as the web wallet's `BalanceRefusal`.
//!
//! **The fee intent's unproved transaction is a secret**: its Dust spend's proof input holds the Dust secret key. Its
//! bytes go to the prover and nowhere else.

use crate::transfer::{
    DUST_TIME_IN_HAND_SECONDS, DustFee, FEE_BLOCKS_MARGIN, FeeIntentError, INTENT_TTL_SECONDS, dust_fee_intent,
    dust_local_state, fee_chain, wallet_check_strictness,
};
use crate::{PsError, WalletKeys, failed, to_hex};
use base_crypto::time::Timestamp;
use coin_structure::coin::TokenType;
use ledger::structure::{
    ContractAction, LedgerParameters, LedgerState, ProofMarker, Signature, StandardTransaction, Transaction,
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

/// What the approval of a balance shows, all public.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct DappFeeReview {
    /// Specks, decimal.
    pub fee: String,
    pub fee_rounds: u32,
    /// The segment of the fee's intent.
    pub segment: u16,
    /// The Dust chain that pays, by its generation index.
    pub fee_chain: u64,
    /// The Dust sync's height and block time (seconds since 1970) the spend is dated at.
    pub dust_height: u64,
    pub dust_time: u64,
    /// Until when the chain takes the Dust spend (its declared time plus the grace period), seconds since 1970.
    pub good_until: u64,
    /// The fee intent's time to live, seconds since 1970.
    pub ttl: u64,
    pub deploys: Vec<String>,
    pub calls: Vec<ContractCallSummary>,
}

/// A drafted balance: the fee intent's unproved transaction (a secret, for the prover only) and its review.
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

/// `draftBalance`: reads, checks and prices a dApp's transaction, refused for every reason it cannot be balanced, in
/// the web wallet's order. `dust` is the Dust coin that pays (the most valuable chain free to pay, as the Send
/// sheet's), none when no chain is free; `ledger_parameters` the parameters in force (serialized); `now` seconds since
/// 1970. The fee intent is dated at the Dust sync's block time and valid for 30 minutes from `now`.
#[uniffi::export]
pub fn draft_dapp_fee(
    keys: Arc<WalletKeys>,
    transaction: Vec<u8>,
    network_id: String,
    dust: Option<DustFee>,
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
    if keys.dust().is_err() {
        return Err(refused(
            "InternalError",
            "the wallet was opened from a Zswap seed: it has no Dust key to pay a fee",
        ));
    }
    let Some(dust) = dust else {
        return Err(refused(
            "InsufficientFunds",
            "no Dust coin of this wallet can pay a fee now: each is waiting for a sync to read its paths, or pays a \
             transaction already handed out",
        ));
    };
    let good_until = dust
        .block_time
        .saturating_add(dust.parameters.dust_grace_period_seconds);
    if now.saturating_add(DUST_TIME_IN_HAND_SECONDS) > good_until {
        return Err(refused(
            "InternalError",
            format!(
                "the Dust paths are of {}, too old for the chain to take a spend dated then: sync again",
                iso(dust.block_time)
            ),
        ));
    }
    let segment = free_segment(standard).ok_or_else(|| {
        refused(
            "InvalidRequest",
            "the transaction uses every segment: no intent can be added to pay its fee",
        )
    })?;
    let bound = longest_binding(&dapp)?;
    let from = fee_chain(&keys, &dust).map_err(internal)?;
    let local = dust_local_state(&keys, &dust).map_err(internal)?;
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
        &local,
        &from,
        ttl,
        segment,
        price,
        &mut rand::rngs::OsRng,
    )
    .map_err(|e| match e {
        FeeIntentError::DustTooLow(reason) => refused(
            "InsufficientFunds",
            format!("no Dust coin of this wallet holds the fee: {reason}"),
        ),
        FeeIntentError::Failed(e) => internal(e),
    })?;
    let mut balancing = Vec::new();
    tagged_serialize(&paid.balancing, &mut balancing)
        .map_err(|_| refused("InternalError", "the fee's intent could not be serialized"))?;
    Ok(DappFeeDraft {
        balancing,
        review: DappFeeReview {
            fee: paid.fee.to_string(),
            fee_rounds: paid.rounds,
            segment,
            fee_chain: dust.generation_index,
            dust_height: dust.height,
            dust_time: dust.block_time,
            good_until,
            ttl,
            deploys,
            calls,
        },
    })
}

// ---- 4. Seal ----

/// `sealBalance` after the proof: the proved fee intent (`prove_unsealed`'s bytes) merged with the dApp's transaction
/// and bound, a binding drawn again (up to 8 times) while `fee` (specks, the draft's) does not cover the bound whole's
/// fee with margin under `ledger_parameters`.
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
    let proved: Unbound = tagged_deserialize(&mut &proved_fee[..])
        .map_err(|_| refused("InternalError", "the fee's intent is not a proved, unbound transaction"))?;
    let fee: u128 = fee
        .parse()
        .map_err(|_| refused("InternalError", "the fee is not a whole number of specks"))?;
    let merged = dapp
        .merge(&proved)
        .map_err(|e| refused("InternalError", format!("the fee's intent does not merge: {e:?}")))?;
    let mut needed = 0u128;
    for _ in 0..BINDING_DRAWS {
        let sealed: Bound = merged.seal(rand::rngs::OsRng);
        needed = sealed
            .fees_with_margin(&parameters, FEE_BLOCKS_MARGIN)
            .map_err(|e| refused("InternalError", format!("the fee cannot be computed: {e:?}")))?;
        if fee >= needed {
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
    Err(refused(
        "InternalError",
        format!("the fee paid, {fee} specks, is below the finished transaction's {needed}"),
    ))
}

// ---- 5. Check ----

/// The check of a balanced transaction: `check_well_formed` (a blank state of `network_id` holding
/// `ledger_parameters`, at `now`, balancing enforced, signatures and the Zswap proofs verified) with the contracts'
/// proofs not verified, as the web wallet's `checkWellFormed(…, { contractProofs: false })`.
#[uniffi::export]
pub fn check_dapp_balance(
    proved: Vec<u8>,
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
    let mut state = LedgerState::<InMemoryDB>::new(network_id);
    state.parameters = Sp::new(parameters);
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
}
