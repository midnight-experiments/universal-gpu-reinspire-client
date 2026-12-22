//! The Dust that pays a fee, chosen as midnight-wallet chooses it (spec 00105, F1): `midnightntwrk/midnight-wallet`
//! `c553042` (v2.1.101), `packages/dust-wallet/src/v2/Transacting.ts` (`computeBalancingRecipe`, `selectDustInputs`,
//! `selectForDeficit`, `selectWithLargestFirstRetry`, `distributeFeeAcrossInputs`, `dryRunFee`), `CoinsAndBalances.ts`
//! (`chooseCoin`) and `packages/capabilities/src/balancer/` (`getBalanceRecipe`, `CounterOffer`).
//!
//! - **The pool**: every chain the app gives, those worth 0 included, in ascending generation index, each valued at the
//!   declared time (the Dust sync's block time) with the ledger's `updated_value`. All are of one Dust sync: one
//!   height, block time, pair of roots and Dust parameters. Each is checked as one chain was: this wallet's and made
//!   before the declared time (`fee_chain`); its paths are checked to lead to the roots when the chain is first priced
//!   or spent (`dust_local_state`), as the web wallet builds a chain's local state only for the chains it takes, so a
//!   chain the choice does not reach cannot stop a draft.
//! - **The order**: the smallest coin worth more than 0 first; of equal values, the first in the pool.
//! - **The passes**: coins in that order until they cover the fee; then the fee is priced with a spend of each coin
//!   taken at its full value, and while it is more than the coins taken, more are taken, each now also covering the
//!   fee an input adds, measured on the passes before (the rise over the fee without Dust, shared over the inputs,
//!   rounded up).
//! - **The retry**: when the pool runs out, the choice runs once more, largest first. A decline is reported, not
//!   retried: the order declines when only coins worth 0 are left.
//! - **The split**: the coins taken first pay their whole value and the last one the rest.
//! - **The Dust carried** (Decision 6): the Dust a dApp's transaction already carries (its Dust spends and its
//!   registrations' allowances, midnight-wallet's `existingDust`) counts toward the fee on every pass: the coins cover
//!   the fee less it, and their shares add up to the fee less it. A transfer carries none.
//! - **Covered**: when the Dust carried covers the fee without Dust, no coin is taken, no pass runs and no intent is
//!   added, as midnight-wallet's empty balancing transaction. So too a fee of 0 (ledger parameters whose prices are 0)
//!   with nothing carried.
//!
//! Each chain taken is spent from its own one-coin local state, and the spends go, in the order taken, in one set of
//! Dust actions dated at the declared time, in an intent of its own. The ledger checks each spend of a set on its own,
//! against the roots in force at the set's declared time.

use crate::transfer::{DustFee, UnprovenTransaction, dust_local_state, fee_chain};
use crate::{PsError, WalletKeys, failed};
use base_crypto::time::Timestamp;
use ledger::dust::{DustActions, DustLocalState, DustNullifier, QualifiedDustOutput};
use ledger::structure::{Intent, ProofPreimageMarker, Signature};
use rand::{CryptoRng, Rng};
use std::cell::OnceCell;
use std::collections::HashSet;
use storage::arena::Sp;
use storage::db::InMemoryDB;
use transient_crypto::commitment::PedersenRandomness;

/// What a Dust chain pays of a fee: the chain, by its generation index, and its share in specks (a decimal string).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FeeShare {
    pub chain: u64,
    pub pays: String,
}

/// A chain of the pool: what the app gave, its last coin, its value at the declared time and its one-coin local
/// state, built when the chain is first priced or spent.
pub(crate) struct PoolChain<'a> {
    pub(crate) dust: &'a DustFee,
    coin: QualifiedDustOutput,
    pub(crate) value: u128,
    local: OnceCell<DustLocalState<InMemoryDB>>,
}

impl PoolChain<'_> {
    /// The chain's one-coin local state (`dust_local_state`), built once.
    fn local(&self, keys: &WalletKeys) -> Result<&DustLocalState<InMemoryDB>, PsError> {
        if let Some(local) = self.local.get() {
            return Ok(local);
        }
        let built = dust_local_state(keys, self.dust)?;
        Ok(self.local.get_or_init(|| built))
    }
}

/// The chains that can pay, checked to be of one Dust sync, in ascending generation index.
pub(crate) struct FeePool<'a> {
    pub(crate) chains: Vec<PoolChain<'a>>,
    /// The height both paths of every chain lead to, and its block time (seconds since 1970): the declared time.
    pub(crate) height: u64,
    pub(crate) block_time: u64,
    /// Until when the chain takes a spend dated then: the declared time plus the grace period.
    pub(crate) good_until: u64,
}

impl FeePool<'_> {
    /// The chains given, as the pool: all of one Dust sync, no chain twice and no coin under two chains. Empty when
    /// `dust` is (a dApp's transaction can carry the Dust its fee takes), its height and times then 0; the transfers
    /// refuse an empty list before.
    pub(crate) fn of<'a>(keys: &WalletKeys, dust: &'a [DustFee]) -> Result<FeePool<'a>, PsError> {
        let Some(first) = dust.first() else {
            return Ok(FeePool {
                chains: Vec::new(),
                height: 0,
                block_time: 0,
                good_until: 0,
            });
        };
        if dust.iter().any(|d| {
            d.height != first.height
                || d.block_time != first.block_time
                || d.commitment_root != first.commitment_root
                || d.generation_root != first.generation_root
                || d.parameters != first.parameters
        }) {
            return Err(failed(
                "the Dust chains given are not of one Dust sync: their heights, block times, roots or Dust parameters \
                 differ",
            ));
        }
        let mut seen = HashSet::new();
        if dust.iter().any(|d| !seen.insert(d.generation_index)) {
            return Err(failed("a Dust chain is given twice"));
        }
        let mut sorted: Vec<&DustFee> = dust.iter().collect();
        sorted.sort_by_key(|d| d.generation_index);
        let chains = sorted
            .into_iter()
            .map(|d| {
                let from = fee_chain(keys, d)?;
                Ok(PoolChain {
                    dust: d,
                    coin: from.coin,
                    value: from.value,
                    local: OnceCell::new(),
                })
            })
            .collect::<Result<Vec<_>, PsError>>()?;
        // One coin given under two chains: its two spends would publish one nullifier.
        if chains
            .iter()
            .enumerate()
            .any(|(i, a)| chains[i + 1..].iter().any(|b| b.coin.nonce == a.coin.nonce))
        {
            return Err(failed("a Dust coin is given twice, under two chains"));
        }
        Ok(FeePool {
            chains,
            height: first.height,
            block_time: first.block_time,
            good_until: first.block_time.saturating_add(first.parameters.dust_grace_period_seconds),
        })
    }

    /// Drops the chains whose coin a spend in `spent` already takes (a dApp's transaction can spend this wallet's
    /// Dust): a second spend of the coin would publish its nullifier twice.
    pub(crate) fn without_spent(mut self, keys: &WalletKeys, spent: &[DustNullifier]) -> Result<Self, PsError> {
        if spent.is_empty() {
            return Ok(self);
        }
        let key = keys.dust()?;
        self.chains.retain(|chain| !spent.contains(&chain.coin.nullifier(key)));
        Ok(self)
    }
}

// ---- The choice, on values alone ----

/// Which order a choice took: the default, or the retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Order {
    SmallestFirst,
    LargestFirst,
}

/// A choice made: the fee, the coins taken (by their place in the pool) in the order taken with what each pays, the
/// passes it took and the order that made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Choice {
    pub(crate) fee: u128,
    pub(crate) taken: Vec<(usize, u128)>,
    pub(crate) passes: u32,
    pub(crate) order: Order,
}

/// Why no choice was made: the pool ran out in both orders, or only coins worth 0 were left (a decline, not retried);
/// with the fee being covered at that point. Or the pricing failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChoiceError<E> {
    Exhausted { fee: u128 },
    Declined { fee: u128, left: usize },
    Price(E),
}

/// `computeBalancingRecipe`'s selection over coins worth `values` (the pool, in its order) for a transaction whose fee
/// without Dust is `base_fee` and which carries `existing` Dust of its own (`existingDust`; 0 for a transfer):
/// `selectWithLargestFirstRetry` over `selectDustInputs`. `fee_with(inputs)` is the fee with a spend of each coin of
/// `inputs` (places in the pool, in the order taken) at its full value (`dryRunFee`). When `existing` covers
/// `base_fee`, no coin is taken and `fee_with` is not called.
pub(crate) fn choose<E>(
    values: &[u128],
    base_fee: u128,
    existing: u128,
    mut fee_with: impl FnMut(&[usize]) -> Result<u128, E>,
) -> Result<Choice, ChoiceError<E>> {
    match select(values, base_fee, existing, &mut fee_with, Order::SmallestFirst) {
        Err(ChoiceError::Exhausted { .. }) => select(values, base_fee, existing, &mut fee_with, Order::LargestFirst),
        other => other,
    }
}

/// `selectDustInputs`: passes until the coins taken and the Dust carried cover the fee the coins bring, then
/// `distributeFeeAcrossInputs` of the fee less the Dust carried.
fn select<E>(
    values: &[u128],
    base_fee: u128,
    existing: u128,
    fee_with: &mut impl FnMut(&[usize]) -> Result<u128, E>,
    order: Order,
) -> Result<Choice, ChoiceError<E>> {
    let mut remaining: Vec<usize> = (0..values.len()).collect();
    let mut inputs: Vec<usize> = Vec::new();
    let mut fee = base_fee;
    let mut passes = 0u32;
    loop {
        let covered = inputs.iter().fold(0u128, |sum, &i| sum.saturating_add(values[i]));
        // The deficit, `fee − existingDust − covered`, at 0 or below.
        if covered.saturating_add(existing) >= fee {
            let mut rest = fee.saturating_sub(existing);
            let taken = inputs
                .iter()
                .map(|&i| {
                    let pays = rest.min(values[i]);
                    rest -= pays;
                    (i, pays)
                })
                .collect();
            return Ok(Choice {
                fee,
                taken,
                passes,
                order,
            });
        }
        let overhead = marginal_fee_per_input(fee.saturating_sub(base_fee), inputs.len());
        let deficit = fee - existing - covered;
        let added = select_for_deficit(values, &remaining, deficit, overhead, order).map_err(|left| match left {
            None => ChoiceError::Exhausted { fee },
            Some(left) => ChoiceError::Declined { fee, left },
        })?;
        passes += 1;
        inputs.extend_from_slice(&added);
        fee = fee_with(&inputs).map_err(ChoiceError::Price)?;
        remaining.retain(|i| !added.contains(i));
    }
}

/// `marginalFeePerInput`: the rise of the fee over the fee without Dust, shared over the inputs taken, rounded up; 0
/// before the first pass.
fn marginal_fee_per_input(increase: u128, inputs: usize) -> u128 {
    if inputs == 0 || increase == 0 {
        0
    } else {
        increase.div_ceil(inputs as u128)
    }
}

/// `selectForDeficit`, the balancer on one token: coins from `remaining`, in `order`, until their value, less
/// `overhead` for each, covers `deficit`. The coins taken, in the order taken; or why not: `None` when no coin is left
/// (the pool ran out), `Some(left)` when the order declines the `left` coins left (all worth 0).
fn select_for_deficit(
    values: &[u128],
    remaining: &[usize],
    deficit: u128,
    overhead: u128,
    order: Order,
) -> Result<Vec<usize>, Option<usize>> {
    // The balancer's imbalance of the fee token, from −deficit; at 0 or above, it is balanced (a surplus goes to an
    // output). Values and fees are far below 2^126.
    let signed = |v: u128| i128::try_from(v).unwrap_or(i128::MAX);
    let mut imbalance = -signed(deficit);
    let mut coins = remaining.to_vec();
    let mut added = Vec::new();
    while imbalance < 0 {
        let Some(at) = pick(values, &coins, order) else {
            return Err(if coins.is_empty() { None } else { Some(coins.len()) });
        };
        let coin = coins.remove(at);
        added.push(coin);
        imbalance = imbalance
            .saturating_add(signed(values[coin]))
            .saturating_sub(signed(overhead));
    }
    Ok(added)
}

/// `chooseCoin` (smallest first) or `largestFirst`: the place in `coins` of the smallest (or largest) coin worth more
/// than 0, the first of equal ones; `None` when none is worth more than 0.
fn pick(values: &[u128], coins: &[usize], order: Order) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (at, &coin) in coins.iter().enumerate() {
        let value = values[coin];
        if value == 0 {
            continue;
        }
        let better = match best {
            None => true,
            Some(b) => match order {
                Order::SmallestFirst => value < values[coins[b]],
                Order::LargestFirst => value > values[coins[b]],
            },
        };
        if better {
            best = Some(at);
        }
    }
    best
}

// ---- The intent that pays ----

/// The unproved intent that pays a fee: the transaction holding it alone (none when no chain is taken: the Dust carried
/// covers the fee, or the fee is 0), the fee (specks), the passes the choice took, and what each chain taken pays, in
/// the order taken (together the fee less the Dust carried).
pub(crate) struct FeeIntent {
    pub(crate) balancing: Option<UnprovenTransaction>,
    pub(crate) fee: u128,
    pub(crate) rounds: u32,
    pub(crate) shares: Vec<FeeShare>,
}

/// Why a fee intent was not made: the chains that can pay do not cover the fee (the DApp Connector's
/// `InsufficientFunds`), or another failure.
pub(crate) enum FeeIntentError {
    DustTooLow(String),
    Failed(PsError),
}

/// The intent at `segment`, valid until `ttl`, whose Dust actions, dated at the pool's declared time, spend each chain
/// of `inputs` (places in the pool) for its fee, in that order. (Also the tests' Dust a dApp's transaction carries.)
#[allow(clippy::too_many_arguments)]
pub(crate) fn fee_intent<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    network_id: &str,
    pool: &FeePool,
    inputs: &[(usize, u128)],
    ttl: u64,
    segment: u16,
    rng: &mut R,
) -> Result<UnprovenTransaction, PsError> {
    let secret = keys.dust()?;
    let declared = Timestamp::from_secs(pool.block_time);
    let spends = inputs
        .iter()
        .map(|&(at, v_fee)| {
            let chain = &pool.chains[at];
            chain
                .local(keys)?
                .spend(secret, &chain.coin, v_fee, declared)
                .map(|(_, spend)| spend)
                .map_err(|e| match e {
                    ledger::dust::DustSpendError::NotEnoughDust { available, required } => failed(format!(
                        "the Dust coin of chain {} holds {available} specks at the declared time, less than its \
                         share {required}",
                        chain.dust.generation_index
                    )),
                    _ => failed(format!(
                        "the Dust coin of chain {} cannot be spent",
                        chain.dust.generation_index
                    )),
                })
        })
        .collect::<Result<Vec<_>, PsError>>()?;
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
        spends: spends.into(),
        registrations: vec![].into(),
        ctime: declared,
    }));
    Ok(UnprovenTransaction::new(
        network_id,
        [(segment, intent)].into_iter().collect(),
        None,
        storage::storage::HashMap::new(),
    ))
}

/// `computeBalancingRecipe` and `balanceTransactions`: the chains of `pool` that pay the fee of the whole the intent
/// joins, chosen as midnight-wallet chooses them, and the intent at `segment`, valid until `ttl`, that pays it.
/// `base_fee` is the whole's fee without the intent, and `existing` the Dust the whole already carries (0 for a
/// transfer); `price(balancing)` the whole's fee with `balancing` in it, each spend of a pricing at its coin's full
/// value (`dryRunFee`). The final spends carry the shares.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dust_fee_intent<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    network_id: &str,
    pool: &FeePool,
    ttl: u64,
    segment: u16,
    base_fee: u128,
    existing: u128,
    mut price: impl FnMut(&UnprovenTransaction) -> Result<u128, PsError>,
    rng: &mut R,
) -> Result<FeeIntent, FeeIntentError> {
    let values: Vec<u128> = pool.chains.iter().map(|c| c.value).collect();
    let choice = choose(&values, base_fee, existing, |inputs| {
        let at_full: Vec<(usize, u128)> = inputs.iter().map(|&at| (at, values[at])).collect();
        price(&fee_intent(keys, network_id, pool, &at_full, ttl, segment, rng)?)
    });
    let total = || values.iter().fold(0u128, |sum, v| sum.saturating_add(*v));
    let carried = if existing > 0 {
        format!(", {existing} specks of it carried by the transaction,")
    } else {
        String::new()
    };
    let choice = match choice {
        Ok(choice) => choice,
        Err(ChoiceError::Price(e)) => return Err(FeeIntentError::Failed(e)),
        Err(ChoiceError::Exhausted { fee }) => {
            return Err(FeeIntentError::DustTooLow(format!(
                "the Dust chains that can pay now do not cover the fee: {} chain(s) worth {} specks at the declared \
                 time, against a fee of at least {fee} specks{carried} before what their spends add",
                values.len(),
                total()
            )));
        }
        Err(ChoiceError::Declined { fee, left }) => {
            return Err(FeeIntentError::DustTooLow(format!(
                "the Dust chains that can pay now do not cover the fee of at least {fee} specks{carried} with what \
                 their spends add: the {left} chain(s) left are worth 0 at the declared time"
            )));
        }
    };
    let balancing = if choice.taken.is_empty() {
        None
    } else {
        Some(fee_intent(keys, network_id, pool, &choice.taken, ttl, segment, rng).map_err(FeeIntentError::Failed)?)
    };
    Ok(FeeIntent {
        balancing,
        fee: choice.fee,
        rounds: choice.passes,
        shares: choice
            .taken
            .iter()
            .map(|&(at, pays)| FeeShare {
                chain: pool.chains[at].dust.generation_index,
                pays: pays.to_string(),
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// Every case of a shared case table (made by `tests/fee/reference.mjs` from midnight-wallet's code ported line for
    /// line onto abstract coins; the web wallet tests its own choice against the same tables): each case's pool, in
    /// ascending index, chosen with the price `base + intent + perSpend × inputs`, the fee without Dust `base` and the
    /// Dust the transaction carries `existing` (0 when the case gives none), gives the case's order, fee, passes and
    /// shares (together the fee less `existing`), or its refusal. The number of cases.
    fn every_case_of(table: &str) -> usize {
        let table: Value = serde_json::from_str(table).unwrap();
        let number = |v: &Value| v.as_str().unwrap().parse::<u128>().unwrap();
        let cases = table["cases"].as_array().unwrap();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let mut coins: Vec<(String, u64, u128)> = case["coins"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    (
                        c["id"].as_str().unwrap().to_string(),
                        c["index"].as_u64().unwrap(),
                        number(&c["value"]),
                    )
                })
                .collect();
            coins.sort_by_key(|c| c.1);
            let values: Vec<u128> = coins.iter().map(|c| c.2).collect();
            let (base, intent, per_spend) = (
                number(&case["price"]["base"]),
                number(&case["price"]["intent"]),
                number(&case["price"]["perSpend"]),
            );
            let existing = case["price"].get("existing").map_or(0, number);
            let made = choose(&values, base, existing, |inputs| {
                Ok::<u128, ()>(base + intent + per_spend * inputs.len() as u128)
            });
            let expected = &case["expected"];
            match made {
                Ok(choice) => {
                    assert_eq!(expected["ok"], true, "{name}: chose {choice:?}");
                    let order = match choice.order {
                        Order::SmallestFirst => "smallest-first",
                        Order::LargestFirst => "largest-first",
                    };
                    assert_eq!(order, expected["order"], "{name}");
                    assert_eq!(choice.fee, number(&expected["fee"]), "{name}");
                    assert_eq!(u64::from(choice.passes), expected["passes"].as_u64().unwrap(), "{name}");
                    let taken: Vec<(String, u128)> = choice
                        .taken
                        .iter()
                        .map(|&(at, pays)| (coins[at].0.clone(), pays))
                        .collect();
                    let want: Vec<(String, u128)> = expected["taken"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|t| (t["id"].as_str().unwrap().to_string(), number(&t["pays"])))
                        .collect();
                    assert_eq!(taken, want, "{name}");
                    assert_eq!(
                        taken.iter().map(|t| t.1).sum::<u128>(),
                        choice.fee.saturating_sub(existing),
                        "{name}"
                    );
                }
                Err(e) => {
                    assert_eq!(expected["ok"], false, "{name}: refused {e:?}");
                    let reason = match e {
                        ChoiceError::Exhausted { .. } => "exhausted",
                        ChoiceError::Declined { .. } => "declined",
                        ChoiceError::Price(()) => "price",
                    };
                    assert_eq!(reason, expected["reason"], "{name}");
                }
            }
        }
        cases.len()
    }

    /// The 12 cases of `tests/fee/fee-cases.json`, a transaction carrying no Dust.
    #[test]
    fn the_choice_is_midnight_wallets_on_every_shared_case() {
        assert_eq!(every_case_of(include_str!("../tests/fee/fee-cases.json")), 12);
    }

    /// The 7 cases of `tests/fee/dapp-fee-cases.json` (a byte-for-byte copy of the shared table, SHA-256
    /// `bf521511e692cec4…`): a dApp's transaction carrying Dust of its own, netted on every pass (Decision 6).
    #[test]
    fn the_choice_nets_the_dust_carried_as_midnight_wallet_on_every_shared_dapp_case() {
        assert_eq!(every_case_of(include_str!("../tests/fee/dapp-fee-cases.json")), 7);
    }

    /// The fee each pricing is asked for is the fee with the coins taken so far, in the order taken, and a pricing
    /// that fails ends the choice with its error.
    #[test]
    fn each_pass_prices_the_coins_taken_so_far_and_a_failed_pricing_ends_the_choice() {
        let mut asked = Vec::new();
        let made = choose(&[250, 1000], 200, 0, |inputs| {
            asked.push(inputs.to_vec());
            Ok::<u128, ()>(250 + 40 * inputs.len() as u128)
        });
        assert_eq!(asked, [vec![0], vec![0, 1]]);
        assert_eq!(made.unwrap().taken, [(0, 250), (1, 80)]);
        let failed = choose(&[1000], 200, 0, |_| Err::<u128, &str>("no price"));
        assert_eq!(failed, Err(ChoiceError::Price("no price")));
    }

    /// Dust carried that covers the fee without Dust: no coin is taken, no pass runs and no pricing is asked for, with
    /// coins in the pool or none. Dust carried short of it counts on every pass: the coins cover the fee less it.
    #[test]
    fn dust_carried_that_covers_the_fee_asks_no_price_and_counts_on_every_pass_when_short() {
        for values in [vec![1000u128], vec![]] {
            let mut asked = 0;
            let made = choose(&values, 500, 500, |_| {
                asked += 1;
                Ok::<u128, ()>(600)
            });
            assert_eq!(asked, 0);
            assert_eq!(
                made,
                Ok(Choice {
                    fee: 500,
                    taken: vec![],
                    passes: 0,
                    order: Order::SmallestFirst
                })
            );
        }
        let mut asked = Vec::new();
        let made = choose(&[400, 1000], 500, 200, |inputs| {
            asked.push(inputs.to_vec());
            Ok::<u128, ()>(550 + 100 * inputs.len() as u128)
        });
        assert_eq!(asked, [vec![0], vec![0, 1]]);
        assert_eq!(made.unwrap().taken, [(0, 400), (1, 150)]);
    }
}
