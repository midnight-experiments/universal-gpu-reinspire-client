//! The Dust that pays a fee when several chains can pay (spec 00105, F1): the drafts take every chain that can pay now
//! and choose among them as midnight-wallet does (`src/fee.rs`; the choice itself is tested on the shared case table in
//! `src/fee.rs`). The chains here are made up for the transfer fixture's made-up wallet (`transfer/reference.json`):
//! two Night records of its Dust key at generation indexes 1051 and 1052 and their first coins at positions 0 and 1 of
//! the Dust commitment tree, with every other position empty, each chain's two paths and the two roots computed with
//! the library's own tree hashes; the declared time, the Dust parameters, the ledger parameters, the Zswap coins and the
//! request are the fixture's. Nothing here is a real wallet's.

use ledger::structure::{LedgerParameters, ProofPreimageMarker, Signature, Transaction};
use ps_client::check::{case_coins, dust_fee, shielded_spend, transfer_request};
use ps_client::{
    DustFee, DustGenerationInfo, FeeShare, QualifiedDustOutput, TransferDraft, WalletKeys, draft_transfer,
    draft_unshielded_transfer, dust_commitment, dust_first_nonce, dust_generation_value, tree_leaf, tree_node,
};
use serde_json::Value;
use serialize::tagged_deserialize;
use std::sync::Arc;
use storage::db::InMemoryDB;
use transient_crypto::commitment::PedersenRandomness;

type Unproved = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;

/// Specks in a DUST, STAR in a NIGHT.
const DUST: u128 = 1_000_000_000_000_000;
const NIGHT: u128 = 1_000_000;

fn json(path: &str) -> Value {
    let file = format!("{}/tests/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
}

fn reference() -> Value {
    json("transfer/reference.json")
}

fn keys(reference: &Value) -> Arc<WalletKeys> {
    WalletKeys::from_secret(reference["secret"].as_str().unwrap().into()).unwrap()
}

/// A chain to make: its generation index, its Night (STAR), its first coin's value at the declared time (specks), and
/// how long before the declared time its Night was spent (none: unspent).
struct Made {
    index: u64,
    night: u128,
    worth: u128,
    spent_before: Option<u64>,
}

/// The hash of the subtree of `level` that starts at `start`, over the leaves at `leaves` (position, leaf hash); an
/// empty subtree is 32 zero bytes, as UmbraDB's paths give it.
fn subtree(leaves: &[(u64, Vec<u8>)], start: u64, level: u32) -> Vec<u8> {
    let end = start + (1u64 << level);
    let inside: Vec<&(u64, Vec<u8>)> = leaves.iter().filter(|(p, _)| *p >= start && *p < end).collect();
    if inside.is_empty() {
        return vec![0; 32];
    }
    if level == 0 {
        return inside[0].1.clone();
    }
    let half = 1u64 << (level - 1);
    tree_node(subtree(leaves, start, level - 1), subtree(leaves, start + half, level - 1)).unwrap()
}

/// The 32 siblings of `position`, from the leaf's level up, and the root.
fn path(leaves: &[(u64, Vec<u8>)], position: u64) -> (Vec<Vec<u8>>, Vec<u8>) {
    let siblings = (0..32)
        .map(|level| subtree(leaves, ((position >> level) ^ 1) << level, level))
        .collect();
    (siblings, subtree(leaves, 0, 32))
}

/// The chains of `made`, for the fixture's wallet, at the fixture's Dust sync (its height, block time and parameters),
/// in the order given.
fn chains(reference: &Value, made: &[Made]) -> Vec<DustFee> {
    let template = dust_fee(reference).unwrap();
    let owner = keys(reference).dust_public_key().unwrap();
    let t = template.block_time;
    let parameters = template.parameters.clone();
    let rate = |night: u128| night * u128::from(parameters.generation_decay_rate);
    let mut records = Vec::new();
    for (i, m) in made.iter().enumerate() {
        let mut backing = template.coin.backing_night.clone();
        backing[0] = 0x10 + i as u8;
        let generation = DustGenerationInfo {
            value: m.night.to_string(),
            owner: owner.clone(),
            nonce: backing.clone(),
            dtime: m.spent_before.map(|before| t - before),
        };
        // Made at the declared time: worth its initial value, less the decay since its Night was spent (the ledger
        // decays a coin from its Night's spend, at most to 0). A chain worth 0 starts at its decay, or the cap.
        let decay = m.spent_before.map_or(0, |before| rate(m.night) * u128::from(before));
        let cap = m.night * u128::from(parameters.night_dust_ratio);
        let initial = if m.worth == 0 { decay.min(cap) } else { m.worth + decay };
        assert!(initial <= cap && (m.worth > 0 || initial > 0));
        let coin = QualifiedDustOutput {
            initial_value: initial.to_string(),
            owner: owner.clone(),
            nonce: dust_first_nonce(backing.clone(), owner.clone()).unwrap(),
            seq: 0,
            ctime: t,
            backing_night: backing,
            mt_index: i as u64,
        };
        records.push((m.index, generation, coin));
    }
    let generation_leaves: Vec<(u64, Vec<u8>)> = records
        .iter()
        .map(|(index, g, _)| (*index, tree_leaf(dust_generation_value(g.clone()).unwrap()).unwrap()))
        .collect();
    let commitment_leaves: Vec<(u64, Vec<u8>)> = records
        .iter()
        .map(|(_, _, c)| (c.mt_index, tree_leaf(dust_commitment(c.clone()).unwrap()).unwrap()))
        .collect();
    records
        .into_iter()
        .map(|(index, generation_info, coin)| {
            let (generation_siblings, generation_root) = path(&generation_leaves, index);
            let (commitment_siblings, commitment_root) = path(&commitment_leaves, coin.mt_index);
            DustFee {
                coin,
                generation_info,
                generation_index: index,
                commitment_siblings,
                generation_siblings,
                commitment_root,
                generation_root,
                height: template.height,
                block_time: template.block_time,
                parameters: parameters.clone(),
            }
        })
        .collect()
}

fn parameters(reference: &Value) -> Vec<u8> {
    hex::decode(reference["ledgerParameters"].as_str().unwrap()).unwrap()
}

/// The fixture's first transfer (1.5 of token A from two coins), its fee paid from `dust`.
fn transfer(reference: &Value, dust: Vec<DustFee>) -> Result<TransferDraft, String> {
    let case = &reference["cases"][0];
    draft_transfer(
        keys(reference),
        shielded_spend(reference, &case_coins(case).unwrap()).unwrap(),
        dust,
        reference["network"].as_str().unwrap().into(),
        transfer_request(case).unwrap(),
        parameters(reference),
        reference["now"].as_u64().unwrap(),
    )
    .map_err(|e| e.to_string())
}

/// The Dust spends of a drafted transaction: each one's fee and old nullifier, in order, and their declared time.
fn spends(transaction: &[u8]) -> (Vec<(u128, Vec<u8>)>, u64) {
    let tx: Unproved = tagged_deserialize(&mut &transaction[..]).unwrap();
    let Transaction::Standard(standard) = &tx else {
        panic!("a standard transaction")
    };
    let mut out = Vec::new();
    let mut ctime = None;
    for segment in standard.fallible_segments() {
        if let Some(actions) = standard.intents.get(&segment).unwrap().dust_actions.as_ref() {
            assert!(ctime.is_none(), "one set of Dust actions");
            ctime = Some(actions.ctime.to_secs());
            for spend in actions.spends.iter() {
                out.push((spend.v_fee, spend.old_nullifier.0.as_le_bytes()));
            }
        }
    }
    (out, ctime.expect("a set of Dust actions"))
}

/// That `fee` covers the drafted transaction as midnight-wallet's choice covers it (`tests/transfer.rs`, `covers`): the
/// fee the ledger checks, without the margin, always; with the margin of 5 blocks the drafts price with, up to one
/// byte's price (the final intent's binding draws are not the priced intent's), never more than 0.01 %.
fn covers(reference: &Value, transaction: &[u8], fee: u128) {
    let parameters: LedgerParameters = tagged_deserialize(&mut parameters(reference).as_slice()).unwrap();
    let tx: Unproved = tagged_deserialize(&mut &transaction[..]).unwrap();
    let erased = tx.erase_proofs();
    let plain = erased.fees(&parameters, false).unwrap();
    let with_margin = erased.fees_with_margin(&parameters, 5).unwrap();
    assert!(fee >= plain, "the spends pay {fee}, the transaction asks for {plain}");
    assert!(
        with_margin.saturating_sub(fee) * 10_000 < with_margin,
        "the spends pay {fee}, the transaction asks for {with_margin} with the margin"
    );
}

fn nullifier(dust: &DustFee, keys: &Arc<WalletKeys>) -> Vec<u8> {
    ps_client::dust_nullifier(dust.coin.clone(), keys.clone()).unwrap()
}

/// The spec's use case (spec 00100's Preprod transfer): chain 1051, whose 4,999 NIGHT were spent, worth 3,857.2 DUST,
/// and chain 1052, 5,001 NIGHT unspent, worth 25,005 DUST. The smaller chain pays, its Night spent or not: 1051 pays
/// the whole fee alone. With the values the other way round, 1052 (unspent, now the smaller) pays.
#[test]
fn the_smaller_chain_pays_whether_its_night_is_spent_or_not() {
    let reference = reference();
    let wallet = keys(&reference);
    let spent = |worth| Made {
        index: 1051,
        night: 4_999 * NIGHT,
        worth,
        spent_before: Some(4 * 86_400),
    };
    let kept = |worth| Made {
        index: 1052,
        night: 5_001 * NIGHT,
        worth,
        spent_before: None,
    };
    let dust = chains(&reference, &[kept(25_005 * DUST), spent(38_572 * DUST / 10)]);
    let made = transfer(&reference, dust.clone()).unwrap();
    let fee = made.review.fee.clone();
    assert_eq!(
        made.review.fee_chains,
        [FeeShare {
            chain: 1051,
            pays: fee.clone()
        }]
    );
    let (paid, _) = spends(&made.transaction);
    let from_1051 = dust.iter().find(|d| d.generation_index == 1051).unwrap();
    assert_eq!(paid, [(fee.parse().unwrap(), nullifier(from_1051, &wallet))]);

    let dust = chains(&reference, &[kept(3_000 * DUST), spent(10_000 * DUST)]);
    let made = transfer(&reference, dust).unwrap();
    assert_eq!(
        made.review.fee_chains,
        [FeeShare {
            chain: 1052,
            pays: made.review.fee.clone()
        }]
    );
}

/// A fee more than the smaller chain holds: the smaller chain, taken first, pays its whole value and the next the
/// rest; the draft holds two spends, one per chain in the order taken, in one set of Dust actions dated at the Dust
/// sync's block time, whose fees together are the fee and cover the transaction's own. As a shielded transfer and as
/// a NIGHT transfer.
#[test]
fn a_fee_more_than_one_chain_holds_is_paid_by_two_spends_that_together_cover_it() {
    let reference = reference();
    let wallet = keys(&reference);
    let small = DUST / 10_000;
    let dust = chains(
        &reference,
        &[
            Made {
                index: 1052,
                night: 5_001 * NIGHT,
                worth: 25_005 * DUST,
                spent_before: None,
            },
            Made {
                index: 1051,
                night: 4_999 * NIGHT,
                worth: small,
                spent_before: Some(3 * 86_400),
            },
        ],
    );
    let made = transfer(&reference, dust.clone()).unwrap();
    let fee: u128 = made.review.fee.parse().unwrap();
    assert!(fee > small, "the fee, {fee}, is more than the small chain's {small}");
    assert_eq!(
        made.review.fee_chains,
        [
            FeeShare {
                chain: 1051,
                pays: small.to_string()
            },
            FeeShare {
                chain: 1052,
                pays: (fee - small).to_string()
            },
        ]
    );
    let (paid, ctime) = spends(&made.transaction);
    let by_index = |i| dust.iter().find(|d| d.generation_index == i).unwrap();
    assert_eq!(
        paid,
        [
            (small, nullifier(by_index(1051), &wallet)),
            (fee - small, nullifier(by_index(1052), &wallet)),
        ]
    );
    assert_eq!(ctime, dust[0].block_time);
    assert_eq!((made.review.dust_height, made.review.dust_time), (dust[0].height, dust[0].block_time));
    covers(&reference, &made.transaction, fee);

    // A NIGHT transfer, from the unshielded fixture's outputs, its fee paid the same way.
    let unshielded = json("unshielded/reference.json");
    let case = &unshielded["cases"][0];
    let request = transfer_request(case).unwrap();
    let night = draft_unshielded_transfer(
        keys(&unshielded),
        ps_client::check::unshielded_spend(&unshielded, &request.token_type).unwrap(),
        chains(&unshielded, &[
            Made {
                index: 1052,
                night: 5_001 * NIGHT,
                worth: 25_005 * DUST,
                spent_before: None,
            },
            Made {
                index: 1051,
                night: 4_999 * NIGHT,
                worth: small,
                spent_before: Some(3 * 86_400),
            },
        ]),
        unshielded["network"].as_str().unwrap().into(),
        request,
        parameters(&unshielded),
        unshielded["now"].as_u64().unwrap(),
    )
    .unwrap();
    let fee: u128 = night.review.fee.parse().unwrap();
    assert_eq!(night.review.fee_chains.len(), 2);
    assert_eq!(night.review.fee_chains[0], FeeShare { chain: 1051, pays: small.to_string() });
    let (paid, _) = spends(&night.transaction);
    assert_eq!(paid.iter().map(|p| p.0).sum::<u128>(), fee);
    covers(&unshielded, &night.transaction, fee);
}

/// Chains worth 0 are in the pool and never taken; chains given in any order are taken by value, ties by generation
/// index; and a fee the chains do not cover is refused, as is a pool with only a chain worth 0, and chains not of one
/// Dust sync, given twice, or giving one coin twice.
#[test]
fn the_pool_takes_every_chain_given_and_refuses_what_it_cannot_take() {
    let reference = reference();
    let made = |index, worth, spent_before| Made {
        index,
        night: 5_000 * NIGHT,
        worth,
        spent_before,
    };
    // Ties: equal values, the lower generation index pays.
    let tied = chains(&reference, &[made(1060, 100 * DUST, None), made(1059, 100 * DUST, None)]);
    let draft = transfer(&reference, tied).unwrap();
    assert_eq!(draft.review.fee_chains[0].chain, 1059);

    // A chain worth 0 (its Night spent long ago) is never taken.
    let with_zero = chains(&reference, &[made(1, 0, Some(400 * 86_400)), made(2, 100 * DUST, None)]);
    let draft = transfer(&reference, with_zero).unwrap();
    assert_eq!(draft.review.fee_chains.iter().map(|s| s.chain).collect::<Vec<_>>(), [2]);

    // Too little in all: refused, the reason naming the chains' worth.
    let poor = chains(&reference, &[made(1, DUST / 1_000_000, None), made(2, DUST / 1_000_000, None)]);
    let reason = transfer(&reference, poor).unwrap_err();
    assert!(reason.contains("do not cover the fee"), "{reason}");

    // Only a chain worth 0 left once the others are taken: declined, not retried.
    let declined = chains(&reference, &[made(1, DUST / 1_000_000, None), made(2, 0, Some(400 * 86_400))]);
    let reason = transfer(&reference, declined).unwrap_err();
    assert!(reason.contains("are worth 0 at the declared time"), "{reason}");

    // No chain, chains of two syncs, a chain given twice.
    let reason = transfer(&reference, vec![]).unwrap_err();
    assert!(reason.contains("no Dust chain of this wallet can pay a fee now"), "{reason}");
    let mut two_syncs = chains(&reference, &[made(1, 100 * DUST, None), made(2, 100 * DUST, None)]);
    two_syncs[1].height += 1;
    let reason = transfer(&reference, two_syncs).unwrap_err();
    assert!(reason.contains("not of one Dust sync"), "{reason}");
    let one = chains(&reference, &[made(1, 100 * DUST, None)]);
    let reason = transfer(&reference, vec![one[0].clone(), one[0].clone()]).unwrap_err();
    assert!(reason.contains("given twice"), "{reason}");

    // One coin under two chains: the second chain's coin and commitment path are the first's, its Night record its
    // own, so each chain's paths lead to the roots. Each is worth 1.5 DUST, less than the fee, so the choice would take
    // both, and the two spends would publish one nullifier.
    let mut shared = chains(&reference, &[made(1, 3 * DUST / 2, None), made(2, 3 * DUST / 2, None)]);
    shared[1].coin = shared[0].coin.clone();
    shared[1].commitment_siblings = shared[0].commitment_siblings.clone();
    let reason = transfer(&reference, shared).unwrap_err();
    assert!(reason.contains("a Dust coin is given twice, under two chains"), "{reason}");
}

/// A chain's paths are checked against the roots when the choice first prices or spends it, as the web wallet builds a
/// chain's local state only for the chains it takes: a larger chain whose Night record changed after the sync read its
/// path (its Night spent a minute before the declared time, as following the chain records it) does not stop a draft
/// the smaller chain pays alone; taken, it is refused.
#[test]
fn a_chain_the_choice_does_not_reach_is_not_checked_against_the_roots() {
    let reference = reference();
    let mut dust = chains(
        &reference,
        &[
            Made {
                index: 1052,
                night: 5_001 * NIGHT,
                worth: 25_005 * DUST,
                spent_before: None,
            },
            Made {
                index: 1051,
                night: 4_999 * NIGHT,
                worth: 100 * DUST,
                spent_before: None,
            },
        ],
    );
    let larger = dust.iter().position(|d| d.generation_index == 1052).unwrap();
    dust[larger].generation_info.dtime = Some(dust[larger].block_time - 60);
    let made = transfer(&reference, dust.clone()).unwrap();
    assert_eq!(made.review.fee_chains.iter().map(|s| s.chain).collect::<Vec<_>>(), [1051]);

    let alone = vec![dust[larger].clone()];
    let reason = transfer(&reference, alone).unwrap_err();
    assert!(reason.contains("generation tree does not give the root"), "{reason}");
}

/// Ledger parameters whose prices are 0 give a fee of 0: no chain is taken and no intent added, as midnight-wallet
/// hands back no balancing transaction; the transfer is the offer alone, and the ledger takes it with balancing
/// enforced.
#[test]
fn a_fee_of_0_takes_no_chain_and_adds_no_intent() {
    use base_crypto::cost_model::FixedPoint;
    use ledger::structure::LedgerState;
    use ledger::verify::WellFormedStrictness;
    use serialize::tagged_serialize;

    let reference = reference();
    let mut free: LedgerParameters = tagged_deserialize(&mut parameters(&reference).as_slice()).unwrap();
    free.fee_prices.overall_price = FixedPoint::ZERO;
    let mut bytes = Vec::new();
    tagged_serialize(&free, &mut bytes).unwrap();
    let case = &reference["cases"][0];
    let made = draft_transfer(
        keys(&reference),
        shielded_spend(&reference, &case_coins(case).unwrap()).unwrap(),
        ps_client::check::case_dust_fees(&reference, case).unwrap(),
        reference["network"].as_str().unwrap().into(),
        transfer_request(case).unwrap(),
        bytes,
        reference["now"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!((made.review.fee.as_str(), made.review.fee_rounds), ("0", 0));
    assert!(made.review.fee_chains.is_empty());
    let tx: Unproved = tagged_deserialize(&mut made.transaction.as_slice()).unwrap();
    let Transaction::Standard(standard) = &tx else {
        panic!("a standard transaction")
    };
    assert!(standard.intents.iter().all(|entry| entry.1.dust_actions.is_none()));
    let state: LedgerState<InMemoryDB> = tagged_deserialize(
        &mut std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/transfer/state.bin"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let mut strictness = WellFormedStrictness::default();
    strictness.enforce_balancing = true;
    let tblock = base_crypto::time::Timestamp::from_secs(reference["tblock"].as_u64().unwrap());
    let mut free_state = state.clone();
    free_state.parameters = storage::arena::Sp::new(free);
    tx.well_formed(&free_state, strictness, tblock)
        .unwrap_or_else(|e| panic!("the transfer without a fee: {e:?}"));
}

#[cfg(feature = "prover")]
mod prover {
    use super::*;
    use base_crypto::time::Timestamp;
    use ledger::semantics::{TransactionContext, TransactionResult};
    use ledger::structure::{LedgerState, ProofMarker};
    use ledger::verify::WellFormedStrictness;
    use ps_client::{MaterialFile, ProvingMaterial, check_well_formed, prove, proving_material_files};
    use transient_crypto::commitment::PureGeneratorPedersen;

    type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

    /// The transfer fixture's fourth case, whose fee its two Dust chains pay (`transfer/reference.json`, made with the
    /// synthetic chain of `transfer/state.bin`): drafted, proved and checked as the app does it, then what the node
    /// does: well formed with the ledger's default strictness (every proof verified, each Dust spend's against the
    /// chain's roots at the declared time, balancing enforced) and applied; after it, each chain's coin is spent.
    #[test]
    #[ignore = "proves a transfer: needs the proving material in PS_CLIENT_MATERIAL"]
    fn a_transfer_whose_fee_two_chains_pay_is_proved_verified_and_applied() {
        let folder = std::env::var("PS_CLIENT_MATERIAL").expect("PS_CLIENT_MATERIAL names the material's folder");
        let files = proving_material_files()
            .into_iter()
            .map(|file| MaterialFile {
                bytes: std::fs::read(format!("{folder}/{}", file.name)).unwrap(),
                name: file.name,
            })
            .collect();
        let material = ProvingMaterial::new(files).unwrap();
        let reference = reference();
        let case = &reference["cases"][3];
        let dust = ps_client::check::case_dust_fees(&reference, case).unwrap();
        assert_eq!(dust.len(), 2);
        let made = draft_transfer(
            keys(&reference),
            shielded_spend(&reference, &case_coins(case).unwrap()).unwrap(),
            dust.clone(),
            reference["network"].as_str().unwrap().into(),
            transfer_request(case).unwrap(),
            parameters(&reference),
            reference["now"].as_u64().unwrap(),
        )
        .unwrap();
        assert_eq!(made.review.fee_chains.len(), 2);
        let proved = prove(made.transaction.clone().into(), material, 4).unwrap();
        check_well_formed(
            proved.clone(),
            reference["network"].as_str().unwrap().into(),
            parameters(&reference),
            reference["now"].as_u64().unwrap(),
        )
        .unwrap();

        let state: LedgerState<InMemoryDB> = tagged_deserialize(
            &mut std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/transfer/state.bin"))
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let seconds = reference["tblock"].as_u64().unwrap();
        let tblock = Timestamp::from_secs(seconds);
        let context = TransactionContext {
            ref_state: state.clone(),
            block_context: onchain_runtime::context::BlockContext {
                tblock,
                tblock_err: 0,
                parent_block_hash: Default::default(),
                last_block_time: Timestamp::from_secs(seconds - 6),
            },
            whitelist: None,
        };
        let tx: Proved = tagged_deserialize(&mut proved.as_slice()).unwrap();
        let verified = tx
            .well_formed(&state, WellFormedStrictness::default(), tblock)
            .unwrap_or_else(|e| panic!("the transfer: {e:?}"));
        let (after, result) = state.apply(&verified, &context);
        assert!(matches!(result, TransactionResult::Success(_)), "{result:?}");
        let wallet = keys(&reference);
        for chain in &dust {
            let spent = ledger::dust::DustNullifier(
                transient_crypto::curve::Fr::from_le_bytes(&nullifier(chain, &wallet)).unwrap(),
            );
            assert!(!state.dust.utxo.nullifiers.member(&spent));
            assert!(after.dust.utxo.nullifiers.member(&spent), "chain {}", chain.generation_index);
        }

        // One byte changed in the middle of either Dust spend's proof: the transaction still reads, and is refused.
        let Transaction::Standard(standard) = &tx else {
            panic!("a standard transaction")
        };
        let proofs: Vec<Vec<u8>> = standard
            .intents
            .iter()
            .filter_map(|entry| entry.1.dust_actions.clone())
            .flat_map(|actions| actions.spends.iter().map(|spend| spend.proof.clone()).collect::<Vec<_>>())
            .map(|proof| {
                let mut bytes = Vec::new();
                serialize::Serializable::serialize(&proof, &mut bytes).unwrap();
                bytes
            })
            .collect();
        assert_eq!(proofs.len(), 2);
        for (i, proof) in proofs.iter().enumerate() {
            let starts: Vec<usize> = proved
                .windows(proof.len())
                .enumerate()
                .filter_map(|(at, window)| (window == proof.as_slice()).then_some(at))
                .collect();
            assert_eq!(starts.len(), 1, "Dust spend {i}'s proof is found once in the transaction");
            let mut changed = proved.clone();
            changed[starts[0] + proof.len() / 2] ^= 1;
            let tx: Proved = tagged_deserialize(&mut changed.as_slice()).expect("the changed transaction reads");
            assert!(
                tx.well_formed(&state, WellFormedStrictness::default(), tblock).is_err(),
                "Dust spend {i}'s proof changed, refused"
            );
        }
    }
}
