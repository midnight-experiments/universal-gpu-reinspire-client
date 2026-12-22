//! The transfer's binding (`draftTransfer`) against the web wallet: `transfer/reference.json` holds a synthetic chain's
//! public data for a made-up wallet (a mnemonic from fixed entropy; its coins with their paths, its Dust chains with
//! their two paths, the ledger parameters, the time) and four transfers the web wallet made from it with
//! `@midnightntwrk/ledger-v9` 1.0.1, each with the seed of the randomness its ledger drew: three with the wallet's larger
//! Dust chain alone to pay, the fourth with its two chains, the fee more than the smaller holds, so both pay (spec 00105,
//! F1); `transfer/state.bin` is the
//! synthetic ledger state. Both are written by `tests/node/transfer-reference.mts`, which also compares the
//! `transfer-check` binary with the web wallet directly and proves the library's transactions. Nothing here is a real
//! wallet's.

use ledger::structure::{LedgerParameters, LedgerState, ProofPreimageMarker, Signature, Transaction};
use ledger::verify::WellFormedStrictness;
use ps_client::check::{StreamRng, case_coins, draft_case, draft_json, case_dust_fees, shielded_spend, transfer_request};
use ps_client::{DustFee, ShieldedSpend, TransferDraft, TransferRequest, WalletKeys, draft_transfer};
use serde_json::Value;
use serialize::{tagged_deserialize, tagged_serialize};
use std::sync::Arc;
use storage::db::InMemoryDB;
use transient_crypto::commitment::PedersenRandomness;

type Unproved = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;

fn reference() -> Value {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/transfer/reference.json");
    serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
}

fn state() -> LedgerState<InMemoryDB> {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/transfer/state.bin")).unwrap();
    tagged_deserialize(&mut bytes.as_slice()).unwrap()
}

fn seed(case: &Value) -> [u8; 32] {
    hex::decode(case["seed"].as_str().unwrap()).unwrap().try_into().unwrap()
}

/// The inputs of a case, as Swift would pass them.
struct Inputs {
    keys: Arc<WalletKeys>,
    shielded: ShieldedSpend,
    dust: Vec<DustFee>,
    network: String,
    request: TransferRequest,
    parameters: Vec<u8>,
    now: u64,
}

fn inputs(reference: &Value, case: &Value) -> Inputs {
    Inputs {
        keys: WalletKeys::from_secret(reference["secret"].as_str().unwrap().into()).unwrap(),
        shielded: shielded_spend(reference, &case_coins(case).unwrap()).unwrap(),
        dust: case_dust_fees(reference, case).unwrap(),
        network: reference["network"].as_str().unwrap().into(),
        request: transfer_request(case).unwrap(),
        parameters: hex::decode(reference["ledgerParameters"].as_str().unwrap()).unwrap(),
        now: reference["now"].as_u64().unwrap(),
    }
}

fn draft(i: &Inputs) -> Result<TransferDraft, String> {
    draft_transfer(
        i.keys.clone(),
        i.shielded.clone(),
        i.dust.clone(),
        i.network.clone(),
        i.request.clone(),
        i.parameters.clone(),
        i.now,
    )
    .map_err(|e| e.to_string())
}

#[test]
fn each_transfer_equals_the_web_wallets_byte_for_byte() {
    let reference = reference();
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    assert_eq!(cases[3]["web"]["review"]["feeChains"].as_array().unwrap().len(), 2);
    for (i, case) in cases.iter().enumerate() {
        let mut rng = StreamRng::new(seed(case));
        let made = draft_case(&reference, case, &mut rng).unwrap();
        assert_eq!(draft_json(&made), case["web"], "case {i}");
        assert!(!rng.requests.is_empty(), "case {i}: the ledger drew from the stream");
    }
}

/// That `fee` covers `tx` as midnight-wallet's choice covers it: the fee is priced with each Dust coin taken spent at
/// its whole value, in an intent whose binding draws are not the final intent's, and the final intent is not priced
/// again; so the transaction's own `feesWithMargin(5)` can be one byte's price above the fee (about one draft in ten
/// with the system's randomness), never more than 0.01 % of it. The fee the ledger checks, without the margin, it
/// always covers.
fn covers(tx: &Unproved, fee: u128, parameters: &LedgerParameters, what: &str) {
    let erased = tx.erase_proofs();
    let with_margin = erased.fees_with_margin(parameters, 5).unwrap();
    let plain = erased.fees(parameters, false).unwrap();
    assert!(fee >= plain, "{what}: fee {fee} below the transaction's own {plain}");
    assert!(
        with_margin.saturating_sub(fee) * 10_000 < with_margin,
        "{what}: fee {fee} more than 0.01 % below the transaction's own {with_margin} with the margin"
    );
}

/// With the system's randomness (the binding as the app calls it) the new coins' nonces, and so the payment's and the
/// change's commitments, are new each time; so are the bytes. The fee depends on the transaction's size, which moves by
/// a byte or so when a random value encodes shorter: it stays within 0.1 % of the web wallet's and covers the
/// transaction as midnight-wallet's choice does (`covers`); the chains that pay are the web wallet's, their shares together the fee. Every
/// other figure is the web wallet's.
#[test]
fn with_the_systems_randomness_the_figures_that_do_not_depend_on_it_are_the_web_wallets() {
    let reference = reference();
    let parameters: LedgerParameters = tagged_deserialize(
        &mut hex::decode(reference["ledgerParameters"].as_str().unwrap())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    for (i, case) in reference["cases"].as_array().unwrap().iter().enumerate() {
        let made = draft(&inputs(&reference, case)).unwrap();
        let again = draft(&inputs(&reference, case)).unwrap();
        let web = &case["web"]["review"];
        let mut ours = draft_json(&made)["review"].clone();
        assert_ne!(ours["paymentCommitment"], web["paymentCommitment"], "case {i}");
        assert_ne!(
            made.review.payment_commitment, again.review.payment_commitment,
            "case {i}"
        );
        assert_ne!(made.transaction, again.transaction, "case {i}");
        assert_eq!(
            made.review.change_commitment.is_some(),
            made.review.change.is_some(),
            "case {i}"
        );

        let fee: u128 = made.review.fee.parse().unwrap();
        let web_fee: u128 = web["fee"].as_str().unwrap().parse().unwrap();
        assert!(
            fee.abs_diff(web_fee) * 1000 < web_fee,
            "case {i}: fee {fee} against the web wallet's {web_fee}"
        );
        let tx: Unproved = tagged_deserialize(&mut made.transaction.as_slice()).unwrap();
        covers(&tx, fee, &parameters, &format!("case {i}"));

        let paying = |review: &Value| -> Vec<u64> {
            review["feeChains"].as_array().unwrap().iter().map(|s| s["chain"].as_u64().unwrap()).collect()
        };
        assert_eq!(paying(&ours), paying(web), "case {i}");
        let shares: u128 = made.review.fee_chains.iter().map(|s| s.pays.parse::<u128>().unwrap()).sum();
        assert_eq!(shares, fee, "case {i}");

        let mut web = web.clone();
        for name in ["paymentCommitment", "changeCommitment", "fee", "feeRounds", "feeChains"] {
            ours.as_object_mut().unwrap().remove(name);
            web.as_object_mut().unwrap().remove(name);
        }
        assert_eq!(ours, web, "case {i}");
    }
}

#[test]
fn the_web_wallets_transactions_and_the_librarys_read_in_the_ledger_crate_and_are_well_formed() {
    let reference = reference();
    let state = state();
    let tblock = base_crypto::time::Timestamp::from_secs(reference["tblock"].as_u64().unwrap());
    let mut strictness = WellFormedStrictness::default();
    strictness.enforce_balancing = true;
    for (i, case) in reference["cases"].as_array().unwrap().iter().enumerate() {
        let web = hex::decode(case["web"]["transaction"].as_str().unwrap()).unwrap();
        let made = draft(&inputs(&reference, case)).unwrap().transaction;
        for (who, bytes) in [("web wallet", &web), ("library", &made)] {
            let tx: Unproved = tagged_deserialize(&mut bytes.as_slice()).unwrap();
            let mut again = Vec::new();
            tagged_serialize(&tx, &mut again).unwrap();
            assert_eq!(&again, bytes, "case {i}, the {who}'s bytes written back");
            tx.well_formed(&state, strictness, tblock)
                .unwrap_or_else(|e| panic!("case {i}, the {who}'s transaction: {e:?}"));
        }
    }
}

/// A case's inputs with one change, which `draftTransfer` refuses with a reason holding `expected`.
fn refused(change: impl FnOnce(&mut Inputs), expected: &str) {
    let reference = reference();
    let mut i = inputs(&reference, &reference["cases"][0]);
    change(&mut i);
    match draft(&i) {
        Ok(_) => panic!("not refused; expected {expected:?}"),
        Err(reason) => assert!(reason.contains(expected), "{reason:?} does not say {expected:?}"),
    }
}

#[test]
fn what_the_web_wallet_refuses_is_refused() {
    refused(
        |i| i.keys = WalletKeys::from_zswap_seed(vec![7; 32]).unwrap(),
        "no Dust key",
    );
    refused(
        |i| i.request.to = i.keys.addresses("preprod".into()).unwrap().shielded,
        "not mn_shield-addr_local-test",
    );
    refused(|i| i.request.to.push('q'), "not a bech32m address");
    refused(|i| i.request.amount = "0".into(), "not between 1 and");
    refused(|i| i.request.amount = "1700001".into(), "not between 1 and");
    refused(|i| i.request.amount = "-1".into(), "decimal integer");
    refused(
        |i| {
            let reference = reference();
            i.shielded = shielded_spend(&reference, &[3, 4]).unwrap();
        },
        "not of the token type asked for",
    );
    refused(|i| i.shielded.coins.clear(), "no coin to spend");
    refused(|i| i.shielded.root[0] ^= 1, "does not give the path's root");
    refused(
        |i| i.shielded.coins[1].siblings[0][0] ^= 1,
        "does not give the path's root",
    );
    refused(|i| i.shielded.coins[0].position += 1, "does not give the path's root");
    refused(
        |i| i.shielded.coins[0].coin.value = "1200001".into(),
        "does not give the path's root",
    );
    refused(
        |i| {
            i.shielded.coins[0].siblings.pop();
        },
        "a path has 32 siblings",
    );
    refused(
        |i| i.now = i.dust[0].block_time + i.dust[0].parameters.dust_grace_period_seconds - 59,
        "too old",
    );
    refused(
        |i| i.dust[0].generation_root[0] ^= 1,
        "generation tree does not give the root",
    );
    refused(
        |i| i.dust[0].commitment_root[0] ^= 1,
        "commitment tree does not give the root",
    );
    refused(
        |i| i.dust[0].commitment_siblings[0][0] ^= 1,
        "commitment tree does not give the root",
    );
    refused(|i| i.dust[0].coin.owner[0] ^= 1, "not this wallet's");
    refused(|i| i.dust[0].coin.ctime = i.dust[0].block_time + 1, "made after the height");
    // A Night record its path does not lead to the root with: the chain's paths are checked when it is priced, so it is
    // given a value that still covers the fee (as the web wallet, a chain too small to pay is refused for its value).
    refused(
        |i| i.dust[0].generation_info.value = "20000000".into(),
        "generation tree does not give the root",
    );
    refused(|i| i.dust[0].generation_info.value = "1".into(), "do not cover the fee");
    refused(|i| i.parameters.truncate(10), "ledger parameters do not deserialize");
}

#[test]
fn the_latest_time_the_dust_paths_are_taken_is_a_minute_before_the_grace_period_ends() {
    let reference = reference();
    let mut i = inputs(&reference, &reference["cases"][2]);
    i.now = i.dust[0].block_time + i.dust[0].parameters.dust_grace_period_seconds - 60;
    let made = draft(&i).unwrap();
    assert_eq!(
        made.review.good_until,
        i.dust[0].block_time + i.dust[0].parameters.dust_grace_period_seconds
    );
    assert_eq!(made.review.ttl, i.now + 30 * 60);
}
