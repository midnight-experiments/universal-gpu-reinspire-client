//! The unshielded transfer's binding (`draftUnshieldedTransfer`) against the web wallet, and the wallet's check before a
//! submit (`checkWellFormed`). `unshielded/reference.json` holds a synthetic chain's public data for a made-up wallet (a
//! mnemonic from fixed entropy; its five unshielded NIGHT outputs and two made-up outputs of another token type, which
//! no state holds; its Dust coin with its two paths; the ledger parameters; the time) and seven transfers the web
//! wallet made from it with `@midnightntwrk/ledger-v9` 1.0.1, six of NIGHT and one of the other token, each with the
//! seed of the randomness its ledger drew; `unshielded/state.bin` is the synthetic ledger state. Both are written by
//! `tests/node/unshielded-reference.mts`, which also compares the `unshielded-check` binary with the web wallet directly
//! and checks the library's transactions in the prover's package, 1.0.2. Nothing here is a real wallet's.
//!
//! The ledger checks an unshielded offer's signatures in a sealed (proved and bound) transaction only: the unproved
//! transactions' signatures are checked here against their inputs' keys, and the proved ones by `checkWellFormed`.
//!
//! Under the synthetic chain's parameters (the ledger's initial ones), the ledger refuses the reference's transfers of
//! three and five inputs wherever it enforces balancing, as the node does: pricing one finds that it costs more to
//! dismiss than a transaction of its size may. The web wallet's transactions are refused alike; the tests below state
//! it. Since decision 3 (spec 00099) the library's `draftUnshieldedTransfer` refuses those two before any proof, with
//! what one transfer can send; the same transactions, built through the `check` feature's `draft_unshielded_case`, are
//! still compared with the web wallet's, which builds them.

use base_crypto::time::Timestamp;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Fe32, Fe32IterExt};
use ledger::structure::{
    LedgerParameters, LedgerState, ProofMarker, ProofPreimageMarker, Signature, SignatureVerifyingKey, Transaction,
};
use ledger::verify::WellFormedStrictness;
use ps_client::check::{
    StreamRng, draft_unshielded_case, case_dust_fees, transfer_request, unshielded_draft_json, unshielded_spend,
};
use ps_client::{
    DustFee, SpendableOutput, TransferRequest, UnshieldedSpend, UnshieldedTransferDraft, WalletKeys, check_well_formed,
    draft_unshielded_transfer,
};
use serde_json::Value;
use serialize::{tagged_deserialize, tagged_serialize};
use std::sync::Arc;
use storage::arena::Sp;
use storage::db::InMemoryDB;
use transient_crypto::commitment::{PedersenRandomness, PureGeneratorPedersen};

type Unproved = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;
type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

/// The segment of the unshielded offer's intent.
const OFFER_SEGMENT: u16 = 1;
/// The most inputs of the reference's transfers that stay within the ledger's limits (the others have three and five).
const MAX_INPUTS_IN_LIMITS: usize = 2;

/// Whether the web wallet's transfer of `case` spends more outputs than the ledger's limits take.
fn over_the_limit(case: &Value) -> bool {
    case["web"]["review"]["outputs"].as_array().unwrap().len() > MAX_INPUTS_IN_LIMITS
}

/// The reason the library gives for the reference's transfers over the limit: the two largest NIGHT outputs, 10 and
/// 0.7 NIGHT, with change cost 13.6 ms to dismiss under the reference's parameters (the ledger's initial ones).
const OVER_THE_LIMIT: &str = "this transfer would take {took} to dismiss, more than the 15.000ms the ledger allows for \
                              its size: one transfer can send any amount up to 10.7 NIGHT";

fn reference() -> Value {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/unshielded/reference.json");
    serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
}

fn state() -> LedgerState<InMemoryDB> {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/unshielded/state.bin")).unwrap();
    tagged_deserialize(&mut bytes.as_slice()).unwrap()
}

fn seed(case: &Value) -> [u8; 32] {
    hex::decode(case["seed"].as_str().unwrap()).unwrap().try_into().unwrap()
}

fn tblock(reference: &Value) -> Timestamp {
    Timestamp::from_secs(reference["tblock"].as_u64().unwrap())
}

/// The inputs of a case, as Swift would pass them.
struct Inputs {
    keys: Arc<WalletKeys>,
    unshielded: UnshieldedSpend,
    dust: Vec<DustFee>,
    network: String,
    request: TransferRequest,
    parameters: Vec<u8>,
    now: u64,
}

fn inputs(reference: &Value, case: &Value) -> Inputs {
    Inputs {
        keys: WalletKeys::from_secret(reference["secret"].as_str().unwrap().into()).unwrap(),
        unshielded: unshielded_spend(reference, &transfer_request(case).unwrap().token_type).unwrap(),
        dust: case_dust_fees(reference, case).unwrap(),
        network: reference["network"].as_str().unwrap().into(),
        request: transfer_request(case).unwrap(),
        parameters: hex::decode(reference["ledgerParameters"].as_str().unwrap()).unwrap(),
        now: reference["now"].as_u64().unwrap(),
    }
}

fn draft(i: &Inputs) -> Result<UnshieldedTransferDraft, String> {
    draft_unshielded_transfer(
        i.keys.clone(),
        i.unshielded.clone(),
        i.dust.clone(),
        i.network.clone(),
        i.request.clone(),
        i.parameters.clone(),
        i.now,
    )
    .map_err(|e| e.to_string())
}

#[test]
fn each_unshielded_transfer_equals_the_web_wallets_byte_for_byte() {
    let reference = reference();
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for (i, case) in cases.iter().enumerate() {
        let mut rng = StreamRng::new(seed(case));
        let made = draft_unshielded_case(&reference, case, &mut rng).unwrap();
        assert_eq!(unshielded_draft_json(&made), case["web"], "case {i}");
        assert!(!rng.requests.is_empty(), "case {i}: the ledger drew from the stream");
    }
}

/// What a transaction holds apart from what the randomness draws (the intents' binding commitments, the signatures, the
/// binding randomness) and what follows from the fee (the Dust spends' fee and new commitment): its network, whether it
/// holds a Zswap offer, and for each segment its unshielded offer with the signatures erased (serialized) and their
/// count, its contract actions, its Dust actions' declared time, old nullifiers and registrations, and its time to live.
fn content(tx: &Unproved) -> Vec<String> {
    let Transaction::Standard(standard) = tx else {
        panic!("not a standard transaction")
    };
    let zswap = standard.guaranteed_coins.is_some() || standard.fallible_coins.size() > 0;
    let mut content = vec![standard.network_id.clone(), format!("a Zswap offer: {zswap}")];
    let mut segments: Vec<u16> = standard.intents.keys().collect();
    segments.sort();
    for segment in segments {
        let intent = standard.intents.get(&segment).unwrap();
        let offer = intent.guaranteed_unshielded_offer.as_ref().map(|offer| {
            let mut bytes = Vec::new();
            tagged_serialize(&offer.erase_signatures(), &mut bytes).unwrap();
            format!("{} with {} signatures", hex::encode(bytes), offer.signatures.len())
        });
        let dust = intent.dust_actions.as_ref().map(|dust| {
            let nullifiers: Vec<String> = dust
                .spends
                .iter()
                .map(|spend| format!("{:?}", spend.old_nullifier))
                .collect();
            format!(
                "{:?}, spends {nullifiers:?}, {} registrations",
                dust.ctime,
                dust.registrations.len()
            )
        });
        content.push(format!(
            "{segment}: offer {offer:?}; fallible offer {}; {} actions; Dust {dust:?}; ttl {:?}",
            intent.fallible_unshielded_offer.is_some(),
            intent.actions.len(),
            intent.ttl,
        ));
    }
    content
}

/// The fee the Dust spends pay.
fn dust_fee_paid(tx: &Unproved) -> u128 {
    let Transaction::Standard(standard) = tx else {
        panic!("not a standard transaction")
    };
    standard
        .intents
        .keys()
        .filter_map(|segment| standard.intents.get(&segment).unwrap().dust_actions.clone())
        .map(|dust| dust.spends.iter().map(|spend| spend.v_fee).sum::<u128>())
        .sum()
}

/// Each signature of the offer at segment 1, checked against the key its input names, over the intent's data (the
/// ledger's own check of an unbound transaction leaves them out).
fn signatures_verify(tx: &Unproved) -> bool {
    let Transaction::Standard(standard) = tx else {
        return false;
    };
    let intent = standard.intents.get(&OFFER_SEGMENT).unwrap();
    let offer = intent.guaranteed_unshielded_offer.as_ref().unwrap();
    let data = intent.erase_proofs().erase_signatures().data_to_sign(OFFER_SEGMENT);
    offer.inputs.len() == offer.signatures.len()
        && offer
            .inputs
            .iter()
            .zip(offer.signatures.iter())
            .all(|(input, signature)| match (&input.owner, &*signature) {
                (SignatureVerifyingKey::Schnorr(key), Signature::Schnorr(signature)) => key.verify(&data, signature),
                _ => false,
            })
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

/// The chains a review names as paying, in order, without their shares.
fn chains_paying(review: &Value) -> Vec<u64> {
    review["feeChains"].as_array().unwrap().iter().map(|s| s["chain"].as_u64().unwrap()).collect()
}

/// With the system's randomness (the binding as the app calls it) the intents' binding commitments and the signature
/// are new each time, and so are the bytes. The fee depends on the transaction's size, which moves by a byte when a
/// random value encodes shorter, so the passes its choice takes can differ from the web wallet's and the fee stays
/// within 0.1 % of it, covering the transaction as midnight-wallet's choice does (`covers`); the chains that pay are the web wallet's,
/// their shares together the fee. Everything else is the web wallet's: the
/// offer's inputs and outputs, the time to live, the Dust spend's declared time and nullifier, every other figure of the
/// review. Each signature verifies against the key its input names (the wallet's, as the web wallet's inputs name it).
#[test]
fn with_the_systems_randomness_the_content_is_the_web_wallets_and_the_signatures_verify() {
    let reference = reference();
    let parameters: LedgerParameters = tagged_deserialize(
        &mut hex::decode(reference["ledgerParameters"].as_str().unwrap())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    for (i, case) in reference["cases"].as_array().unwrap().iter().enumerate() {
        if over_the_limit(case) {
            assert!(
                draft(&inputs(&reference, case)).is_err(),
                "case {i}: refused in the draft"
            );
            continue;
        }
        let made = draft(&inputs(&reference, case)).unwrap();
        let again = draft(&inputs(&reference, case)).unwrap();
        assert_ne!(made.transaction, again.transaction, "case {i}");
        let web: Unproved = tagged_deserialize(
            &mut hex::decode(case["web"]["transaction"].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let tx: Unproved = tagged_deserialize(&mut made.transaction.as_slice()).unwrap();
        assert_eq!(content(&tx), content(&web), "case {i}");
        assert!(signatures_verify(&tx), "case {i}: the library's signatures");
        assert!(signatures_verify(&web), "case {i}: the web wallet's signatures");

        let fee: u128 = made.review.fee.parse().unwrap();
        let web_fee: u128 = case["web"]["review"]["fee"].as_str().unwrap().parse().unwrap();
        assert_eq!(dust_fee_paid(&tx), fee, "case {i}");
        assert!(
            fee.abs_diff(web_fee) * 1000 < web_fee,
            "case {i}: fee {fee} against the web wallet's {web_fee}"
        );
        let web_rounds = case["web"]["review"]["feeRounds"].as_u64().unwrap();
        assert!(
            u64::from(made.review.fee_rounds).abs_diff(web_rounds) <= 1,
            "case {i}: {} rounds against the web wallet's {web_rounds}",
            made.review.fee_rounds
        );
        covers(&tx, fee, &parameters, &format!("case {i}"));
        let mut ours = unshielded_draft_json(&made)["review"].clone();
        let mut theirs = case["web"]["review"].clone();
        assert_eq!(chains_paying(&ours), chains_paying(&theirs), "case {i}");
        assert_eq!(made.review.fee_chains.iter().map(|s| s.pays.parse::<u128>().unwrap()).sum::<u128>(), fee, "case {i}");
        for name in ["fee", "feeRounds", "feeChains"] {
            ours.as_object_mut().unwrap().remove(name);
            theirs.as_object_mut().unwrap().remove(name);
        }
        assert_eq!(ours, theirs, "case {i}");
    }
}

/// The signatures of one transfer do not verify over another's data: `signatures_verify` tells them apart.
#[test]
fn a_signature_over_another_transfers_data_does_not_verify() {
    let reference = reference();
    let offer_of = |i: usize| -> (SignatureVerifyingKey, Vec<u8>, Signature) {
        let tx: Unproved = tagged_deserialize(
            &mut hex::decode(reference["cases"][i]["web"]["transaction"].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let Transaction::Standard(standard) = &tx else {
            panic!("not a standard transaction")
        };
        let intent = standard.intents.get(&OFFER_SEGMENT).unwrap();
        let offer = intent.guaranteed_unshielded_offer.as_ref().unwrap();
        let data = intent.erase_proofs().erase_signatures().data_to_sign(OFFER_SEGMENT);
        let signature = (*offer.signatures.iter().next().unwrap()).clone();
        (offer.inputs.iter().next().unwrap().owner.clone(), data, signature)
    };
    let (key, data, own) = offer_of(0);
    let (other_key, other_data, foreign) = offer_of(1);
    assert_eq!(key, other_key, "both transfers are signed by the wallet's key");
    let verifies = |data: &[u8], signature: &Signature| match (&key, signature) {
        (SignatureVerifyingKey::Schnorr(key), Signature::Schnorr(signature)) => key.verify(data, signature),
        _ => false,
    };
    assert!(verifies(&data, &own));
    assert!(verifies(&other_data, &foreign));
    assert!(!verifies(&data, &foreign));
}

/// Read in the ledger crate and written back, each transaction is well formed against the synthetic state with
/// balancing not enforced (the ledger leaves the signatures of an unbound transaction to its sealing: see
/// `signatures_verify`). With balancing enforced as well (the node's and `checkWellFormed`'s strictness), one of one or
/// two inputs is well formed, and pricing one of three or five finds that it costs more to dismiss than its size allows.
/// The ledger looks for the outputs spent when it applies a transaction, not here, so the made-up token's transfer is
/// well formed too.
#[test]
fn the_web_wallets_transactions_and_the_librarys_are_well_formed_up_to_two_inputs() {
    let reference = reference();
    let state = state();
    let mut loose = WellFormedStrictness::default();
    loose.enforce_balancing = false;
    let mut limited = loose;
    limited.enforce_balancing = true;
    for (i, case) in reference["cases"].as_array().unwrap().iter().enumerate() {
        let web = hex::decode(case["web"]["transaction"].as_str().unwrap()).unwrap();
        // Over the limit, the library's draft refuses: the same transaction is built through `check`.
        let made = if over_the_limit(case) {
            draft_unshielded_case(&reference, case, &mut StreamRng::new(seed(case))).unwrap()
        } else {
            draft(&inputs(&reference, case)).unwrap()
        };
        let count = made.review.outputs.len();
        for (who, bytes) in [("web wallet", &web), ("library", &made.transaction)] {
            let tx: Unproved = tagged_deserialize(&mut bytes.as_slice()).unwrap();
            let mut again = Vec::new();
            tagged_serialize(&tx, &mut again).unwrap();
            assert_eq!(&again, bytes, "case {i}, the {who}'s bytes written back");
            tx.well_formed(&state, loose, tblock(&reference))
                .unwrap_or_else(|e| panic!("case {i}, the {who}'s transaction: {e:?}"));
            match tx.well_formed(&state, limited, tblock(&reference)) {
                Ok(_) => assert!(
                    count <= MAX_INPUTS_IN_LIMITS,
                    "case {i}, the {who}'s: {count} inputs within the limits"
                ),
                Err(e) => assert!(
                    count > MAX_INPUTS_IN_LIMITS && e.to_string().contains("exceeded the maximum time to dismiss"),
                    "case {i}, the {who}'s, {count} inputs: {e}"
                ),
            }
        }
    }
}

/// The outputs each case spends: of the wallet's outputs of its token type sorted by value (then height, then output
/// number), the smallest that holds the amount, else the largest first. The last case's token has two outputs, of
/// 1,000,000 and 250,000.
#[test]
fn the_outputs_spent_are_the_ones_the_web_wallet_chooses() {
    let reference = reference();
    let all = unshielded_spend(&reference, &[0; 32]).unwrap().outputs;
    let named = |value: &str, which: usize| -> (String, u32) {
        let mut found: Vec<&SpendableOutput> = all.iter().filter(|o| o.value == value).collect();
        found.sort_by_key(|o| (o.height, o.output_no));
        (value.to_string(), found[which].output_no)
    };
    let (night, n700, low, high, n90) = (
        named("10000000", 0),
        named("700000", 0),
        named("500000", 0),
        named("500000", 1),
        named("90000", 0),
    );
    let expected = [
        vec![low.clone()],
        vec![night.clone()],
        vec![n90.clone()],
        vec![night.clone(), n700.clone()],
        vec![night.clone(), n700.clone(), high.clone()],
        vec![night, n700, high, low, n90],
        vec![("250000".to_string(), 1)],
    ];
    for (i, case) in reference["cases"].as_array().unwrap().iter().enumerate() {
        let made = if over_the_limit(case) {
            draft_unshielded_case(&reference, case, &mut StreamRng::new(seed(case))).unwrap()
        } else {
            draft(&inputs(&reference, case)).unwrap()
        };
        let spent: Vec<(String, u32)> = made
            .review
            .outputs
            .iter()
            .map(|o| (o.value.clone(), o.output_no))
            .collect();
        assert_eq!(spent, expected[i], "case {i}");
    }
}

/// Decision 3: a transfer that costs more to dismiss than the ledger allows is refused by the draft, before any proof,
/// with the time it would take, the most its size allows, and any amount one transfer can send; one output with change
/// drafts as before.
#[test]
fn a_transfer_over_the_dismiss_limit_is_refused_in_the_draft_with_what_one_transfer_can_send() {
    let reference = reference();
    let cases = reference["cases"].as_array().unwrap();
    let refused: Vec<(usize, String)> = cases
        .iter()
        .enumerate()
        .filter_map(|(i, case)| draft(&inputs(&reference, case)).err().map(|e| (i, e)))
        .collect();
    let over: Vec<usize> = (0..cases.len()).filter(|i| over_the_limit(&cases[*i])).collect();
    assert_eq!(refused.iter().map(|(i, _)| *i).collect::<Vec<_>>(), over);
    assert_eq!(over, vec![4, 5]);
    let three = OVER_THE_LIMIT.replace("{took}", "16.023ms");
    assert_eq!(refused[0].1, format!("spending 3 outputs, {three}"));
    let (_, five) = &refused[1];
    assert!(
        five.starts_with("spending 5 outputs, this transfer would take "),
        "{five}"
    );
    assert!(
        five.ends_with("one transfer can send any amount up to 10.7 NIGHT"),
        "{five}"
    );

    // One output with change still drafts.
    let one = draft(&inputs(&reference, &cases[0])).unwrap();
    assert_eq!((one.review.outputs.len(), one.review.change.is_some()), (1, true));
}

/// `address` with a bit of its last group's padding set and its checksum made again: an encoding of the same 32 bytes
/// that the checksum takes and the web wallet's `bech32m.fromWords` refuses.
fn with_a_padding_bit_set(address: &str) -> String {
    let checked = CheckedHrpstring::new::<Bech32m>(address).unwrap();
    let mut words: Vec<Fe32> = checked.fe32_iter::<std::iter::Empty<u8>>().collect();
    let last = words.pop().unwrap();
    words.push(Fe32::try_from(last.to_u8() | 1).unwrap());
    let padded: String = words
        .into_iter()
        .with_checksum::<Bech32m>(&checked.hrp())
        .chars()
        .collect();
    let again = CheckedHrpstring::new::<Bech32m>(&padded).unwrap();
    assert_eq!(
        again.byte_iter().collect::<Vec<u8>>(),
        checked.byte_iter().collect::<Vec<u8>>()
    );
    assert!(again.validate_segwit_padding().is_err());
    padded
}

/// A case's inputs with one change, which `draftUnshieldedTransfer` refuses with a reason holding `expected`.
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
        |i| i.request.to = i.keys.addresses("preprod".into()).unwrap().unshielded.unwrap(),
        "starts with mn_addr_preprod, not mn_addr_local-test",
    );
    refused(
        |i| i.request.to = i.keys.addresses("local-test".into()).unwrap().shielded,
        "not mn_addr_local-test",
    );
    refused(|i| i.request.to.push('q'), "not a bech32m address");
    refused(
        |i| i.request.to = with_a_padding_bit_set(&i.request.to),
        "not a bech32m address: its padding bits are not zero",
    );
    refused(|i| i.request.amount = "0".into(), "the amount must be positive");
    refused(
        |i| i.request.amount = "11790001".into(),
        "the outputs that can be spent now hold 11790000, less than 11790001",
    );
    refused(|i| i.request.amount = "-1".into(), "decimal integer");
    refused(|i| i.unshielded.outputs.clear(), "hold 0, less than 450000");
    refused(
        |i| i.unshielded.outputs[2].token_type[0] ^= 1,
        "not of the token type asked for",
    );
    refused(
        |i| {
            let twice: SpendableOutput = i.unshielded.outputs[1].clone();
            i.unshielded.outputs.push(twice);
        },
        "given twice",
    );
    refused(
        |i| {
            i.unshielded.outputs[0].intent_hash.pop();
        },
        "intent hash must be 32 bytes",
    );
    refused(|i| i.unshielded.outputs[0].value = "1e6".into(), "decimal integer");
    refused(
        |i| i.now = i.dust[0].block_time + i.dust[0].parameters.dust_grace_period_seconds - 59,
        "too old",
    );
    refused(
        |i| i.dust[0].commitment_root[0] ^= 1,
        "commitment tree does not give the root",
    );
    refused(|i| i.dust[0].coin.owner[0] ^= 1, "not this wallet's");
    refused(|i| i.parameters.truncate(10), "ledger parameters do not deserialize");
}

/// The review's `goodUntil` is the earlier of the intent's time to live (30 minutes from now) and the Dust spend's
/// limit (its declared time plus the grace period), as the web wallet's.
#[test]
fn good_until_is_the_earlier_of_the_ttl_and_the_dust_spends_limit() {
    let reference = reference();
    let mut i = inputs(&reference, &reference["cases"][2]);
    let made = draft(&i).unwrap();
    assert_eq!(made.review.ttl, i.now + 30 * 60);
    assert_eq!(made.review.good_until, made.review.ttl);

    let limit = i.dust[0].block_time + i.dust[0].parameters.dust_grace_period_seconds;
    i.now = limit - 60;
    let late = draft(&i).unwrap();
    assert_eq!(late.review.ttl, i.now + 30 * 60);
    assert_eq!(late.review.good_until, limit);
}

/// The Dust spend proved by `prove` (`tests/prove/dust-spend.proved.bin`, project 00068's synthetic one, made-up keys,
/// network `local-test`, the ledger's initial parameters, dated 2026-12-08T00:00:35Z, valid for 10 minutes).
fn proved_dust_spend() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/prove/dust-spend.proved.bin"
    ))
    .unwrap()
}

const DUST_SPEND_TIME: u64 = 1_796_688_035;

fn initial_parameters() -> Vec<u8> {
    let state = LedgerState::<InMemoryDB>::new("local-test");
    let mut bytes = Vec::new();
    tagged_serialize(&*state.parameters, &mut bytes).unwrap();
    bytes
}

/// `checkWellFormed` takes a proved, balanced transaction at its time, with the ledger's verdict otherwise; the ledger's
/// default strictness, which also verifies the Dust spend's proof, refuses the same transaction against a blank state,
/// which holds no Dust roots: the reason the check, as the web wallet's, leaves that proof to the chain.
#[test]
fn check_well_formed_takes_a_proved_dust_spend_and_refuses_what_the_ledger_refuses() {
    let proved = proved_dust_spend();
    let parameters = initial_parameters();
    let check = |bytes: &[u8], network: &str, parameters: &[u8], now: u64| {
        check_well_formed(bytes.to_vec(), network.into(), parameters.to_vec(), now).map_err(|e| e.to_string())
    };
    check(&proved, "local-test", &parameters, DUST_SPEND_TIME).unwrap();
    check(&proved, "local-test", &parameters, DUST_SPEND_TIME + 599).unwrap();

    let not_well_formed = |result: Result<(), String>| {
        let reason = result.unwrap_err();
        assert!(reason.starts_with("the transaction is not well formed: "), "{reason}");
    };
    not_well_formed(check(&proved, "preprod", &parameters, DUST_SPEND_TIME));
    not_well_formed(check(&proved, "local-test", &parameters, DUST_SPEND_TIME + 601));
    let unproved = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/prove/dust-spend.unproven.bin"
    ))
    .unwrap();
    assert_eq!(
        check(&unproved, "local-test", &parameters, DUST_SPEND_TIME).unwrap_err(),
        "the bytes are not a proved, signed and bound transaction"
    );
    assert_eq!(
        check(&proved, "local-test", &parameters[..10], DUST_SPEND_TIME).unwrap_err(),
        "the ledger parameters do not deserialize"
    );

    let tx: Proved = tagged_deserialize(&mut proved.as_slice()).unwrap();
    let blank = LedgerState::<InMemoryDB>::new("local-test");
    assert!(
        tx.well_formed(
            &blank,
            WellFormedStrictness::default(),
            Timestamp::from_secs(DUST_SPEND_TIME)
        )
        .is_err(),
        "the Dust spend's proof verified against a blank state's roots"
    );
}

#[cfg(feature = "prover")]
mod prover {
    use super::*;
    use ledger::semantics::{TransactionContext, TransactionResult};
    use ps_client::{MaterialFile, ProvingMaterial, PsError, prove, proving_material_files, transaction_hash};
    use sha2::{Digest, Sha256};

    /// `prove` reads an unshielded transfer's unproved transaction as it is, and names the Dust spend's files, the
    /// only circuit it needs, when the material lacks them.
    #[test]
    fn prove_takes_the_unshielded_transaction_and_needs_the_dust_files_alone() {
        let reference = reference();
        let made = draft(&inputs(&reference, &reference["cases"][0])).unwrap();
        match prove(made.transaction.into(), ProvingMaterial::new(vec![]).unwrap(), 2) {
            Err(PsError::Failed { reason }) => assert_eq!(
                reason,
                "the proving material lacks dust/10/spend.bzkir, dust/10/spend.prover, dust/10/spend.verifier"
            ),
            Ok(_) => panic!("proved without the material"),
        }
    }

    /// Each case proved with the proving material (`PS_CLIENT_MATERIAL`: a folder holding the files
    /// `provingMaterialFiles` names, under those names), then: its hash is the SHA-256 of its bytes. A case of one or
    /// two inputs: `checkWellFormed` takes it at the reference's time; the ledger's default strictness, the Dust spend's
    /// proof verified against the synthetic state's roots, takes it; the state applies it, removing the outputs spent
    /// and adding the payment and the change (not the made-up token's transfer, whose outputs are in no state). The
    /// second case spends the Night output behind the Dust coin that pays its fee. A case of three or five inputs:
    /// `checkWellFormed` refuses it, as costing more to dismiss than its size allows. Last, the first case proved, its
    /// signatures replaced by the second case's (the wallet's, over other data): `checkWellFormed` refuses it.
    #[test]
    #[ignore = "proves seven transactions: needs the proving material in PS_CLIENT_MATERIAL"]
    fn each_case_proved_is_hashed_checked_and_applied_on_the_synthetic_state() {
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
        let state = state();
        let tblock = tblock(&reference);
        let seconds = reference["tblock"].as_u64().unwrap();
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
        let address = |text: &str| -> [u8; 32] {
            let checked = bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32m>(text).unwrap();
            checked.byte_iter().collect::<Vec<u8>>().try_into().unwrap()
        };
        let mut proofs = Vec::new();
        for (i, case) in reference["cases"].as_array().unwrap().iter().enumerate() {
            let inputs = inputs(&reference, case);
            // Over the limit, the library's draft refuses: the same transaction is built through `check`, proved, and
            // refused by the check as before.
            let made = if over_the_limit(case) {
                draft_unshielded_case(&reference, case, &mut StreamRng::new(seed(case))).unwrap()
            } else {
                draft(&inputs).unwrap()
            };
            let proved = prove(made.transaction.clone().into(), material.clone(), 4).unwrap();
            proofs.push(proved.clone());
            assert_eq!(
                transaction_hash(proved.clone()).unwrap(),
                hex::encode(Sha256::digest(&proved)),
                "case {i}"
            );
            let checked = check_well_formed(
                proved.clone(),
                inputs.network.clone(),
                inputs.parameters.clone(),
                inputs.now,
            );
            if made.review.outputs.len() > MAX_INPUTS_IN_LIMITS {
                let reason = checked.unwrap_err().to_string();
                assert!(
                    reason.contains("exceeded the maximum time to dismiss"),
                    "case {i}: {reason}"
                );
                continue;
            }
            checked.unwrap_or_else(|e| panic!("case {i}: {e}"));
            if made.review.token_type != [0; 32] {
                continue;
            }

            let tx: Proved = tagged_deserialize(&mut proved.as_slice()).unwrap();
            let verified = tx
                .well_formed(&state, WellFormedStrictness::default(), tblock)
                .unwrap_or_else(|e| panic!("case {i}: {e:?}"));
            let (after, result) = state.apply(&verified, &context);
            assert!(matches!(result, TransactionResult::Success(_)), "case {i}: {result:?}");

            let wallet = address(
                &inputs
                    .keys
                    .addresses(inputs.network.clone())
                    .unwrap()
                    .unshielded
                    .unwrap(),
            );
            let recipient = address(&made.review.to);
            let held = |state: &LedgerState<InMemoryDB>, owner: [u8; 32]| -> Vec<(String, u32, u128)> {
                let mut held: Vec<(String, u32, u128)> = state
                    .utxo
                    .utxos
                    .keys()
                    .filter(|u| u.owner.0.0 == owner)
                    .map(|u| (hex::encode(u.intent_hash.0.0), u.output_no, u.value))
                    .collect();
                held.sort();
                held
            };
            let before = held(&state, wallet);
            let now_held = held(&after, wallet);
            for spent in &made.review.outputs {
                let key = (hex::encode(&spent.intent_hash), spent.output_no);
                assert!(
                    before.iter().any(|h| (h.0.clone(), h.1) == key),
                    "case {i}: {key:?} held before"
                );
                assert!(
                    !now_held.iter().any(|h| (h.0.clone(), h.1) == key),
                    "case {i}: {key:?} spent"
                );
            }
            let new: Vec<u128> = now_held.iter().filter(|h| !before.contains(h)).map(|h| h.2).collect();
            let change: Vec<u128> = made.review.change.iter().map(|c| c.parse().unwrap()).collect();
            assert_eq!(new, change, "case {i}: the change back to the wallet");
            let paid: Vec<u128> = held(&after, recipient).iter().map(|h| h.2).collect();
            assert_eq!(
                paid,
                [made.review.amount.parse::<u128>().unwrap()],
                "case {i}: the payment"
            );
        }

        let mut forged: Proved = tagged_deserialize(&mut proofs[0].as_slice()).unwrap();
        let other: Proved = tagged_deserialize(&mut proofs[1].as_slice()).unwrap();
        let Transaction::Standard(other) = &other else {
            panic!("not a standard transaction")
        };
        let foreign = other
            .intents
            .get(&OFFER_SEGMENT)
            .unwrap()
            .guaranteed_unshielded_offer
            .as_ref()
            .map(|offer| (*offer.signatures.iter().next().unwrap()).clone())
            .unwrap();
        let Transaction::Standard(standard) = &mut forged else {
            panic!("not a standard transaction")
        };
        let mut intent = (*standard.intents.get(&OFFER_SEGMENT).unwrap()).clone();
        let mut offer = (*intent.guaranteed_unshielded_offer.clone().unwrap()).clone();
        offer.signatures = vec![foreign; offer.inputs.len()].into();
        intent.guaranteed_unshielded_offer = Some(Sp::new(offer));
        standard.intents = standard.intents.insert(OFFER_SEGMENT, intent);
        let mut bytes = Vec::new();
        tagged_serialize(&forged, &mut bytes).unwrap();
        let first = inputs(&reference, &reference["cases"][0]);
        let reason = check_well_formed(bytes, first.network, first.parameters, first.now)
            .unwrap_err()
            .to_string();
        assert!(reason.contains("signature verification failed"), "{reason}");
    }
}
