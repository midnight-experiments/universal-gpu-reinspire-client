//! Paying the fee of a dApp's transaction (`balance.rs`): the example dApp's counter deploy and `increment` call, as
//! midnight-js handed them to `balanceUnsealedTransaction` (`circuits/reference.json`, `unbalanced`, written by
//! `tests/node/circuit-reference.mts` on the network `local-test` with its clock at the transfer fixture's time), paid
//! from the Dust coin of the transfer reference's made-up wallet (`transfer/reference.json`, on the synthetic chain of
//! `transfer/state.bin`). Nothing here is a real wallet's.
//!
//! With the proving material (`PS_CLIENT_MATERIAL`, as `tests/unshielded.rs`), the fee intents are proved, sealed and
//! checked, and the ledger verifies them against the synthetic chain: the deploy, its Dust spend's proof verified
//! against the chain's Dust roots and balancing enforced, applies; the call, its contract proof verified against the
//! verifier key the deploy stored, is well formed on the state after it.

use ps_client::check::dust_fee;
use ps_client::{
    BalanceError, DappTransactionReading, DustFee, FeeShare, WalletKeys, check_dapp_balance, draft_dapp_fee,
    read_dapp_transaction, seal_dapp_balance,
};
use serde_json::Value;
use std::sync::Arc;

fn json(path: &str) -> Value {
    let file = format!("{}/tests/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
}

/// The transfer reference: the wallet, its Dust coin, the ledger parameters and the time.
fn wallet() -> Value {
    json("transfer/reference.json")
}

/// The dApp's deploy and call, proved and unbound.
fn dapp() -> (Vec<u8>, Vec<u8>) {
    let circuits = json("circuits/reference.json");
    assert_eq!(circuits["network"], "local-test");
    let unbalanced = circuits["unbalanced"].as_array().unwrap();
    (
        hex::decode(unbalanced[0].as_str().unwrap()).unwrap(),
        hex::decode(unbalanced[1].as_str().unwrap()).unwrap(),
    )
}

fn keys(wallet: &Value) -> Arc<WalletKeys> {
    WalletKeys::from_secret(wallet["secret"].as_str().unwrap().into()).unwrap()
}

fn parameters(wallet: &Value) -> Vec<u8> {
    hex::decode(wallet["ledgerParameters"].as_str().unwrap()).unwrap()
}

fn now(wallet: &Value) -> u64 {
    wallet["now"].as_u64().unwrap()
}

fn refusal(result: Result<impl std::fmt::Debug, BalanceError>) -> (String, String) {
    match result {
        Err(BalanceError::Refused { code, reason }) => (code, reason),
        Ok(made) => panic!("not refused: {made:?}"),
    }
}

/// What the web wallet's `contentsOf`, `tokenImbalances` and `freeSegment` find: the deploy at segment 1 (where
/// `Transaction.fromParts` puts an intent), the call at a segment of its own from 2 up, neither owing a token but
/// Dust.
#[test]
fn the_dapps_deploy_and_call_are_read_as_the_web_wallet_reads_them() {
    let (deploy, call) = dapp();
    let at = now(&wallet());
    let read_deploy: DappTransactionReading = read_dapp_transaction(deploy, "local-test".into()).unwrap();
    assert_eq!(read_deploy.deploys.len(), 1);
    assert_eq!(read_deploy.deploys[0].len(), 64);
    assert!(read_deploy.calls.is_empty());
    assert_eq!(read_deploy.maintenance_updates, 0);
    assert!(read_deploy.imbalances.is_empty(), "{:?}", read_deploy.imbalances);
    assert_eq!(read_deploy.free_segment, Some(2));
    assert!(read_deploy.earliest_ttl.unwrap() > at);

    let read_call = read_dapp_transaction(call, "local-test".into()).unwrap();
    assert!(read_call.deploys.is_empty());
    assert_eq!(read_call.calls.len(), 1);
    assert_eq!(read_call.calls[0].address, read_deploy.deploys[0]);
    assert_eq!(read_call.calls[0].entry_point, "increment");
    assert!(read_call.imbalances.is_empty(), "{:?}", read_call.imbalances);
    assert_eq!(read_call.free_segment, Some(1));
}

/// The refusals of the web wallet's `readProven` and `draftBalance`, with its codes, in its order.
#[test]
fn what_the_web_wallet_refuses_is_refused_with_its_code() {
    let wallet = wallet();
    let (deploy, _) = dapp();
    let dust = dust_fee(&wallet).unwrap();
    let draft = |keys: Arc<WalletKeys>, bytes: Vec<u8>, network: &str, dust: Vec<DustFee>, at: u64| {
        draft_dapp_fee(keys, bytes, network.into(), dust, vec![], parameters(&wallet), at)
    };
    let (code, reason) = refusal(read_dapp_transaction(vec![1, 2, 3], "local-test".into()));
    assert_eq!(code, "InvalidRequest");
    assert!(
        reason.starts_with("the transaction is not a proven, unbound ledger 9 transaction: "),
        "{reason}"
    );
    assert_eq!(
        refusal(read_dapp_transaction(deploy.clone(), "preprod".into())),
        (
            "InvalidRequest".into(),
            "the transaction is for the network local-test, and the wallet is set to preprod".into()
        )
    );
    assert_eq!(
        refusal(draft(keys(&wallet), deploy.clone(), "local-test", vec![], now(&wallet))),
        (
            "InsufficientFunds".into(),
            "no Dust coin of this wallet can pay a fee now: each is waiting for a sync to read its paths, or pays a \
             transaction already handed out"
                .into()
        )
    );
    // A minute in hand before the chain stops taking a spend dated at the Dust sync's block time.
    let late = dust.block_time + dust.parameters.dust_grace_period_seconds - 59;
    assert_eq!(
        refusal(draft(
            keys(&wallet),
            deploy.clone(),
            "local-test",
            vec![dust.clone()],
            late
        )),
        (
            "InternalError".into(),
            "the Dust paths are of 2026-12-02T00:00:20.000Z, too old for the chain to take a spend dated then: sync \
             again"
                .into()
        )
    );
    let zswap_seed = WalletKeys::from_secret("07".repeat(32)).unwrap();
    assert_eq!(
        refusal(draft(
            zswap_seed,
            deploy.clone(),
            "local-test",
            vec![dust.clone()],
            now(&wallet)
        )),
        (
            "InternalError".into(),
            "the wallet was opened from a Zswap seed: it has no Dust key to pay a fee".into()
        )
    );
    // Garbage, before any of the wallet's own checks.
    assert_eq!(
        refusal(draft(keys(&wallet), vec![0; 8], "local-test", vec![], now(&wallet))).0,
        "InvalidRequest"
    );
}

/// A draft: the fee's intent at the free segment, priced, its figures public; the intent's own bytes go to the prover.
#[test]
fn the_fee_is_drafted_at_the_free_segment_from_the_dust_coin_given() {
    let wallet = wallet();
    let (deploy, call) = dapp();
    let dust = dust_fee(&wallet).unwrap();
    let at = now(&wallet);
    for (bytes, segment) in [(deploy, 2u16), (call, 1u16)] {
        let made = draft_dapp_fee(
            keys(&wallet),
            bytes,
            "local-test".into(),
            vec![dust.clone()],
            vec![],
            parameters(&wallet),
            at,
        )
        .unwrap();
        let r = &made.review;
        assert_eq!(r.segment, segment);
        // Neither carries Dust of its own: the chain pays the whole fee.
        assert_eq!(r.carried, "0");
        assert_eq!(
            r.fee_chains,
            [FeeShare {
                chain: dust.generation_index,
                pays: r.fee.clone()
            }]
        );
        assert_eq!((r.dust_height, r.dust_time), (dust.height, dust.block_time));
        assert_eq!(
            r.good_until,
            dust.block_time + dust.parameters.dust_grace_period_seconds
        );
        assert_eq!(r.ttl, at + 30 * 60);
        assert!(r.fee.parse::<u128>().unwrap() > 0);
        assert!((1..=6).contains(&r.fee_rounds));
        assert!(!made.balancing.is_empty());
        assert!(
            !format!("{made:?}").contains(&hex::encode(&made.balancing[..16])),
            "Debug shows no bytes"
        );
    }
}

#[cfg(feature = "prover")]
mod prover {
    use super::*;
    use base_crypto::time::Timestamp;
    use ledger::semantics::{TransactionContext, TransactionResult};
    use ledger::structure::{LedgerParameters, LedgerState, ProofMarker, Signature, Transaction};
    use ledger::verify::WellFormedStrictness;
    use ps_client::{MaterialFile, ProvingMaterial, prove_unsealed, proving_material_files};
    use serialize::tagged_deserialize;
    use storage::db::InMemoryDB;
    use transient_crypto::commitment::PureGeneratorPedersen;

    type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

    fn material() -> Arc<ProvingMaterial> {
        let folder = std::env::var("PS_CLIENT_MATERIAL").expect("PS_CLIENT_MATERIAL names the material's folder");
        let files = proving_material_files()
            .into_iter()
            .filter(|file| file.name.starts_with("dust/") || file.name.starts_with("bls_"))
            .map(|file| MaterialFile {
                bytes: std::fs::read(format!("{folder}/{}", file.name)).unwrap(),
                name: file.name,
            })
            .collect();
        ProvingMaterial::new(files).unwrap()
    }

    /// Drafted, proved, sealed and checked as the app does it; then what the node does: well formed with the ledger's
    /// default strictness (every proof verified, the Dust spend's against the chain's roots, balancing enforced).
    fn balanced(wallet: &Value, bytes: Vec<u8>, material: &Arc<ProvingMaterial>) -> (Vec<u8>, u128) {
        let at = now(wallet);
        let made = draft_dapp_fee(
            keys(wallet),
            bytes.clone(),
            "local-test".into(),
            vec![dust_fee(wallet).unwrap()],
            vec![],
            parameters(wallet),
            at,
        )
        .unwrap();
        let proved = prove_unsealed(made.balancing.into(), material.clone(), 4).unwrap();
        let fee: u128 = made.review.fee.parse().unwrap();
        let sealed =
            seal_dapp_balance(bytes, proved, made.review.fee, "local-test".into(), parameters(wallet)).unwrap();
        check_dapp_balance(
            keys(wallet),
            sealed.transaction.clone(),
            vec![],
            "local-test".into(),
            parameters(wallet),
            at,
        )
        .unwrap();
        assert_eq!(sealed.hash.len(), 64);
        assert!(sealed.earliest_ttl <= made.review.ttl);
        (sealed.transaction, fee)
    }

    #[test]
    #[ignore = "proves two fee intents: needs the proving material in PS_CLIENT_MATERIAL"]
    fn the_deploy_and_the_call_balanced_are_taken_by_the_ledger_on_the_synthetic_chain() {
        let wallet = wallet();
        let material = material();
        let state: LedgerState<InMemoryDB> = tagged_deserialize(
            &mut std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/transfer/state.bin"))
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let seconds = wallet["tblock"].as_u64().unwrap();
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
        let params: LedgerParameters = tagged_deserialize(&mut parameters(&wallet).as_slice()).unwrap();
        let (deploy, call) = dapp();

        let (bytes, fee) = balanced(&wallet, deploy, &material);
        let tx: Proved = tagged_deserialize(&mut bytes.as_slice()).unwrap();
        assert!(tx.fees(&params, true).unwrap() <= fee);
        let verified = tx
            .well_formed(&state, WellFormedStrictness::default(), tblock)
            .unwrap_or_else(|e| panic!("the balanced deploy: {e:?}"));
        let (after, result) = state.apply(&verified, &context);
        assert!(
            matches!(result, TransactionResult::Success(_)),
            "the balanced deploy: {result:?}"
        );

        // One byte of the fee's Dust proof changed: refused.
        let mut changed = bytes.clone();
        let at = changed.len() - 200;
        changed[at] ^= 1;
        if let Ok(tx) = tagged_deserialize::<Proved>(&mut changed.as_slice()) {
            assert!(tx.well_formed(&state, WellFormedStrictness::default(), tblock).is_err());
        }

        // The call, its fee paid by the same coin (the chain's only one): well formed on the state the deploy left,
        // where its contract proof is verified against the stored verifier key. Applying it would spend the coin twice.
        let (bytes, fee) = balanced(&wallet, call, &material);
        let tx: Proved = tagged_deserialize(&mut bytes.as_slice()).unwrap();
        assert!(tx.fees(&params, true).unwrap() <= fee);
        tx.well_formed(&after, WellFormedStrictness::default(), tblock)
            .unwrap_or_else(|e| panic!("the balanced call: {e:?}"));
    }
}

/// Ledger parameters whose prices are 0 give a fee of 0, which nothing carried already covers: no Dust chain is taken
/// and no intent is made, and the dApp's transaction is handed on as it is, as midnight-wallet hands it on with an
/// empty balancing transaction. Sealed alone (an empty proved fee) and checked.
#[test]
fn a_fee_of_0_takes_no_chain_and_the_transaction_is_handed_on() {
    use base_crypto::cost_model::FixedPoint;
    use ledger::structure::LedgerParameters;
    use serialize::{tagged_deserialize, tagged_serialize};

    let wallet = wallet();
    let (deploy, _) = dapp();
    let mut free: LedgerParameters = tagged_deserialize(&mut parameters(&wallet).as_slice()).unwrap();
    free.fee_prices.overall_price = FixedPoint::ZERO;
    let mut bytes = Vec::new();
    tagged_serialize(&free, &mut bytes).unwrap();
    let made = draft_dapp_fee(
        keys(&wallet),
        deploy.clone(),
        "local-test".into(),
        vec![dust_fee(&wallet).unwrap()],
        vec![],
        bytes.clone(),
        now(&wallet),
    )
    .unwrap();
    let r = &made.review;
    assert_eq!((r.fee.as_str(), r.carried.as_str(), r.fee_rounds), ("0", "0", 0));
    assert!(r.fee_chains.is_empty());
    assert!(made.balancing.is_empty());
    let sealed = seal_dapp_balance(deploy, Vec::new(), r.fee.clone(), "local-test".into(), bytes.clone()).unwrap();
    check_dapp_balance(keys(&wallet), sealed.transaction, vec![], "local-test".into(), bytes, now(&wallet)).unwrap();
}
