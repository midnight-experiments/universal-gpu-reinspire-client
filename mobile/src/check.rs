//! The library's views for the cross-checks against the web wallet (feature `check`; not in the iOS build). Every value
//! is a string or a number: bytes in hex, field elements as 32 bytes little-endian in hex, large integers in decimal.
//!
//! - **Wallets** (`view`): `wallet-check` prints it, and `tests/web_wallet.rs` compares it with the web wallet's values,
//!   read in Node from `keysFromSecret`, `addressesOf` and the ledger package `@midnightntwrk/ledger-v9` 1.0.1. The
//!   input names test secrets (fixed test patterns, never a real wallet's), a coin, and a Night output with its
//!   generations; for each secret the view holds the keys, the addresses on each network, the wallet identifier, the
//!   coin's commitment and nullifier, and for a wallet with a Dust key the Night's first Dust coin, its commitment and
//!   nullifier, and for each generation the generation value, the coin's value at `now`, and its successor after a
//!   spend.
//! - **Transfers** (`transfer_view`): `transfer-check` prints it, and `tests/transfer.rs` compares it with the web
//!   wallet's, made by `tests/node/transfer-reference.mts` into `tests/transfer/reference.json`. The input is a
//!   synthetic chain's public data for a made-up wallet (its coins with their paths, its Dust coin with its two paths,
//!   the ledger parameters, the time; several Dust chains as `dustChains`) and the transfers asked for, each with the seed of the randomness the ledger
//!   draws (`StreamRng`); the view is each transfer's unproved transaction and review. The transactions are made from
//!   made-up keys only, so they are not secrets.
//! - **Unshielded transfers** (`unshielded_view`): `unshielded-check` prints it, and `tests/unshielded.rs` compares it
//!   with the web wallet's, made by `tests/node/unshielded-reference.mts` into `tests/unshielded/reference.json`. The
//!   input is the same kind of synthetic chain's public data, with the wallet's unshielded outputs in place of its
//!   coins; the view is each transfer's unproved transaction and review.

use crate::transfer::draft_transfer_with;
use crate::unshielded::draft_unshielded_transfer_with;
use crate::{
    DustFee, DustGenerationInfo, DustParameters, PsError, QualifiedDustOutput, ShieldedCoin, ShieldedSpend,
    SpendableCoin, SpendableOutput, TransferDraft, TransferRequest, UnshieldedSpend, UnshieldedTransferDraft,
    WalletKeys, coin_commitment, coin_nullifier, dust_commitment, dust_first_nonce, dust_generation_value,
    dust_nullifier, failed, successor_dust_utxo, to_hex, updated_value,
};
use rand::{CryptoRng, RngCore};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, PsError> {
    value[name]
        .as_str()
        .ok_or_else(|| failed(format!("the input has no text {name}")))
}

fn number(value: &Value, name: &str) -> Result<u64, PsError> {
    value[name]
        .as_u64()
        .ok_or_else(|| failed(format!("the input has no number {name}")))
}

fn bytes(value: &Value, name: &str) -> Result<Vec<u8>, PsError> {
    hex::decode(text(value, name)?).map_err(|_| failed(format!("{name} is not hex")))
}

fn output_json(output: &QualifiedDustOutput) -> Value {
    json!({
        "initialValue": output.initial_value,
        "owner": to_hex(&output.owner),
        "nonce": to_hex(&output.nonce),
        "seq": output.seq,
        "ctime": output.ctime,
        "backingNight": to_hex(&output.backing_night),
        "mtIndex": output.mt_index,
    })
}

/// The view of every secret of `input` (the cross-check's input; see the module's description).
pub fn view(input: &Value) -> Result<Value, PsError> {
    let networks: Vec<String> = input["networks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str().map(String::from))
        .collect();
    let coin_input = &input["coin"];
    let coin = ShieldedCoin {
        nonce: bytes(coin_input, "nonce")?,
        token_type: bytes(coin_input, "type")?,
        value: text(coin_input, "value")?.into(),
    };
    let night = &input["night"];
    let parameters_input = &night["parameters"];
    let parameters = DustParameters {
        night_dust_ratio: number(parameters_input, "nightDustRatio")?,
        generation_decay_rate: number(parameters_input, "generationDecayRate")? as u32,
        dust_grace_period_seconds: number(parameters_input, "dustGracePeriodSeconds")?,
    };
    let mut wallets = Vec::new();
    for secret in input["secrets"].as_array().into_iter().flatten() {
        let secret = secret.as_str().ok_or_else(|| failed("a secret is not text"))?;
        let keys = WalletKeys::from_secret(secret.to_string())?;
        let mut addresses = Map::new();
        for network in &networks {
            let a = keys.addresses(network.clone())?;
            addresses.insert(
                network.clone(),
                json!({ "shielded": a.shielded, "unshielded": a.unshielded, "dust": a.dust }),
            );
        }
        let dust = match keys.dust_public_key() {
            None => Value::Null,
            Some(owner) => dust_view(night, &owner, &keys, &parameters)?,
        };
        wallets.push(json!({
            "coinPublicKey": to_hex(&keys.coin_public_key()),
            "encryptionPublicKey": to_hex(&keys.encryption_public_key()),
            "dustPublicKey": keys.dust_public_key().map(|k| to_hex(&k)),
            "unshieldedAddress": keys.unshielded_address().map(|a| to_hex(&a)),
            "walletId": keys.wallet_id(),
            "addresses": addresses,
            "coinCommitment": to_hex(&coin_commitment(coin.clone(), keys.coin_public_key())?),
            "coinNullifier": to_hex(&coin_nullifier(coin.clone(), keys.clone())?),
            "dust": dust,
        }));
    }
    Ok(json!({ "wallets": wallets }))
}

fn dust_view(
    night: &Value,
    owner: &[u8],
    keys: &Arc<WalletKeys>,
    parameters: &DustParameters,
) -> Result<Value, PsError> {
    let backing_night = bytes(night, "initialNonce")?;
    let ctime = number(night, "ctime")?;
    let now = number(night, "now")?;
    let first_nonce = dust_first_nonce(backing_night.clone(), owner.to_vec())?;
    let first = QualifiedDustOutput {
        initial_value: text(night, "initialValue")?.into(),
        owner: owner.to_vec(),
        nonce: first_nonce.clone(),
        seq: 0,
        ctime,
        backing_night: backing_night.clone(),
        mt_index: number(night, "mtIndex")?,
    };
    let mut generations = Vec::new();
    for dtime in night["dtimes"].as_array().into_iter().flatten() {
        let generation = DustGenerationInfo {
            value: text(night, "value")?.into(),
            owner: owner.to_vec(),
            nonce: backing_night.clone(),
            dtime: dtime.as_u64(),
        };
        let successor = successor_dust_utxo(
            first.clone(),
            now,
            text(night, "fee")?.into(),
            number(night, "newIndex")?,
            generation.clone(),
            keys.clone(),
            parameters.clone(),
        )?;
        generations.push(json!({
            "dtime": dtime,
            "generationValue": to_hex(&dust_generation_value(generation.clone())?),
            "updatedValue": updated_value(ctime, first.initial_value.clone(), generation.clone(), now, parameters.clone())?,
            "perSecond": updated_value(now, "0".into(), generation.clone(), now + 1, parameters.clone())?,
            "successor": output_json(&successor),
            "successorCommitment": to_hex(&dust_commitment(successor.clone())?),
            "successorNullifier": to_hex(&dust_nullifier(successor, keys.clone())?),
        }));
    }
    Ok(json!({
        "firstNonce": to_hex(&first_nonce),
        "firstCommitment": to_hex(&dust_commitment(first.clone())?),
        "firstNullifier": to_hex(&dust_nullifier(first, keys.clone())?),
        "generations": generations,
    }))
}

// ---- Transfers ----

/// The randomness of a test: a stream of bytes, block i being SHA-256(seed ‖ i as 8 bytes little-endian), consumed in
/// order whatever is asked (`next_u32` takes 4 bytes, `next_u64` 8, little-endian), as the system's random source
/// (`OsRng`) answers the ledger. `tests/node/transfer-reference.mts` gives the web wallet's package the same stream
/// through `crypto.getRandomValues`, so both draw the same bytes for the same calls. For tests only: it is marked
/// `CryptoRng` to be accepted by the ledger, and anyone who knows the seed knows every byte.
pub struct StreamRng {
    seed: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
    /// The size of each request, in order: what the ledger asked for.
    pub requests: Vec<usize>,
}

impl StreamRng {
    pub fn new(seed: [u8; 32]) -> Self {
        StreamRng {
            seed,
            counter: 0,
            block: [0; 32],
            used: 32,
            requests: Vec::new(),
        }
    }

    fn take(&mut self, dest: &mut [u8]) {
        self.requests.push(dest.len());
        for byte in dest.iter_mut() {
            if self.used == self.block.len() {
                let mut hash = Sha256::new();
                hash.update(self.seed);
                hash.update(self.counter.to_le_bytes());
                self.block = hash.finalize().into();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }
}

impl RngCore for StreamRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.take(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.take(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.take(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.take(dest);
        Ok(())
    }
}

impl CryptoRng for StreamRng {}

fn hex_list(value: &Value, name: &str) -> Result<Vec<Vec<u8>>, PsError> {
    value[name]
        .as_array()
        .ok_or_else(|| failed(format!("the input has no list {name}")))?
        .iter()
        .map(|v| {
            v.as_str()
                .and_then(|s| hex::decode(s).ok())
                .ok_or_else(|| failed(format!("{name} holds a value that is not hex")))
        })
        .collect()
}

fn dust_parameters(value: &Value) -> Result<DustParameters, PsError> {
    Ok(DustParameters {
        night_dust_ratio: number(value, "nightDustRatio")?,
        generation_decay_rate: number(value, "generationDecayRate")? as u32,
        dust_grace_period_seconds: number(value, "dustGracePeriodSeconds")?,
    })
}

/// The shielded side of a transfer input: the coins at `positions`, in that order, from the input's coins.
pub fn shielded_spend(input: &Value, positions: &[u64]) -> Result<ShieldedSpend, PsError> {
    let shielded = &input["shielded"];
    let all = shielded["coins"]
        .as_array()
        .ok_or_else(|| failed("the input has no coins"))?;
    let mut coins = Vec::new();
    for position in positions {
        let coin = all
            .iter()
            .find(|c| c["position"].as_u64() == Some(*position))
            .ok_or_else(|| failed(format!("the input has no coin at position {position}")))?;
        coins.push(SpendableCoin {
            coin: ShieldedCoin {
                nonce: bytes(coin, "nonce")?,
                token_type: bytes(coin, "type")?,
                value: text(coin, "value")?.into(),
            },
            position: *position,
            siblings: hex_list(coin, "siblings")?,
        });
    }
    Ok(ShieldedSpend {
        coins,
        root: bytes(shielded, "root")?,
        height: number(shielded, "height")?,
    })
}

/// The Dust chain of a transfer input (`dust`).
pub fn dust_fee(input: &Value) -> Result<DustFee, PsError> {
    dust_chain(&input["dust"])
}

/// Every Dust chain of a transfer input that can pay: `dustChains` when the input lists several, else its one `dust`.
pub fn dust_fees(input: &Value) -> Result<Vec<DustFee>, PsError> {
    match input["dustChains"].as_array() {
        Some(chains) => chains.iter().map(dust_chain).collect(),
        None => Ok(vec![dust_fee(input)?]),
    }
}

/// The Dust chains that can pay for `case` of a transfer input: the case's own `dustChains` when it lists them, else
/// the input's (`dust_fees`).
pub fn case_dust_fees(input: &Value, case: &Value) -> Result<Vec<DustFee>, PsError> {
    match case["dustChains"].as_array() {
        Some(chains) => chains.iter().map(dust_chain).collect(),
        None => dust_fees(input),
    }
}

/// One Dust chain, as an input writes it.
pub fn dust_chain(dust: &Value) -> Result<DustFee, PsError> {
    let coin = &dust["coin"];
    let generation = &dust["generationInfo"];
    Ok(DustFee {
        coin: QualifiedDustOutput {
            initial_value: text(coin, "initialValue")?.into(),
            owner: bytes(coin, "owner")?,
            nonce: bytes(coin, "nonce")?,
            seq: number(coin, "seq")? as u32,
            ctime: number(coin, "ctime")?,
            backing_night: bytes(coin, "backingNight")?,
            mt_index: number(coin, "mtIndex")?,
        },
        generation_info: DustGenerationInfo {
            value: text(generation, "value")?.into(),
            owner: bytes(generation, "owner")?,
            nonce: bytes(generation, "nonce")?,
            dtime: generation["dtime"].as_u64(),
        },
        generation_index: number(dust, "generationIndex")?,
        commitment_siblings: hex_list(dust, "commitmentSiblings")?,
        generation_siblings: hex_list(dust, "generationSiblings")?,
        commitment_root: bytes(dust, "commitmentRoot")?,
        generation_root: bytes(dust, "generationRoot")?,
        height: number(dust, "height")?,
        block_time: number(dust, "blockTime")?,
        parameters: dust_parameters(&dust["parameters"])?,
    })
}

/// A case's request.
pub fn transfer_request(case: &Value) -> Result<TransferRequest, PsError> {
    let request = &case["request"];
    Ok(TransferRequest {
        token_type: bytes(request, "type")?,
        amount: text(request, "amount")?.into(),
        to: text(request, "to")?.into(),
    })
}

/// The positions of a case's coins.
pub fn case_coins(case: &Value) -> Result<Vec<u64>, PsError> {
    case["coins"]
        .as_array()
        .ok_or_else(|| failed("a case has no coins"))?
        .iter()
        .map(|p| p.as_u64().ok_or_else(|| failed("a coin's position is not a number")))
        .collect()
}

/// A case's transfer, its randomness from `rng`.
pub fn draft_case<R: rand::Rng + CryptoRng>(
    input: &Value,
    case: &Value,
    rng: &mut R,
) -> Result<TransferDraft, PsError> {
    let keys = WalletKeys::from_secret(text(input, "secret")?.into())?;
    draft_transfer_with(
        &keys,
        &shielded_spend(input, &case_coins(case)?)?,
        &case_dust_fees(input, case)?,
        text(input, "network")?,
        &transfer_request(case)?,
        &bytes(input, "ledgerParameters")?,
        number(input, "now")?,
        rng,
    )
}

/// A draft as the web wallet's reference writes it.
pub fn draft_json(draft: &TransferDraft) -> Value {
    let r = &draft.review;
    json!({
        "transaction": to_hex(&draft.transaction),
        "review": {
            "tokenType": to_hex(&r.token_type),
            "amount": r.amount,
            "to": r.to,
            "inputs": r.inputs.iter().map(|i| json!({
                "position": i.position,
                "value": i.value,
                "nullifier": to_hex(&i.nullifier),
            })).collect::<Vec<_>>(),
            "paymentCommitment": to_hex(&r.payment_commitment),
            "change": r.change,
            "changeCommitment": r.change_commitment.as_ref().map(|c| to_hex(c)),
            "rootHeight": r.root_height,
            "root": to_hex(&r.root),
            "fee": r.fee,
            "feeRounds": r.fee_rounds,
            "feeChains": shares_json(&r.fee_chains),
            "dustHeight": r.dust_height,
            "dustTime": r.dust_time,
            "goodUntil": r.good_until,
            "ttl": r.ttl,
        },
    })
}

/// The chains that pay a fee, as the web wallet's reference writes them: `[{ chain, pays }]`, in the order taken.
pub fn shares_json(shares: &[crate::FeeShare]) -> Value {
    shares
        .iter()
        .map(|s| json!({ "chain": s.chain, "pays": s.pays }))
        .collect()
}

/// Each case of `input` drafted with its seed's stream: `{ "cases": [{ transaction, review }] }`.
pub fn transfer_view(input: &Value) -> Result<Value, PsError> {
    let mut cases = Vec::new();
    for case in input["cases"].as_array().into_iter().flatten() {
        let seed = crate::bytes32(&bytes(case, "seed")?, "a case's seed")?;
        let draft = draft_case(input, case, &mut StreamRng::new(seed))?;
        cases.push(draft_json(&draft));
    }
    Ok(json!({ "cases": cases }))
}

/// The unshielded side of an unshielded transfer input for a transfer of `token_type`: the input's outputs of that type,
/// in their order, as the web wallet's `spendable(type)` gives them, and their height.
pub fn unshielded_spend(input: &Value, token_type: &[u8]) -> Result<UnshieldedSpend, PsError> {
    let unshielded = &input["unshielded"];
    let outputs = unshielded["outputs"]
        .as_array()
        .ok_or_else(|| failed("the input has no unshielded outputs"))?
        .iter()
        .map(|output| {
            Ok(SpendableOutput {
                intent_hash: bytes(output, "intentHash")?,
                output_no: u32::try_from(number(output, "outputNo")?)
                    .map_err(|_| failed("an output number does not fit in 32 bits"))?,
                token_type: bytes(output, "type")?,
                value: text(output, "value")?.into(),
                height: number(output, "height")?,
            })
        })
        .filter(|output| !matches!(output, Ok(o) if o.token_type != token_type))
        .collect::<Result<Vec<_>, PsError>>()?;
    Ok(UnshieldedSpend {
        outputs,
        height: number(unshielded, "height")?,
    })
}

/// A case's unshielded transfer, its randomness from `rng`.
pub fn draft_unshielded_case<R: rand::Rng + CryptoRng>(
    input: &Value,
    case: &Value,
    rng: &mut R,
) -> Result<UnshieldedTransferDraft, PsError> {
    let keys = WalletKeys::from_secret(text(input, "secret")?.into())?;
    let request = transfer_request(case)?;
    draft_unshielded_transfer_with(
        &keys,
        &unshielded_spend(input, &request.token_type)?,
        &case_dust_fees(input, case)?,
        text(input, "network")?,
        &request,
        &bytes(input, "ledgerParameters")?,
        number(input, "now")?,
        rng,
    )
}

/// An unshielded draft as the web wallet's reference writes it.
pub fn unshielded_draft_json(draft: &UnshieldedTransferDraft) -> Value {
    let r = &draft.review;
    json!({
        "transaction": to_hex(&draft.transaction),
        "review": {
            "tokenType": to_hex(&r.token_type),
            "amount": r.amount,
            "to": r.to,
            "outputs": r.outputs.iter().map(|o| json!({
                "intentHash": to_hex(&o.intent_hash),
                "outputNo": o.output_no,
                "value": o.value,
            })).collect::<Vec<_>>(),
            "change": r.change,
            "syncedHeight": r.synced_height,
            "fee": r.fee,
            "feeRounds": r.fee_rounds,
            "feeChains": shares_json(&r.fee_chains),
            "dustHeight": r.dust_height,
            "dustTime": r.dust_time,
            "goodUntil": r.good_until,
            "ttl": r.ttl,
        },
    })
}

/// Each case of an unshielded transfer input drafted with its seed's stream: `{ "cases": [{ transaction, review }] }`.
pub fn unshielded_view(input: &Value) -> Result<Value, PsError> {
    let mut cases = Vec::new();
    for case in input["cases"].as_array().into_iter().flatten() {
        let seed = crate::bytes32(&bytes(case, "seed")?, "a case's seed")?;
        let draft = draft_unshielded_case(input, case, &mut StreamRng::new(seed))?;
        cases.push(unshielded_draft_json(&draft));
    }
    Ok(json!({ "cases": cases }))
}

/// The ledger's verdict on a dApp's contract calls (`circuit-check verify`, `tests/circuits.rs`): a blank state of
/// `network` takes `deploy`, then each of `calls` is checked well formed against it, its contract proof verified
/// against the verifier key the deploy stored. Balancing is not enforced (a test wallet pays no fee); everything else
/// is (`WellFormedStrictness::default()`). The ledger is this library's own, built with proof verification (its default
/// features); the ledger's npm package is built without it, so its `wellFormed` takes any contract proof. Each
/// transaction is a proved, bound one, as submitted; `seconds` is the block time, seconds since 1970. Gives, for each
/// call, nothing when the ledger takes it, or its refusal.
pub fn contract_call_verdicts(
    network: &str,
    deploy: &[u8],
    calls: &[Vec<u8>],
    seconds: u64,
) -> Result<Vec<Option<String>>, PsError> {
    use base_crypto::time::Timestamp;
    use ledger::semantics::{TransactionContext, TransactionResult};
    use ledger::structure::{LedgerState, ProofMarker, Signature, Transaction};
    use ledger::verify::WellFormedStrictness;
    use storage::db::InMemoryDB;
    use transient_crypto::commitment::PureGeneratorPedersen;
    type Proved = Transaction<Signature, ProofMarker, PureGeneratorPedersen, InMemoryDB>;

    let read = |bytes: &[u8]| {
        serialize::tagged_deserialize::<Proved>(&mut &bytes[..])
            .map_err(|e| failed(format!("not a proved, bound transaction: {e}")))
    };
    let tblock = Timestamp::from_secs(seconds);
    let mut strictness = WellFormedStrictness::default();
    strictness.enforce_balancing = false;
    let blank = LedgerState::<InMemoryDB>::new(network);
    let deployed = read(deploy)?
        .well_formed(&blank, strictness, tblock)
        .map_err(|e| failed(format!("the deploy is not well formed: {e:?}")))?;
    let mut context = TransactionContext {
        ref_state: blank.clone(),
        block_context: Default::default(),
        whitelist: None,
    };
    context.block_context.tblock = tblock;
    context.block_context.last_block_time = Timestamp::from_secs(seconds.saturating_sub(6));
    let (state, result) = blank.apply(&deployed, &context);
    if !matches!(result, TransactionResult::Success(_)) {
        return Err(failed(format!("the deploy did not apply: {result:?}")));
    }
    calls
        .iter()
        .map(|call| {
            Ok(read(call)?
                .well_formed(&state, strictness, tblock)
                .err()
                .map(|e| format!("{e:?}")))
        })
        .collect()
}
