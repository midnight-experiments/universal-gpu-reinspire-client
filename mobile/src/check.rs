//! The library's view of wallets for the cross-check against the web wallet (feature `check`; not in the iOS build).
//! `wallet-check` prints it, and `tests/web_wallet.rs` compares it with the web wallet's values, read in Node from
//! `keysFromSecret`, `addressesOf` and the ledger package `@midnightntwrk/ledger-v9` 1.0.1.
//!
//! The input names test secrets (fixed test patterns, never a real wallet's), a coin, and a Night output with its
//! generations; for each secret the view holds the keys, the addresses on each network, the wallet identifier, the
//! coin's commitment and nullifier, and for a wallet with a Dust key the Night's first Dust coin, its commitment and
//! nullifier, and for each generation the generation value, the coin's value at `now`, and its successor after a spend.
//! Every value is a string: bytes in hex, field elements as 32 bytes little-endian in hex, integers in decimal.

use crate::{
    DustGenerationInfo, DustParameters, PsError, QualifiedDustOutput, ShieldedCoin, WalletKeys, coin_commitment,
    coin_nullifier, dust_commitment, dust_first_nonce, dust_generation_value, dust_nullifier, failed,
    successor_dust_utxo, to_hex, updated_value,
};
use serde_json::{Map, Value, json};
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
