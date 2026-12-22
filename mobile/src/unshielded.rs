//! An unshielded transfer, built as the web wallet's `draftTransfer` builds one with kind `unshielded`
//! (`src/send/transfer.ts`, `unshielded.ts` and `dust.ts` of `umbra-web-client`), up to the unproved transaction:
//!
//! 1. **The outputs and the signature**: the wallet's outputs that pay the amount (`chooseOutputs`: the smallest one that
//!    holds it, else the largest first until they do), spent in an intent's guaranteed unshielded offer at segment 1,
//!    with the payment to the recipient and the change back to the wallet's own address (none when the outputs hold the
//!    amount exactly); the offer's inputs and outputs are sorted, as `UnshieldedOffer.new` sorts them. The intent is
//!    valid for 30 minutes. Each input is signed by the wallet's Night key with one signature over the intent's
//!    signature data for segment 1, made once and checked against the wallet's verifying key before it is put in
//!    (`signUnshielded`).
//! 2. **The fee**: as a shielded transfer's (see `transfer.rs`), in an intent of its own at segment 2, priced with the
//!    signatures in: one proof a Dust chain taken, its Dust spend's.
//!
//! 3. **The ledger's limit on the time to dismiss** (spec 00099, decision 3): the transaction is priced as the ledger
//!    prices it, and one that costs more to dismiss than its size allows is refused here, before any proof, with what
//!    one transfer of the token can send. Several NIGHT inputs and outputs reach the limit, since the ledger updates its
//!    Dust generation records for each. The web wallet builds and proves such a transfer and refuses it at its check.
//!
//! The unproved transaction holds the Dust secret key in its Dust spends' proof preimages, as a shielded transfer's does:
//! it goes to the prover (`prove`) and nowhere else. It holds no Night key: the signatures are made here. `prove` and
//! `transactionHash` take it as they take a shielded transfer's, and `checkWellFormed` checks the proved transaction.

use crate::keys::prefix;
use crate::fee::FeeShare;
use crate::transfer::{DustFee, INTENT_TTL_SECONDS, TransferRequest, UnprovenTransaction, pay_fee};
use crate::{PsError, WalletKeys, bytes32, decimal_u128, failed};
use base_crypto::hash::HashOutput;
use base_crypto::time::Timestamp;
use bech32::Bech32m;
use bech32::primitives::decode::CheckedHrpstring;
use coin_structure::coin::{UnshieldedTokenType, UserAddress};
use ledger::error::FeeCalculationError;
use ledger::structure::{
    Intent, IntentHash, LedgerParameters, ProofPreimageMarker, Signature, SignatureVerifyingKey, UnshieldedOffer,
    UtxoOutput, UtxoSpend,
};
use rand::{CryptoRng, Rng};
use serialize::{tagged_deserialize, tagged_serialize};
use std::collections::HashSet;
use std::sync::Arc;
use storage::arena::Sp;
use storage::db::InMemoryDB;
use transient_crypto::commitment::PedersenRandomness;

/// The segment of the intent that holds the unshielded offer, as the web wallet's `UNSHIELDED_SEGMENT`: where
/// `Transaction.fromParts` puts an intent.
const UNSHIELDED_SEGMENT: u16 = 1;
/// The segment of the Dust intent that pays an unshielded transfer's fee, as the web wallet's `FEE_SEGMENT`.
const FEE_SEGMENT: u16 = 2;

/// An unshielded output of the wallet that can be spent now, as UmbraDB's unshielded rows give it.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SpendableOutput {
    /// The hash of the intent that made it, 32 bytes.
    pub intent_hash: Vec<u8>,
    /// Its number among that intent's outputs.
    pub output_no: u32,
    /// Its token type, 32 bytes.
    pub token_type: Vec<u8>,
    /// Base units, a decimal string.
    pub value: String,
    /// The height of the block that made it.
    pub height: u64,
}

/// The unshielded side of a transfer: the wallet's outputs of the request's token type that can be spent now (unspent,
/// and not spent by a transfer sent and not settled yet), in the order the wallet holds them (the order they were
/// made), and the height they are synced to.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct UnshieldedSpend {
    pub outputs: Vec<SpendableOutput>,
    pub height: u64,
}

/// An output the transfer spends, for the review and for marking it spent once the transfer is sent.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SpentOutput {
    /// 32 bytes.
    pub intent_hash: Vec<u8>,
    pub output_no: u32,
    /// Base units, a decimal string.
    pub value: String,
}

/// What a review screen shows, in public values only: the web wallet's `TransferReview` figures of an unshielded draft,
/// and what `payFeeWithDust` returns beside them. Times are seconds since 1970.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct UnshieldedTransferReview {
    pub token_type: Vec<u8>,
    pub amount: String,
    /// The recipient's address, trimmed.
    pub to: String,
    /// The outputs spent, in the order chosen.
    pub outputs: Vec<SpentOutput>,
    /// The change back to this wallet, a decimal string; `nil` when the outputs hold the amount exactly.
    pub change: Option<String>,
    /// The height the outputs are synced to (`UnshieldedSpend.height`).
    pub synced_height: u64,
    /// The fee, in specks (a decimal string), and how many passes the choice of the Dust took.
    pub fee: String,
    pub fee_rounds: u32,
    /// The Dust chains that pay, in the order taken, with what each pays (together the fee); the height and time
    /// their spends are dated at.
    pub fee_chains: Vec<FeeShare>,
    pub dust_height: u64,
    pub dust_time: u64,
    /// Until when the chain takes the transfer: the earlier of the Dust spends' limit (their declared time plus the
    /// grace period) and the intent's time to live.
    pub good_until: u64,
    /// When the transfer's intent stops being valid.
    pub ttl: u64,
}

/// An unshielded transfer built and not proved: the unproved transaction and its review.
#[derive(uniffi::Record, PartialEq, Eq)]
pub struct UnshieldedTransferDraft {
    /// The unproved transaction, the ledger's tagged serialization (the package's
    /// `Transaction.deserialize("signature", "pre-proof", "pre-binding", bytes)` reads it): what the prover takes. **A
    /// secret**: its Dust spends' proof preimages hold the Dust secret key. As for a shielded draft, neither the copies
    /// the bindings make on its way to Swift nor Swift's `Data` are zeroed; `prove` zeroes the copy it receives.
    pub transaction: Vec<u8>,
    pub review: UnshieldedTransferReview,
}

// Not `Clone`, and its `Debug` shows the transaction's length, not its bytes.
impl std::fmt::Debug for UnshieldedTransferDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnshieldedTransferDraft")
            .field(
                "transaction",
                &format_args!("{} bytes, not shown", self.transaction.len()),
            )
            .field("review", &self.review)
            .finish()
    }
}

/// `draftTransfer(platform, keys, shielded, dust, settings, { kind: "unshielded", … }, ledgerParameters, onStep,
/// unshielded)` up to the unproved transaction: outputs of `unshielded` spent, `request.amount` paid to `request.to`
/// (an unshielded address) and the rest returned, signed with the wallet's Night key, the fee paid by the Dust chains of
/// `dust` (every chain that can pay now) that midnight-wallet's choice takes, on network `network_id`. `ledger_parameters` are the parameters in force, serialized (the core's parameters
/// route, as the last sync read it); `now` is the time in seconds since 1970. The intent is valid for 30 minutes from
/// `now`. Refuses, with the reason, as the web wallet does: a wallet with no Dust key or no Night key, an address of
/// another network, an amount that is not positive or more than the outputs hold; and an output of another token type
/// or given twice, no Dust chain, Dust chains not of one Dust sync, Dust paths too old for the chain to take a spend
/// dated then (less than a minute left of the grace period), a fee the chains do not cover; and, before any proof, a transfer that costs more to dismiss
/// than the ledger allows for its size, with any amount one transfer of the token can send (decision 3; the web wallet
/// refuses it at its check, after the proof).
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn draft_unshielded_transfer(
    keys: Arc<WalletKeys>,
    unshielded: UnshieldedSpend,
    dust: Vec<DustFee>,
    network_id: String,
    request: TransferRequest,
    ledger_parameters: Vec<u8>,
    now: u64,
) -> Result<UnshieldedTransferDraft, PsError> {
    let draft = draft_unshielded_transfer_with(
        &keys,
        &unshielded,
        &dust,
        &network_id,
        &request,
        &ledger_parameters,
        now,
        &mut rand::rngs::OsRng,
    )?;
    let Some((took, allowed)) = over_the_dismiss_limit(&draft.transaction, &ledger_parameters)? else {
        return Ok(draft);
    };
    let spent = draft.review.outputs.len();
    let mut transaction = draft.transaction;
    transaction.fill(0);
    let can = match most_one_transfer_sends(
        &keys,
        &unshielded,
        &dust,
        &network_id,
        &request,
        &ledger_parameters,
        now,
        spent,
    )? {
        Some(most) => format!(
            "one transfer can send any amount up to {}",
            amount_text(&request.token_type, most)
        ),
        None => "under the ledger's parameters in force, one transfer cannot spend even one output of this token and \
                 return change"
            .to_string(),
    };
    let outputs = if spent == 1 {
        "1 output".to_string()
    } else {
        format!("{spent} outputs")
    };
    Err(failed(format!(
        "spending {outputs}, this transfer would take {took} to dismiss, more than the {allowed} the ledger allows \
         for its size: {can}"
    )))
}

/// The time the ledger takes to dismiss an unproved transfer and the most its size allows, when it takes longer: the
/// ledger's own check (`cost` with the limit enforced) on the proof-erased transaction, priced as the fee is (the
/// proofs counted at their size), which gives the proved transaction's figures. None when it is within the limit.
fn over_the_dismiss_limit(unproven: &[u8], ledger_parameters: &[u8]) -> Result<Option<(String, String)>, PsError> {
    let transaction: UnprovenTransaction =
        tagged_deserialize(&mut &unproven[..]).map_err(|_| failed("the drafted transaction does not deserialize"))?;
    let parameters: LedgerParameters = tagged_deserialize(&mut &ledger_parameters[..])
        .map_err(|_| failed("the ledger parameters do not deserialize"))?;
    match transaction.erase_proofs().cost(&parameters, true) {
        Ok(_) => Ok(None),
        Err(FeeCalculationError::OutsideTimeToDismiss {
            time_to_dismiss,
            allowed_time_to_dismiss,
            ..
        }) => Ok(Some((
            format!("{time_to_dismiss:?}"),
            format!("{allowed_time_to_dismiss:?}"),
        ))),
        Err(e) => Err(failed(format!("the transfer's cost cannot be computed: {e}"))),
    }
}

/// The most one transfer of the token can send from these outputs, any amount up to it: what the `k` largest outputs
/// hold, for the largest `k` below `spent` (the outputs of the transfer refused) whose transfer with change is drafted
/// within the limit (a transfer of fewer outputs, or of the same ones with no change, costs less to dismiss). None when
/// no transfer of one output with change is.
#[allow(clippy::too_many_arguments)]
fn most_one_transfer_sends(
    keys: &WalletKeys,
    unshielded: &UnshieldedSpend,
    dust: &[DustFee],
    network_id: &str,
    request: &TransferRequest,
    ledger_parameters: &[u8],
    now: u64,
    spent: usize,
) -> Result<Option<u128>, PsError> {
    let mut outputs = unshielded
        .outputs
        .iter()
        .map(|row| Ok((decimal_u128(&row.value, "an output's value")?, row)))
        .collect::<Result<Vec<_>, PsError>>()?;
    // Largest first, as `choose_outputs` takes them.
    outputs.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.height.cmp(&b.1.height))
            .then(a.1.output_no.cmp(&b.1.output_no))
    });
    outputs.reverse();
    for k in (1..spent.min(outputs.len() + 1)).rev() {
        let held = outputs[..k].iter().map(|(value, _)| *value).sum::<u128>();
        if held < 2 {
            continue;
        }
        let trial = UnshieldedSpend {
            outputs: outputs[..k].iter().map(|(_, row)| (*row).clone()).collect(),
            height: unshielded.height,
        };
        let asked = TransferRequest {
            amount: (held - 1).to_string(),
            ..request.clone()
        };
        let Ok(draft) = draft_unshielded_transfer_with(
            keys,
            &trial,
            dust,
            network_id,
            &asked,
            ledger_parameters,
            now,
            &mut rand::rngs::OsRng,
        ) else {
            continue;
        };
        let shape = draft.review.outputs.len() == k && draft.review.change.is_some();
        let within = over_the_dismiss_limit(&draft.transaction, ledger_parameters)?.is_none();
        let mut transaction = draft.transaction;
        transaction.fill(0);
        if shape && within {
            return Ok(Some(held));
        }
    }
    Ok(None)
}

/// An amount as the refusal names it: NIGHT (the token type of 32 zero bytes) in NIGHT, with its 6 decimals; another
/// token in base units.
fn amount_text(token_type: &[u8], value: u128) -> String {
    if token_type.iter().all(|b| *b == 0) {
        let fraction = format!("{:06}", value % 1_000_000);
        let fraction = fraction.trim_end_matches('0');
        let whole = value / 1_000_000;
        if fraction.is_empty() {
            format!("{whole} NIGHT")
        } else {
            format!("{whole}.{fraction} NIGHT")
        }
    } else {
        format!("{value} base units")
    }
}

/// An output read: its value as a number.
struct Output<'a> {
    row: &'a SpendableOutput,
    value: u128,
}

/// `draft_unshielded_transfer` with the randomness the ledger draws (the intents' binding commitments, the signature's
/// auxiliary randomness, the Dust spend's) taken from `rng`. The bindings use the system's random source; a test gives
/// a fixed stream, so two builds of the same inputs are equal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draft_unshielded_transfer_with<R: Rng + CryptoRng + ?Sized>(
    keys: &WalletKeys,
    unshielded: &UnshieldedSpend,
    dust: &[DustFee],
    network_id: &str,
    request: &TransferRequest,
    ledger_parameters: &[u8],
    now: u64,
    rng: &mut R,
) -> Result<UnshieldedTransferDraft, PsError> {
    keys.dust()
        .map_err(|_| failed("the wallet has no Dust key: it cannot pay a fee"))?;
    let (night, own_address) = keys
        .night()
        .map_err(|_| failed("the wallet has no unshielded key: it was opened from a Zswap seed"))?;
    let token_type = bytes32(&request.token_type, "a token type")?;
    let amount = decimal_u128(&request.amount, "the amount")?;
    let ttl = now.saturating_add(INTENT_TTL_SECONDS);

    // The outputs, the payment and the change, in one intent signed before the fee is priced (the signatures are part
    // of what the fee pays for).
    let recipient = decode_unshielded_address(&request.to, network_id)?;
    let mut seen = HashSet::new();
    let mut outputs = Vec::with_capacity(unshielded.outputs.len());
    for row in &unshielded.outputs {
        if row.token_type[..] != token_type[..] {
            return Err(failed("an output to spend is not of the token type asked for"));
        }
        if !seen.insert((bytes32(&row.intent_hash, "an output's intent hash")?, row.output_no)) {
            return Err(failed("an output to spend is given twice"));
        }
        outputs.push(Output {
            row,
            value: decimal_u128(&row.value, "an output's value")?,
        });
    }
    let chosen = choose_outputs(&outputs, amount)?;
    let total = chosen.iter().map(|o| o.value).sum::<u128>();
    let type_ = UnshieldedTokenType(HashOutput(token_type));
    let owner = SignatureVerifyingKey::Schnorr(night.verifying_key());
    let mut spends = chosen
        .iter()
        .map(|o| {
            Ok(UtxoSpend {
                value: o.value,
                owner: owner.clone(),
                type_,
                intent_hash: IntentHash(HashOutput(bytes32(&o.row.intent_hash, "an output's intent hash")?)),
                output_no: o.row.output_no,
            })
        })
        .collect::<Result<Vec<_>, PsError>>()?;
    let change = (amount < total).then(|| total - amount);
    let mut made = vec![UtxoOutput {
        value: amount,
        owner: UserAddress(HashOutput(recipient)),
        type_,
    }];
    if let Some(change) = change {
        made.push(UtxoOutput {
            value: change,
            owner: UserAddress(HashOutput(own_address)),
            type_,
        });
    }
    // `UnshieldedOffer.new(inputs, outputs, [])`: both sorted, no signature yet.
    spends.sort();
    made.sort();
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
    let mut offer = UnshieldedOffer::<Signature, InMemoryDB> {
        inputs: spends.into(),
        outputs: made.into(),
        signatures: vec![].into(),
    };
    intent.guaranteed_unshielded_offer = Some(Sp::new(offer.clone()));

    // `signUnshielded`: one signature over the intent's signature data for its segment (the intent with its offer, the
    // proofs and signatures erased), checked, then put in once for each input.
    let data = intent
        .erase_proofs()
        .erase_signatures()
        .data_to_sign(UNSHIELDED_SEGMENT);
    let signature = night.sign(&mut &mut *rng, &data);
    if !night.verifying_key().verify(&data, &signature) {
        return Err(failed(
            "the signature does not verify against the wallet's unshielded key",
        ));
    }
    offer.add_signatures(vec![Signature::Schnorr(signature); offer.inputs.len()]);
    intent.guaranteed_unshielded_offer = Some(Sp::new(offer));
    let base = UnprovenTransaction::new(
        network_id,
        [(UNSHIELDED_SEGMENT, intent)].into_iter().collect(),
        None,
        storage::storage::HashMap::new(),
    );

    // The fee, from the Dust chains given, in a segment of its own.
    let paid = pay_fee(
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
    Ok(UnshieldedTransferDraft {
        transaction,
        review: UnshieldedTransferReview {
            token_type: token_type.to_vec(),
            amount: amount.to_string(),
            to: request.to.trim().to_string(),
            outputs: chosen
                .iter()
                .map(|o| SpentOutput {
                    intent_hash: o.row.intent_hash.clone(),
                    output_no: o.row.output_no,
                    value: o.value.to_string(),
                })
                .collect(),
            change: change.map(|c| c.to_string()),
            synced_height: unshielded.height,
            fee: paid.fee.to_string(),
            fee_rounds: paid.rounds,
            fee_chains: paid.shares,
            dust_height: paid.dust_height,
            dust_time: paid.dust_time,
            good_until: paid.good_until.min(ttl),
            ttl,
        },
    })
}

/// `decodeUnshieldedAddress(address, network)`: the 32 bytes of an unshielded address of `network`, bech32m with the
/// prefix `mn_addr` (and the network's name off mainnet). As the web wallet's `bech32m.fromWords`, the bits that pad the
/// last group must be zero: the checksum covers them, and the bytes do not.
fn decode_unshielded_address(address: &str, network_id: &str) -> Result<[u8; 32], PsError> {
    let expected = prefix("addr", network_id);
    let checked = CheckedHrpstring::new::<Bech32m>(address.trim())
        .map_err(|_| failed("the recipient is not a bech32m address"))?;
    let found = checked.hrp().to_lowercase();
    if found != expected {
        return Err(failed(format!("the address starts with {found}, not {expected}")));
    }
    checked
        .validate_segwit_padding()
        .map_err(|_| failed("the recipient is not a bech32m address: its padding bits are not zero"))?;
    let bytes: Vec<u8> = checked.byte_iter().collect();
    if bytes.len() != 32 {
        return Err(failed("the address does not hold an unshielded address's 32 bytes"));
    }
    bytes32(&bytes, "an unshielded address")
}

/// `chooseOutputs(outputs, amount)`: the smallest output that holds the amount, or, when none does, the largest first
/// until they do. Sorted by value, then by the height that made it, then by its output number; outputs equal in all
/// three keep the order given (the sort is stable, as the web wallet's). The largest-first pass takes that order
/// reversed, so of two equal outputs the later one goes first.
fn choose_outputs<'a, 'b>(outputs: &'b [Output<'a>], amount: u128) -> Result<Vec<&'b Output<'a>>, PsError> {
    if amount == 0 {
        return Err(failed("the amount must be positive"));
    }
    let mut by_value: Vec<&Output> = outputs.iter().collect();
    by_value.sort_by(|a, b| {
        a.value
            .cmp(&b.value)
            .then(a.row.height.cmp(&b.row.height))
            .then(a.row.output_no.cmp(&b.row.output_no))
    });
    if let Some(one) = by_value.iter().find(|o| o.value >= amount) {
        return Ok(vec![one]);
    }
    let mut chosen = Vec::new();
    let mut sum: u128 = 0;
    for output in by_value.into_iter().rev() {
        chosen.push(output);
        sum = sum
            .checked_add(output.value)
            .ok_or_else(|| failed("the outputs' values add up to more than 128 bits"))?;
        if sum >= amount {
            return Ok(chosen);
        }
    }
    Err(failed(format!(
        "the outputs that can be spent now hold {sum}, less than {amount}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_in_a_refusal_are_in_night_or_base_units() {
        assert_eq!(amount_text(&[0; 32], 10_700_000), "10.7 NIGHT");
        assert_eq!(amount_text(&[0; 32], 5_000_000), "5 NIGHT");
        assert_eq!(amount_text(&[0; 32], 1), "0.000001 NIGHT");
        assert_eq!(amount_text(&[1; 32], 250_000), "250000 base units");
    }

    fn row(value: u128, height: u64, output_no: u32, tag: u8) -> SpendableOutput {
        SpendableOutput {
            intent_hash: vec![tag; 32],
            output_no,
            token_type: vec![0; 32],
            value: value.to_string(),
            height,
        }
    }

    fn chosen(rows: &[SpendableOutput], amount: u128) -> Result<Vec<(u128, u64, u32, u8)>, PsError> {
        let outputs: Vec<Output> = rows
            .iter()
            .map(|row| Output {
                row,
                value: row.value.parse().unwrap(),
            })
            .collect();
        Ok(choose_outputs(&outputs, amount)?
            .into_iter()
            .map(|o| (o.value, o.row.height, o.row.output_no, o.row.intent_hash[0]))
            .collect())
    }

    /// The web wallet's own test of `chooseOutputs` (`test/unshielded.test.ts`): outputs of 5, 50, 20 and 7.
    #[test]
    fn the_outputs_chosen_are_the_web_wallets() {
        let rows = [row(5, 1, 0, 1), row(50, 2, 0, 2), row(20, 3, 0, 3), row(7, 4, 0, 4)];
        let values = |amount| chosen(&rows, amount).map(|c| c.iter().map(|o| o.0).collect::<Vec<_>>());
        assert_eq!(values(6).unwrap(), [7]);
        assert_eq!(values(50).unwrap(), [50]);
        assert_eq!(values(60).unwrap(), [50, 20]);
        assert_eq!(values(82).unwrap(), [50, 20, 7, 5]);
        let short = values(83).unwrap_err().to_string();
        assert!(short.contains("hold 82, less than 83"), "{short}");
        let zero = values(0).unwrap_err().to_string();
        assert!(zero.contains("the amount must be positive"), "{zero}");
    }

    /// Equal values: the smallest pass takes the earliest (lower height, then lower output number, then the order
    /// given); the largest-first pass takes them the other way round.
    #[test]
    fn ties_are_broken_by_height_then_output_number_then_the_order_given() {
        let rows = [row(10, 5, 1, 1), row(10, 5, 0, 2), row(10, 4, 3, 3), row(10, 5, 0, 4)];
        assert_eq!(chosen(&rows, 9).unwrap(), [(10, 4, 3, 3)]);
        assert_eq!(
            chosen(&rows, 25).unwrap(),
            [(10, 5, 1, 1), (10, 5, 0, 4), (10, 5, 0, 2)]
        );
    }
}
