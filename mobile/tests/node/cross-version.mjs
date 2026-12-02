// Bytes made by one release of the ledger package are read by the other, both ways: `@midnightntwrk/ledger-v9` 1.0.1
// (the web wallet's) and 1.0.2 (the prover's, and the release this library's ledger crate `midnight-ledger-v9` 1.0.2
// is). Made-up keys only (fixed seeds below); nothing is sent anywhere.
//
// Each release makes, on a synthetic ledger state of its own (a blank state, coins given by setup transactions applied
// to it, as the ledger's integration tests do):
//
// 1. a Zswap transfer: one coin spent, a payment and the change (three proof preimages);
// 2. a Dust spend that pays its own fee (one proof preimage), its fee raised until it covers `feesWithMargin(5)`.
//
// The other release (and the same one, as a control) then reads each unproved transaction and each state, and the
// check is that it writes back the same bytes, gives the same identifiers and the same fee, and finds the transaction
// well formed against the state it read (balancing off for the Zswap transfer, which pays no fee). With `--proved`,
// proved and bound transactions already made by 1.0.2 (files `<name>.proved.bin` beside `<name>.state.bin`) are read
// the same way by 1.0.1, which then verifies their Zswap proofs (it does not verify a Dust spend's proof: the package is
// built without the ledger crate's `proof-verifying` feature).
//
//   npm ci --ignore-scripts
//   node cross-version.mjs --web-wallet <umbra-web-client clone> [--proved <state.bin> <tblock seconds> <proved.bin>...]
//
// Prints one line a check and PASS or FAIL; exits 1 on any failure.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const flag = (name) => {
  const i = args.indexOf(name);
  return i === -1 ? undefined : args.slice(i + 1);
};
const web = flag("--web-wallet")?.[0];
if (web === undefined) throw new Error("usage: node cross-version.mjs --web-wallet <clone> [--proved <state.bin> <tblock seconds> <proved.bin>...]");
const proved = flag("--proved");

const load = async (dir) => {
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  return { version: pkg.version, ledger: await import(pathToFileURL(join(dir, pkg.exports.node)).href) };
};
const releases = [
  await load(join(web, "node_modules/@midnightntwrk/ledger-v9")),
  await load(new URL("./node_modules/@midnightntwrk/ledger-v9", import.meta.url).pathname),
];
if (releases[0].version !== "1.0.1" || releases[1].version !== "1.0.2") {
  throw new Error(`expected the web wallet's 1.0.1 and this folder's 1.0.2, found ${releases[0].version} and ${releases[1].version}`);
}

const NETWORK = "local-test";
const T0 = new Date("2026-12-01T00:00:00Z");
const seed = (label) => new Uint8Array(createHash("sha256").update(label).digest());
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const later = (time, s) => new Date(time.getTime() + Number(s) * 1000);
const seconds = (date) => BigInt(Math.floor(date.getTime() / 1000));
const blockContext = (time) => {
  const s = seconds(time);
  return { secondsSinceEpoch: s, secondsSinceEpochErr: 0, parentBlockHash: hex(new Uint8Array(32)), lastBlockTime: s - 6n };
};

function applyAt(ledger, state, tx, strictness, time) {
  const verified = tx.wellFormed(state, strictness, time);
  const [next, result] = state.apply(verified, new ledger.TransactionContext(state, blockContext(time)));
  if (result.type !== "success") throw new Error(`a setup transaction did not apply: ${result.type}`);
  return [next, result.events];
}

/** A Zswap transfer and a Dust spend, each with the state it is checked against, made by `ledger`. */
function make(ledger) {
  const setup = new ledger.WellFormedStrictness();
  setup.enforceBalancing = false;
  setup.verifySignatures = false;

  // The Zswap transfer.
  const sender = ledger.ZswapSecretKeys.fromSeed(seed("ps-client-mobile cross-version zswap sender"));
  const recipient = ledger.ZswapSecretKeys.fromSeed(seed("ps-client-mobile cross-version zswap recipient"));
  const token = ledger.shieldedToken().raw;
  let zState = ledger.LedgerState.blank(NETWORK);
  const giftOut = ledger.ZswapOutput.new(ledger.createShieldedCoinInfo(token, 1_000_000n), 0, sender.coinPublicKey, sender.encryptionPublicKey);
  let events;
  [zState, events] = applyAt(ledger, zState, ledger.Transaction.fromParts(NETWORK, ledger.ZswapOffer.fromOutput(giftOut, token, 1_000_000n)), setup, T0);
  const local = new ledger.ZswapLocalState().replayEvents(sender, events);
  const zTime = later(T0, 10n);
  zState = zState.postBlockUpdate(zTime);
  const [coin] = [...local.coins];
  const [, input] = local.spend(sender, coin, 0);
  const pay = ledger.ZswapOutput.new(ledger.createShieldedCoinInfo(token, 400_000n), 0, recipient.coinPublicKey, recipient.encryptionPublicKey);
  const back = ledger.ZswapOutput.new(ledger.createShieldedCoinInfo(token, 600_000n), 0, sender.coinPublicKey, sender.encryptionPublicKey);
  const offer = ledger.ZswapOffer.fromInput(input, token, 1_000_000n).merge(ledger.ZswapOffer.fromOutput(pay, token, 0n)).merge(ledger.ZswapOffer.fromOutput(back, token, 0n));
  const zswap = { tx: ledger.Transaction.fromParts(NETWORK, offer), state: zState, time: zTime, balancing: false };

  // The Dust spend.
  const dustKey = ledger.DustSecretKey.fromSeed(seed("ps-client-mobile cross-version dust key"));
  const nightKey = ledger.signatureVerifyingKey(ledger.signingKeyFromBip340(seed("ps-client-mobile cross-version night key")));
  let dState = ledger.LedgerState.blank(NETWORK);
  const params = dState.parameters;
  let dLocal = new ledger.DustLocalState(params.dust);
  let time = T0;
  const regIntent = ledger.Intent.new(time);
  regIntent.dustActions = new ledger.DustActions("signature", "pre-proof", time, [], [new ledger.DustRegistration("signature", nightKey, dustKey.publicKey, 0n)]);
  [dState, events] = applyAt(ledger, dState, ledger.Transaction.fromParts(NETWORK, undefined, undefined, regIntent), setup, time);
  dLocal = dLocal.replayEvents(dustKey, events);
  time = later(time, 10n);
  dState = dState.postBlockUpdate(time);
  dState = dState.testingDistributeNight(ledger.addressFromKey(nightKey), 1_000_000n, time);
  const claim = new ledger.ClaimRewardsTransaction("signature-erased", NETWORK, 1_000_000n, nightKey, hex(seed("ps-client-mobile cross-version claim")), new ledger.SignatureErased());
  [dState, events] = applyAt(ledger, dState, ledger.Transaction.fromRewards(claim), new ledger.WellFormedStrictness(), time);
  dLocal = dLocal.replayEvents(dustKey, events);
  time = later(time, 86_400n);
  dState = dState.postBlockUpdate(time);
  dLocal = dLocal.processTtls(time);
  const [utxo] = dLocal.utxos;
  let vFee = 0n;
  let dustTx;
  for (let round = 1; ; round++) {
    if (round > 6) throw new Error("the fee did not settle");
    const [, spend] = dLocal.spend(dustKey, utxo, vFee, time);
    const intent = ledger.Intent.new(later(time, 600n));
    intent.dustActions = new ledger.DustActions("signature", "pre-proof", time, [spend], []);
    dustTx = ledger.Transaction.fromParts(NETWORK, undefined, undefined, intent);
    const fee = dustTx.eraseProofs().feesWithMargin(params, 5);
    if (vFee >= fee) break;
    vFee = fee;
  }
  return { zswap, dust: { tx: dustTx, state: dState, time, balancing: true } };
}

let failures = 0;
let checks = 0;
const check = (what, ok, detail = "") => {
  checks++;
  if (!ok) failures++;
  console.log(`${ok ? "ok  " : "FAIL"} ${what}${detail === "" ? "" : `: ${detail}`}`);
};
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

for (const maker of releases) {
  const made = make(maker.ledger);
  for (const [name, m] of Object.entries(made)) {
    const txBytes = m.tx.serialize();
    const stateBytes = m.state.serialize();
    const fee = m.tx.eraseProofs().feesWithMargin(m.state.parameters, 5);
    for (const reader of releases) {
      const label = `${name} made by ${maker.version}, read by ${reader.version}`;
      try {
        const tx = reader.ledger.Transaction.deserialize("signature", "pre-proof", "pre-binding", txBytes);
        const state = reader.ledger.LedgerState.deserialize(stateBytes);
        check(`${label}: the transaction's bytes written back`, same(tx.serialize(), txBytes), `${txBytes.length} bytes`);
        check(`${label}: the state's bytes written back`, same(state.serialize(), stateBytes), `${stateBytes.length} bytes`);
        check(`${label}: the identifiers`, JSON.stringify(tx.identifiers()) === JSON.stringify(m.tx.identifiers()));
        check(`${label}: the fee with a margin of 5 blocks`, tx.eraseProofs().feesWithMargin(state.parameters, 5) === fee, `${fee} specks`);
        const strictness = new reader.ledger.WellFormedStrictness();
        strictness.enforceBalancing = m.balancing;
        tx.wellFormed(state, strictness, m.time);
        check(`${label}: well formed against the state read`, true);
      } catch (error) {
        check(label, false, String(error?.message ?? error).slice(0, 300));
      }
    }
  }
}

if (proved !== undefined) {
  const [stateFile, tblock, ...files] = proved;
  const old = releases[0].ledger;
  const stateBytes = new Uint8Array(readFileSync(stateFile));
  const state = old.LedgerState.deserialize(stateBytes);
  check(`${stateFile} read by 1.0.1: the state's bytes written back`, same(state.serialize(), stateBytes));
  for (const file of files) {
    const bytes = new Uint8Array(readFileSync(file));
    try {
      const tx = old.Transaction.deserialize("signature", "proof", "binding", bytes);
      check(`${file} read by 1.0.1: the proved transaction's bytes written back`, same(tx.serialize(), bytes), `${bytes.length} bytes`);
      const strictness = new old.WellFormedStrictness();
      strictness.enforceBalancing = file.includes("dust");
      tx.wellFormed(state, strictness, new Date(Number(tblock) * 1000));
      check(`${file} read by 1.0.1: well formed (Zswap proofs verified)`, true);
    } catch (error) {
      check(`${file} read by 1.0.1`, false, String(error?.message ?? error).slice(0, 300));
    }
  }
}

console.log(`${failures === 0 ? "PASS" : "FAIL"}: ${checks} checks, ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
