// The web wallet's unshielded transfer for fixed, made-up inputs, and the library's (`unshielded-check`, the host build
// of `draftUnshieldedTransfer`) for the same inputs, compared; then the library's transactions read by the prover's
// ledger package `@midnightntwrk/ledger-v9` 1.0.2, their signatures verified and their well-formedness checked against
// the synthetic state. Made-up keys only: a mnemonic from fixed entropy, other keys from fixed seeds. Nothing here is a
// real wallet's, so the unproved transactions it writes are public.
//
// 1. **A synthetic chain** (the web wallet's package, 1.0.1): three Night keys registered for Dust, the wallet's own
//    in the middle; Night claimed by each, and by a fourth key that is not registered (the payer); a day later the
//    payer sends the wallet four outputs in one transaction (two of them equal); one more block. The Dust trees' leaves
//    come from the events, and their roots are checked against the wallet's own local state.
// 2. **What the wallet's last sync would hold**: its unshielded outputs as UmbraDB's rows give them (intent hash, output
//    number, token type, value, the height and transaction that made it), read from the state's unspent set, and two
//    made-up outputs of another token type, which no state holds (only a contract mints such a token); the Dust chain
//    behind its claimed Night, with its first-coin record and its two paths.
// 3. **The web wallet's unshielded transfer** for each case: the steps of `draftTransfer` with kind `unshielded` up to
//    the unproved transaction (`decodeUnshieldedAddress`, `chooseOutputs`, `unshieldedTransfer`, `signUnshielded`,
//    `feeChains`, `dustLocalState`, `payFeeWithDust` at segment 2), and `draftTransfer` itself, whose review must give
//    the same figures. The ledger's randomness is a fixed stream: `crypto.getRandomValues` is replaced by
//    SHA-256(seed ‖ counter) blocks, the stream `ps_client::check::StreamRng` gives the library; the clock is fixed.
// 4. **The library's transfer** (`unshielded-check`, given the same inputs and seed): compared value by value with the
//    web wallet's; then read by the 1.0.2 package: the bytes written back, each signature verified (`verifySignature`
//    over the intent's signature data: the ledger's `wellFormed` checks the signatures of a sealed transaction only, and
//    these are not bound yet), and well formed against the synthetic state with balancing not enforced. With balancing
//    enforced as well (as the web wallet's check and the node take it), the transfers of one or two inputs are well
//    formed, and those of three and five are refused, in both packages, as costing more to dismiss than their size
//    allows. The web wallet refuses an address whose padding bits are not zero.
//
//   npm ci --ignore-scripts      (in this folder: the 1.0.2 package)
//   node --import <web wallet>/node_modules/tsx/dist/esm/index.mjs unshielded-reference.mts --web-wallet <clone>
//        --check <mobile>/target/release/unshielded-check [--write <mobile>/tests/unshielded]
//
// `--write` keeps the inputs, the web wallet's transactions and figures (`reference.json`) and the synthetic state
// (`state.bin`) that `tests/unshielded.rs` reads. Prints PASS or FAIL; exits 1 on any difference.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const option = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i === -1 ? undefined : args[i + 1];
};
const WEB = option("--web-wallet");
const CHECK = option("--check");
if (WEB === undefined || CHECK === undefined) throw new Error("usage: unshielded-reference.mts --web-wallet <clone> --check <unshielded-check> [--write <dir>]");
const WRITE = option("--write");

// ---- The ledger's randomness as a fixed stream ----

const sha256 = (...parts: Uint8Array[]): Uint8Array => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
const label = (text: string): Uint8Array => sha256(new TextEncoder().encode(text));
let stream = { seed: new Uint8Array(32), counter: 0n, block: new Uint8Array(0), used: 0, requests: [] as number[] };
/** Starts the stream at `seed`: block i is SHA-256(seed ‖ i as 8 bytes little-endian), consumed in order. */
const reseed = (seed: Uint8Array): void => {
  stream = { seed, counter: 0n, block: new Uint8Array(0), used: 0, requests: [] };
};
reseed(label("ps-client-mobile unshielded reference: the synthetic chain"));
Object.defineProperty(globalThis.crypto, "getRandomValues", {
  configurable: true,
  writable: true,
  value: <T extends ArrayBufferView | null>(buffer: T): T => {
    const bytes = new Uint8Array(buffer!.buffer, buffer!.byteOffset, buffer!.byteLength);
    stream.requests.push(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      if (stream.used === stream.block.length) {
        const counter = new Uint8Array(8);
        new DataView(counter.buffer).setBigUint64(0, stream.counter++, true);
        stream.block = sha256(stream.seed, counter);
        stream.used = 0;
      }
      bytes[i] = stream.block[stream.used++]!;
    }
    return buffer;
  },
});

// ---- The web wallet's code ----

const web = (path: string) => import(pathToFileURL(join(WEB, path)).href);
const { keysFromSecret, addressesOf } = await web("src/keys.ts");
const { nodePlatform } = await web("src/platform/node.ts");
const { chooseOutputs, decodeUnshieldedAddress, FEE_SEGMENT, signUnshielded, UNSHIELDED_SEGMENT, unshieldedTransfer } = await web("src/send/unshielded.ts");
const { feeChains, dustLocalState, payFeeWithDust } = await web("src/send/dust.ts");
const { draftTransfer } = await web("src/send/transfer.ts");
const { UnshieldedWallet } = await web("src/sync/unshielded.ts");
const { GROUP_SIZE, NODE_BYTES, merklePath, generationValue, firstCoinRecord } = await web("src/lib/umbradb.ts");
const { groupRootOf } = await web("vendor/umbradb/src/private-sync/merkle/index.ts");
const { kernelTreeHash } = await web("src/sync/common.ts");
const { toHex, fromHex, bigIntToLe, leToBigInt } = await web("src/lib/bytes.ts");
const { entropyToMnemonic } = await web("node_modules/@scure/bip39/index.js");
const { bech32m } = await web("node_modules/@scure/base/index.js");
const { wordlist } = await web("node_modules/@scure/bip39/wordlists/english.js");
const platform = await nodePlatform();
const { ledger, kernel } = platform;
const webLedgerVersion = JSON.parse(readFileSync(join(WEB, "node_modules/@midnightntwrk/ledger-v9/package.json"), "utf8")).version;
const prover = await import(new URL("./node_modules/@midnightntwrk/ledger-v9/midnight_ledger_wasm_v9_fs.js", import.meta.url).href);
const proverVersion = JSON.parse(readFileSync(new URL("./node_modules/@midnightntwrk/ledger-v9/package.json", import.meta.url), "utf8")).version;
if (proverVersion !== "1.0.2") throw new Error(`this folder's ledger package is ${proverVersion}, not 1.0.2`);
if (UNSHIELDED_SEGMENT !== 1 || FEE_SEGMENT !== 2) throw new Error(`the web wallet's segments are ${UNSHIELDED_SEGMENT} and ${FEE_SEGMENT}, not 1 and 2`);
const treeHash = kernelTreeHash(kernel);

// ---- 1. The synthetic chain ----

const NETWORK = "local-test";
/** The height of the block the wallet's last sync read; the setup's blocks are 1 to 3. */
const HEIGHT = 4;
const T0 = new Date("2026-12-01T00:00:00Z");
const later = (time: Date, s: number): Date => new Date(time.getTime() + s * 1000);
const seconds = (date: Date): number => Math.floor(date.getTime() / 1000);
const blockContext = (time: Date) => ({ secondsSinceEpoch: BigInt(seconds(time)), secondsSinceEpochErr: 0, parentBlockHash: "00".repeat(32), lastBlockTime: BigInt(seconds(time) - 6) });
const pattern = (length: number, f: (i: number) => number): Uint8Array => Uint8Array.from({ length }, (_, i) => f(i) & 0xff);

// The wallet and the recipient of the shielded reference (`transfer-reference.mts`).
const mnemonic: string = entropyToMnemonic(pattern(32, (i) => 7 * i + 3), wordlist);
const keys = await keysFromSecret(ledger, kernel, mnemonic);
const recipientKeys = await keysFromSecret(ledger, kernel, entropyToMnemonic(pattern(32, (i) => 11 * i + 5), wordlist));
const recipient: string = addressesOf(recipientKeys, NETWORK).unshielded;
const NIGHT: string = ledger.nativeToken().raw;
if (NIGHT !== "0".repeat(64)) throw new Error(`the native token is ${NIGHT}, not 64 zeros`);
const walletAddress: string = keys.unshieldedAddress;
const walletNight = { tag: "schnorr" as const, value: keys.unshieldedVerifyingKey as string };
if (ledger.addressFromKey(walletNight) !== walletAddress) throw new Error("the wallet's verifying key does not give its address");

let state = ledger.LedgerState.blank(NETWORK);
const events: unknown[] = [];
const setup = new ledger.WellFormedStrictness();
setup.enforceBalancing = false;
setup.verifySignatures = false;
const applyAt = (tx: any, strictness: any, time: Date): void => {
  const verified = tx.wellFormed(state, strictness, time);
  const [next, result] = state.apply(verified, new ledger.TransactionContext(state, blockContext(time)));
  if (result.type !== "success") throw new Error(`a setup transaction did not apply: ${result.type}`);
  state = next;
  events.push(...result.events);
};
/** The wallet's rows, as UmbraDB gives them: each output of its address, with the block and transaction that made it. */
const rows: { intentHash: string; outputNo: number; tokenType: string; value: bigint; height: number; txIndex: number; blockTime: null; spentHeight: null; spentTxIndex: null }[] = [];
const keyOf = (u: { intentHash: string; outputNo: number }) => `${u.intentHash}/${u.outputNo}`;
/** Records the wallet's outputs that the last transaction made, as made at `height` by its transaction `txIndex`. */
const rowsMade = (height: number, txIndex: number): void => {
  const held = new Set(rows.map(keyOf));
  const made = [...state.utxo.filter(walletAddress)].filter((u: any) => !held.has(keyOf(u))).sort((a: any, b: any) => a.outputNo - b.outputNo);
  for (const u of made as any[]) rows.push({ intentHash: u.intentHash, outputNo: u.outputNo, tokenType: u.type, value: u.value, height, txIndex, blockTime: null, spentHeight: null, spentTxIndex: null });
};

// Block 1: three Night keys registered for Dust; the wallet's own is the second.
const dustKeys = [ledger.DustSecretKey.fromSeed(label("dust filler 0")).publicKey, keys.dustPublicKey, ledger.DustSecretKey.fromSeed(label("dust filler 1")).publicKey];
const nightKeys = [ledger.signatureVerifyingKey(ledger.signingKeyFromBip340(label("night 0"))), walletNight, ledger.signatureVerifyingKey(ledger.signingKeyFromBip340(label("night 2")))];
let time = T0;
for (let i = 0; i < 3; i++) {
  const intent = ledger.Intent.new(later(time, 600));
  intent.dustActions = new ledger.DustActions("signature", "pre-proof", time, [], [new ledger.DustRegistration("signature", nightKeys[i], dustKeys[i], 0n)]);
  applyAt(ledger.Transaction.fromParts(NETWORK, undefined, undefined, intent), setup, time);
}
// Block 2: Night claimed by the three keys, and by the payer, whose key is not registered.
time = later(time, 10);
state = state.postBlockUpdate(time);
const payer = ledger.signatureVerifyingKey(ledger.signingKeyFromBip340(label("night payer")));
const payerAddress: string = ledger.addressFromKey(payer);
const claims: [any, bigint][] = [[nightKeys[0], 1_000_000n], [walletNight, 10_000_000n], [nightKeys[2], 2_000_000n], [payer, 20_000_000n]];
for (const [i, [key, value]] of claims.entries()) {
  state = state.testingDistributeNight(ledger.addressFromKey(key), value, time);
  const claim = new ledger.ClaimRewardsTransaction("signature-erased", NETWORK, value, key, toHex(label(`claim ${i}`)), new ledger.SignatureErased());
  applyAt(ledger.Transaction.fromRewards(claim), new ledger.WellFormedStrictness(), time);
  rowsMade(2, i);
}
// Block 3, a day later: the payer sends the wallet four outputs in one intent, two of them equal, and the rest back.
time = later(time, 86_400);
state = state.postBlockUpdate(time);
const [payerOutput] = [...state.utxo.filter(payerAddress)] as any[];
const gifts = [700_000n, 500_000n, 90_000n, 500_000n];
const gift = ledger.Intent.new(later(time, 600));
gift.guaranteedUnshieldedOffer = ledger.UnshieldedOffer.new(
  [{ value: payerOutput.value, owner: payer, type: NIGHT, intentHash: payerOutput.intentHash, outputNo: payerOutput.outputNo }],
  [...gifts.map((value) => ({ value, owner: walletAddress, type: NIGHT })), { value: payerOutput.value - gifts.reduce((a, b) => a + b, 0n), owner: payerAddress, type: NIGHT }],
  [],
);
applyAt(ledger.Transaction.fromParts(NETWORK, undefined, undefined, gift), setup, time);
rowsMade(3, 0);
// Block 4: the block the wallet's last sync read; its time is the Dust spend's declared time.
const blockTime = later(time, 10);
state = state.postBlockUpdate(blockTime);
const now = later(blockTime, 60);
const tblock = later(now, 6);
rows.sort((a, b) => a.height - b.height || a.txIndex - b.txIndex || a.outputNo - b.outputNo);
if (rows.length !== 5) throw new Error(`the wallet holds ${rows.length} outputs, not 5`);
// Another token type, and two outputs of it at the wallet's address, made up: only a contract mints such a token, so
// the synthetic chain holds none, and these outputs are in no state. They carry the token type through the
// construction; the transfers of NIGHT do not see them.
const OTHER: string = toHex(label("ps-client-mobile unshielded reference: another token type"));
const otherHash: string = toHex(label("ps-client-mobile unshielded reference: another token's outputs"));
const otherRows: typeof rows = [1_000_000n, 250_000n].map((value, outputNo) => ({ intentHash: otherHash, outputNo, tokenType: OTHER, value, height: 3, txIndex: 1, blockTime: null, spentHeight: null, spentTxIndex: null }));
const held = [...rows, ...otherRows];

// ---- 2. What the wallet's last sync would hold ----

/** A tree of fewer than 256 leaves: one open group, its record, its roots, and each position's path. */
function tree(leaves: Uint8Array[]) {
  if (leaves.length === 0 || leaves.length >= GROUP_SIZE) throw new Error("the synthetic trees hold 1 to 255 leaves");
  const record = new Uint8Array(GROUP_SIZE * NODE_BYTES);
  leaves.forEach((leaf, i) => record.set(leaf, i * NODE_BYTES));
  const roots = { size: leaves.length, closedRoots: new Uint8Array(0), openRoot: groupRootOf(treeHash, record, leaves.length) };
  const pathOf = (position: number) => merklePath(treeHash, roots, position, record);
  return { record, roots, root: pathOf(0).root as Uint8Array, pathOf };
}
// A replay takes its events (wasm-bindgen moves them into the ledger), so each one replays fresh copies.
const details = events.map((e: any) => e.content);
if (details.some((d: any) => d.tag === "dustGenerationDtimeUpdate" || d.tag === "dustSpendProcessed")) throw new Error("the setup changed a Dust generation or spent Dust: the trees below hold first coins only");
const eventBytes = events.map((e: any) => e.serialize());
const freshEvents = () => eventBytes.map((b: Uint8Array) => ledger.Event.deserialize(b));
const initial = details.filter((d: any) => d.tag === "dustInitialUtxo");
initial.forEach((d: any, i: number) => {
  if (Number(d.generationIndex) !== i) throw new Error(`the Dust generation ${i} has index ${d.generationIndex}`);
});
const firstCoin = (d: any, mtIndex: number) => ({
  initialValue: 0n,
  owner: d.generation.owner,
  nonce: ledger.dustFirstNonce(d.generation.nonce, d.generation.owner),
  seq: 0,
  ctime: d.blockTime,
  backingNight: d.generation.nonce,
  mtIndex: BigInt(mtIndex),
});
const commitmentTree = tree(initial.map((d: any, i: number) => bigIntToLe(ledger.dustCommitment(firstCoin(d, i)), 32)));
const generationTree = tree(initial.map((d: any) => generationValue(ledger, { value: d.generation.value, owner: d.generation.owner, nonce: fromHex(d.generation.nonce, 32), dtime: undefined })));
const dustLocal = new ledger.DustLocalState(state.parameters.dust).replayEvents(keys.dust, freshEvents());
if (dustLocal.commitmentTreeRoot() !== leToBigInt(commitmentTree.root)) throw new Error("the Dust commitment tree from the events does not give the chain's root");
if (dustLocal.generatingTreeRoot() !== leToBigInt(generationTree.root)) throw new Error("the generation tree from the events does not give the chain's root");
// The chain behind the wallet's claimed Night: the second generation, the second Dust coin.
const chainIndex = initial.findIndex((d: any) => d.generation.owner === keys.dustPublicKey);
const ownUtxo = dustLocal.utxos.find((u: any) => Number(u.mtIndex) === chainIndex);
const own = initial[chainIndex];
const claimed = rows.find((r) => r.height === 2);
if (chainIndex !== 1 || ownUtxo === undefined || own.generation.value !== claimed?.value) throw new Error("the wallet's first Dust coin is not the second, or not backed by its claimed Night");
if (initial.filter((d: any) => d.generation.owner === keys.dustPublicKey).length !== 5) throw new Error("each of the wallet's five Night outputs does not back a Dust generation");

const dustParameters = state.parameters.dust;
const parameters = { nightDustRatio: Number(dustParameters.nightDustRatio), generationDecayRate: Number(dustParameters.generationDecayRate), dustGracePeriodSeconds: Number(dustParameters.dustGracePeriodSeconds) };
const blockTimeText = blockTime.toISOString().replace(/\.\d{3}Z$/, "Z");
const dustManifest = {
  module: "mod-dust",
  height: HEIGHT,
  blockTime: blockTimeText,
  parameters,
  names: { paths: { root: toHex(commitmentTree.root) }, "generation-paths": { root: toHex(generationTree.root) } },
};
const lastCoin = {
  initialValue: 0n,
  nonce: ownUtxo.nonce,
  seq: 0,
  ctime: ownUtxo.ctime.getTime(),
  backingNight: ownUtxo.backingNight,
  mtIndex: Number(ownUtxo.mtIndex),
};
const chain = {
  index: chainIndex,
  record: firstCoinRecord({ initialNonce: fromHex(own.generation.nonce, 32), initialValue: 0n, creationTime: BigInt(seconds(own.blockTime)), position: BigInt(lastCoin.mtIndex), nightValue: own.generation.value, spentTime: null }),
  first: lastCoin,
  last: lastCoin,
  steps: 0,
  status: "checked",
  commitmentPathHeight: HEIGHT,
  generationPathHeight: HEIGHT,
  commitmentPath: commitmentTree.pathOf(lastCoin.mtIndex).siblings,
  generationPath: generationTree.pathOf(chainIndex).siblings,
};
const dustWallet = { state: { manifest: dustManifest, chains: [chain] } };
// An unshielded transfer reads no shielded coin: the shielded half only needs to have synced.
const shieldedWallet = { state: { manifest: { module: "mod-shielded", height: HEIGHT, blockTime: blockTimeText, names: {} }, coins: [] } };
const unshieldedWallet = new UnshieldedWallet(undefined, "unshielded", walletAddress, addressesOf(keys, NETWORK).unshielded);
unshieldedWallet.state.height = HEIGHT;
unshieldedWallet.state.hash = "00".repeat(32);
unshieldedWallet.state.outputs = held.map((r) => ({ ...r }));
unshieldedWallet.served = true;
const ledgerParameters = toHex(state.parameters.serialize());

// What the library takes: the same values, as `unshielded-check` reads them.
const hexList = (list: readonly Uint8Array[]) => list.map((s) => toHex(s));
const input = {
  about: "A synthetic chain from made-up keys (a mnemonic from fixed entropy, other keys from fixed seeds): the wallet's unshielded outputs (five of NIGHT; two of a made-up token type, in no state), its Dust coin with its two paths, the ledger parameters, the time, and transfers of NIGHT and of the made-up token to a made-up recipient",
  network: NETWORK,
  secret: mnemonic,
  ledgerParameters,
  now: seconds(now),
  tblock: seconds(tblock),
  unshielded: {
    height: HEIGHT,
    outputs: held.map((r) => ({ intentHash: r.intentHash, outputNo: r.outputNo, type: r.tokenType, value: r.value.toString(), height: r.height })),
  },
  dust: {
    coin: { initialValue: "0", owner: toHex(bigIntToLe(keys.dustPublicKey, 32)), nonce: toHex(bigIntToLe(ownUtxo.nonce, 32)), seq: 0, ctime: seconds(ownUtxo.ctime), backingNight: ownUtxo.backingNight, mtIndex: lastCoin.mtIndex },
    generationInfo: { value: own.generation.value.toString(), owner: toHex(bigIntToLe(keys.dustPublicKey, 32)), nonce: own.generation.nonce, dtime: null },
    generationIndex: chainIndex,
    commitmentSiblings: hexList(chain.commitmentPath),
    generationSiblings: hexList(chain.generationPath),
    commitmentRoot: toHex(commitmentTree.root),
    generationRoot: toHex(generationTree.root),
    height: HEIGHT,
    blockTime: seconds(blockTime),
    parameters,
  },
};

// ---- 3. The web wallet's transfers ----

const requests = [
  { name: "the smallest output that holds the amount (the lower of two equal ones), change back", type: NIGHT, amount: 450_000n },
  { name: "the Night output behind the fee's Dust coin alone, change back", type: NIGHT, amount: 5_000_000n },
  { name: "one output of exactly the amount, no change", type: NIGHT, amount: 90_000n },
  { name: "the largest first: two outputs, change back", type: NIGHT, amount: 10_500_000n },
  { name: "the largest first: three outputs (of two equal ones, the later), change back", type: NIGHT, amount: 11_000_000n },
  { name: "every output, no change", type: NIGHT, amount: 11_790_000n },
  { name: "another token type: the smaller of its two outputs, change back", type: OTHER, amount: 200_000n },
];
const INTENT_TTL_MS = 30 * 60 * 1000;
const realNow = Date.now;

/** The steps of `draftTransfer` with kind `unshielded` up to the unproved transaction, as `transfer.ts` runs them. */
function webTransfer(request: { type: string; amount: bigint }) {
  const ttl = new Date(now.getTime() + INTENT_TTL_MS);
  const to = decodeUnshieldedAddress(recipient, NETWORK);
  const outputs = chooseOutputs(unshieldedWallet.spendable(request.type), request.amount);
  const built = unshieldedTransfer(ledger, keys, { outputs, recipient: to, amount: request.amount, ttl });
  const signed = signUnshielded(ledger, keys, ledger.Transaction.fromParts(NETWORK, undefined, undefined, built.intent));
  const chains = feeChains(ledger, keys, dustWallet);
  const from = chains[0];
  const grace = Number(dustManifest.parameters.dustGracePeriodSeconds) * 1000;
  const goodUntil = from.ctime.getTime() + grace;
  if (now.getTime() > goodUntil - 60_000) throw new Error("the Dust paths are too old");
  const localFor = (c: any) => dustLocalState(ledger, keys, dustWallet, c.chain);
  const parsed = ledger.LedgerParameters.deserialize(fromHex(ledgerParameters));
  const paid = payFeeWithDust(ledger, keys, { network: NETWORK, base: signed, chains, localFor, ttl, parameters: parsed, segment: FEE_SEGMENT });
  return {
    transaction: toHex(paid.transaction.serialize()),
    review: {
      tokenType: built.type,
      amount: request.amount.toString(),
      to: recipient,
      outputs: built.inputs.map((i: any) => ({ intentHash: i.intentHash, outputNo: i.outputNo, value: i.value.toString() })),
      change: built.change === null ? null : built.change.toString(),
      syncedHeight: unshieldedWallet.state.height,
      fee: paid.fee.toString(),
      feeRounds: paid.passes,
      feeChains: paid.shares.map((share: any) => ({ chain: share.coin.chain.index, pays: share.pays.toString() })),
      dustHeight: from.height,
      dustTime: seconds(from.ctime),
      goodUntil: Math.floor(Math.min(goodUntil, ttl.getTime()) / 1000),
      ttl: seconds(ttl),
    },
  };
}

let compared = 0;
let failed = 0;
function compare(path: string, a: unknown, b: unknown): void {
  if (a !== null && typeof a === "object") {
    const keys = new Set([...Object.keys(a as object), ...Object.keys((b ?? {}) as object)]);
    for (const k of keys) compare(`${path}.${k}`, (a as Record<string, unknown>)[k], (b as Record<string, unknown> | null)?.[k]);
    return;
  }
  compared++;
  if (a !== b) {
    failed++;
    const show = (v: unknown) => (typeof v === "string" && v.length > 80 ? `${v.slice(0, 40)}…(${v.length} characters)` : JSON.stringify(v));
    console.log(`FAIL ${path}: web wallet ${show(a)}, library ${show(b)}`);
  }
}
const check = (what: string, ok: boolean, note = "") => {
  compared++;
  if (!ok) failed++;
  console.log(`${ok ? "ok  " : "FAIL"} ${what}${note === "" ? "" : `: ${note}`}`);
};

const cases = [];
for (const [i, request] of requests.entries()) {
  const seed = label(`ps-client-mobile unshielded reference: case ${i}`);
  reseed(seed);
  const made = webTransfer(request);
  const requestsMade = [...stream.requests];
  // `draftTransfer` itself, with the same stream and clock, gives the same figures.
  reseed(seed);
  Date.now = () => now.getTime();
  let draftReview: any;
  try {
    const draft = await draftTransfer({ ...platform, now: () => 0 }, keys, shieldedWallet, dustWallet, { network: NETWORK, prover: "http://127.0.0.1:1" }, { kind: "unshielded", type: request.type, amount: request.amount, to: recipient }, ledgerParameters, undefined, unshieldedWallet);
    draftReview = draft.review;
  } finally {
    Date.now = realNow;
  }
  check(`case ${i} (${request.name}): draftTransfer's own review gives the same figures`, JSON.stringify({
    kind: draftReview.kind, type: draftReview.type, amount: draftReview.amount, to: draftReview.to, inputs: draftReview.inputs, outputs: draftReview.outputs, change: draftReview.change,
    rootHeight: draftReview.rootHeight, fee: draftReview.fee, feeChains: draftReview.feeChains, dustHeight: draftReview.dustHeight, dustTime: draftReview.dustTime, goodUntil: draftReview.goodUntil,
  }) === JSON.stringify({
    kind: "unshielded", type: made.review.tokenType, amount: made.review.amount, to: made.review.to, inputs: [], outputs: made.review.outputs, change: made.review.change,
    rootHeight: made.review.syncedHeight, fee: made.review.fee, feeChains: made.review.feeChains, dustHeight: made.review.dustHeight,
    dustTime: new Date(made.review.dustTime * 1000).toISOString(), goodUntil: new Date(made.review.goodUntil * 1000).toISOString(),
  }));
  check(`case ${i}: the same stream draws the same requests again`, JSON.stringify(stream.requests) === JSON.stringify(requestsMade), `${requestsMade.length} draws of ${requestsMade.reduce((a, b) => a + b, 0)} bytes`);
  cases.push({ name: request.name, request: { type: request.type, amount: request.amount.toString(), to: recipient }, seed: toHex(seed), web: { transaction: made.transaction, review: made.review } });
}
// The outputs each case spends, as the cases' names say: of the wallet's outputs of its token type sorted by value
// (then height, then output number), the smallest that holds the amount, else the largest first.
const row = (value: bigint, which = 0) => rows.filter((r) => r.value === value).sort((a, b) => a.height - b.height || a.outputNo - b.outputNo)[which]!;
const named = (r: (typeof rows)[number]) => `${r.tokenType === NIGHT ? "" : "other "}${r.value}@${r.height}/${r.outputNo}`;
const [night, n700, low, high, n90] = [row(10_000_000n), row(700_000n), row(500_000n, 0), row(500_000n, 1), row(90_000n)];
const expected = [[low], [night], [n90], [night, n700], [night, n700, high], [night, n700, high, low, n90], [otherRows[1]!]].map((list) => list.map(named).join(" "));
const spent = cases.map((c) => c.web.review.outputs.map((o: any) => named(held.find((r) => r.intentHash === o.intentHash && r.outputNo === o.outputNo)!)).join(" "));
check("the cases spend the outputs their names say", JSON.stringify(spent) === JSON.stringify(expected), spent.join(" | "));

// ---- 4. The library's transfers ----

const run = spawnSync(CHECK, [], { input: JSON.stringify({ ...input, cases: cases.map(({ web, ...c }) => c) }), encoding: "utf8", maxBuffer: 64 << 20 });
if (run.status !== 0) throw new Error(`unshielded-check failed: ${run.stderr}`);
const library = JSON.parse(run.stdout).cases;
const proverState = prover.LedgerState.deserialize(state.serialize());
// Balancing not enforced; then enforced, with the limits, as the web wallet's own check (`checkWellFormed`) and the node
// take it. Pricing a transaction for its balance refuses one that costs more to dismiss than its size allows; that cost
// grows with the inputs, and over two inputs it is more than the ledger allows (the synthetic chain's parameters are
// the ledger's initial ones). Neither verifies an unshielded offer's signatures: the ledger checks them in a sealed
// transaction only, so they are checked here with `verifySignature`.
const strictness = (pkg: any, balancing: boolean) => {
  const s = new pkg.WellFormedStrictness();
  s.enforceBalancing = balancing;
  s.verifySignatures = true;
  s.enforceLimits = true;
  return s;
};
/** The most inputs of these transfers that stay within the ledger's limits (the others have three and five). */
const MAX_INPUTS_IN_LIMITS = 2;
/** The verdict of `wellFormed`: null when it passes, else its reason. */
const verdict = (run: () => unknown): string | null => {
  try {
    run();
    return null;
  } catch (error) {
    return String((error as Error)?.message ?? error);
  }
};
for (const [i, c] of cases.entries()) {
  compare(`case ${i}`, c.web, library[i]);
  for (const [who, hex] of [["web wallet", c.web.transaction], ["library", library[i].transaction]] as const) {
    const bytes = fromHex(hex);
    try {
      const tx = prover.Transaction.deserialize("signature", "pre-proof", "pre-binding", bytes);
      check(`case ${i}: the ${who}'s transaction read by ledger-v9 ${proverVersion}, the bytes written back`, toHex(tx.serialize()) === hex, `${bytes.length} bytes`);
      const offer = tx.intents.get(1).guaranteedUnshieldedOffer;
      const inputs = offer.inputs.length;
      check(`case ${i}: the ${who}'s offer at segment 1 has one signature an input, the fee's intent is at segment 2`, offer.signatures.length === inputs && [...tx.intents.keys()].sort().join() === "1,2", `${inputs} inputs, ${offer.outputs.length} outputs`);
      const data = tx.intents.get(1).signatureData(1);
      const signed = offer.inputs.every((input: any, k: number) => prover.verifySignature(input.owner, data, offer.signatures[k].value));
      check(`case ${i}: each of the ${who}'s signatures verifies against its input's key over the intent's signature data`, signed);
      const loose = verdict(() => tx.wellFormed(proverState, strictness(prover, false), tblock));
      check(`case ${i}: the ${who}'s transaction well formed in ledger-v9 ${proverVersion} against the synthetic state, balancing not enforced`, loose === null, loose ?? "");
      const packages = who === "web wallet" ? [[prover, proverVersion, proverState], [ledger, webLedgerVersion, state]] : [[prover, proverVersion, proverState]];
      for (const [pkg, version, at] of packages as [any, string, any][]) {
        const read = version === proverVersion ? tx : pkg.Transaction.deserialize("signature", "pre-proof", "pre-binding", bytes);
        const limited = verdict(() => read.wellFormed(at, strictness(pkg, true), tblock));
        const over = limited !== null && limited.includes("exceeded the maximum time to dismiss");
        check(
          `case ${i}: the ${who}'s transaction in ledger-v9 ${version}, balancing enforced too: ${inputs <= MAX_INPUTS_IN_LIMITS ? "well formed" : "over the time to dismiss"}`,
          inputs <= MAX_INPUTS_IN_LIMITS ? limited === null : over,
          limited ?? "",
        );
      }
    } catch (error) {
      check(`case ${i}: the ${who}'s transaction in ledger-v9 ${proverVersion}`, false, String((error as Error)?.message ?? error).slice(0, 300));
    }
  }
}

// A signature over another transfer's data does not verify: the check above tells signatures apart.
{
  const read = (hex: string) => prover.Transaction.deserialize("signature", "pre-proof", "pre-binding", fromHex(hex));
  const [first, second] = [read(cases[0]!.web.transaction), read(cases[1]!.web.transaction)];
  const owner = first.intents.get(1).guaranteedUnshieldedOffer.inputs[0].owner;
  const foreign = second.intents.get(1).guaranteedUnshieldedOffer.signatures[0].value;
  check("a signature of the wallet's key over another transfer's data does not verify", !prover.verifySignature(owner, first.intents.get(1).signatureData(1), foreign));
}
// An address whose padding bits are not zero, its checksum made again: the web wallet refuses it.
{
  const decoded = bech32m.decode(recipient as `${string}1${string}`, false);
  const words = [...decoded.words];
  words[words.length - 1] = words[words.length - 1]! | 1;
  const padded = bech32m.encode(decoded.prefix, words, false);
  const refused = verdict(() => decodeUnshieldedAddress(padded, NETWORK));
  check("the web wallet refuses an address whose padding bits are not zero", refused !== null && /padding/i.test(refused), refused ?? "taken");
}

if (WRITE !== undefined) {
  mkdirSync(WRITE, { recursive: true });
  const commit = spawnSync("git", ["-C", WEB, "rev-parse", "--short", "HEAD"], { encoding: "utf8" }).stdout.trim();
  const changed = spawnSync("git", ["-C", WEB, "diff", "--quiet", "HEAD"]).status !== 0;
  const reference = { ...input, madeWith: `the web wallet (umbra-web-client ${commit}${changed ? " with changes not committed" : ""}) with @midnightntwrk/ledger-v9 ${webLedgerVersion}`, cases };
  writeFileSync(join(WRITE, "reference.json"), `${JSON.stringify(reference, null, 1)}\n`);
  writeFileSync(join(WRITE, "state.bin"), state.serialize());
  console.log(`wrote ${join(WRITE, "reference.json")} and state.bin`);
}

console.log(`${failed === 0 ? "PASS" : "FAIL"}: ${compared} values and checks, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
