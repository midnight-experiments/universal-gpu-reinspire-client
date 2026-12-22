// The web wallet's shielded transfer for fixed, made-up inputs, and the library's (`transfer-check`, the host build
// of `draftTransfer`) for the same inputs, compared; then the library's transaction read by the prover's ledger
// package `@midnightntwrk/ledger-v9` 1.0.2 and, with `--prove`, proved by a local proof server and verified by the
// native ledger crate. Made-up keys only: a mnemonic from fixed entropy, other keys from fixed seeds. Nothing here is a
// real wallet's, so the unproved transactions it writes are public.
//
// 1. **A synthetic chain** (the web wallet's package, 1.0.1, as the ledger's integration tests build theirs): Night
//    registered to four Dust keys (the wallet's second and fourth, the fourth with little Night) and claimed, which
//    gives the wallet two Dust chains; a day later seven shielded coins given,
//    four of them to the wallet (three of token A, one of token B) between coins to other keys; one more block. The
//    trees' leaves come from the events; their roots are checked against the wallet's own local states.
// 2. **What the wallet's last sync would hold**, from those leaves, through the web wallet's own code: the Zswap and
//    Dust manifests, the group record, each coin's path (`coinPath`, UmbraDB's `merklePath`), each Dust chain with its
//    first-coin record and its two paths.
// 3. **The web wallet's transfer** for each case: the steps of `draftTransfer` up to the unproved transaction
//    (`decodeShieldedAddress`, `chooseCoins`, `spendable`, `shieldedTransfer`, `feeChains`, `dustLocalState`,
//    `payFeeWithDust`), and `draftTransfer` itself, whose review must give the same figures. The first three cases
//    give the wallet's sync its larger Dust chain alone; the fourth both, and the fee is more than the smaller holds,
//    so both pay (spec 00105, F1). The ledger's randomness
//    is a fixed stream: `crypto.getRandomValues` is replaced by SHA-256(seed ‖ counter) blocks, the stream
//    `ps_client::check::StreamRng` gives the library, so the bytes can be compared whole.
// 4. **The library's transfer** (`transfer-check`, given the same inputs and seed): compared value by value with the
//    web wallet's; then read by the 1.0.2 package (bytes written back, well formed against the synthetic state).
// 5. With `--prove <proof server> --verifier <verify_synthetic> --runs <folder>`: each library transaction proved by the
//    proof server (`/prove`, through the web wallet's own `proofServer` provider) and bound with the 1.0.2 package,
//    then verified by the native verifier against the synthetic state (proofs, balancing, the Dust roots at the
//    declared time; then applied), and copies with one byte changed refused. The proved files go in `--runs`.
//
//   npm ci --ignore-scripts      (in this folder: the 1.0.2 package)
//   node --import <web wallet>/node_modules/tsx/dist/esm/index.mjs transfer-reference.mts --web-wallet <clone>
//        --check <mobile>/target/release/transfer-check [--write <mobile>/tests/transfer]
//        [--prove http://127.0.0.1:<port> --verifier <verify_synthetic> --runs <folder>]
//
// `--write` keeps the inputs, the web wallet's transactions and figures (`reference.json`) and the synthetic state
// (`state.bin`) that `tests/transfer.rs` reads. Prints PASS or FAIL; exits 1 on any difference.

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
if (WEB === undefined || CHECK === undefined) throw new Error("usage: transfer-reference.mts --web-wallet <clone> --check <transfer-check> [--write <dir>] [--prove <url> --verifier <path> --runs <dir>]");
const WRITE = option("--write");
const PROVE = option("--prove");
const VERIFIER = option("--verifier");
const RUNS = option("--runs");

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
reseed(label("ps-client-mobile transfer reference: the synthetic chain"));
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
const { chooseCoins, decodeShieldedAddress, shieldedTransfer, spendable, coinPath } = await web("src/send/shielded.ts");
const { feeChains, dustLocalState, payFeeWithDust } = await web("src/send/dust.ts");
const { draftTransfer } = await web("src/send/transfer.ts");
const { GROUP_SIZE, NODE_BYTES, merklePath, generationValue, firstCoinRecord } = await web("src/lib/umbradb.ts");
const { groupRootOf } = await web("vendor/umbradb/src/private-sync/merkle/index.ts");
const { kernelTreeHash } = await web("src/sync/common.ts");
const { toHex, fromHex, bigIntToLe, leToBigInt } = await web("src/lib/bytes.ts");
const { entropyToMnemonic } = await web("node_modules/@scure/bip39/index.js");
const { wordlist } = await web("node_modules/@scure/bip39/wordlists/english.js");
const platform = await nodePlatform();
const { ledger, kernel } = platform;
const webLedgerVersion = JSON.parse(readFileSync(join(WEB, "node_modules/@midnightntwrk/ledger-v9/package.json"), "utf8")).version;
const prover = await import(new URL("./node_modules/@midnightntwrk/ledger-v9/midnight_ledger_wasm_v9_fs.js", import.meta.url).href);
const proverVersion = JSON.parse(readFileSync(new URL("./node_modules/@midnightntwrk/ledger-v9/package.json", import.meta.url), "utf8")).version;
if (proverVersion !== "1.0.2") throw new Error(`this folder's ledger package is ${proverVersion}, not 1.0.2`);
const treeHash = kernelTreeHash(kernel);

// ---- 1. The synthetic chain ----

const NETWORK = "local-test";
const HEIGHT = 1000;
const T0 = new Date("2026-12-01T00:00:00Z");
const later = (time: Date, s: number): Date => new Date(time.getTime() + s * 1000);
const seconds = (date: Date): number => Math.floor(date.getTime() / 1000);
const blockContext = (time: Date) => ({ secondsSinceEpoch: BigInt(seconds(time)), secondsSinceEpochErr: 0, parentBlockHash: "00".repeat(32), lastBlockTime: BigInt(seconds(time) - 6) });
const pattern = (length: number, f: (i: number) => number): Uint8Array => Uint8Array.from({ length }, (_, i) => f(i) & 0xff);

const mnemonic: string = entropyToMnemonic(pattern(32, (i) => 7 * i + 3), wordlist);
const keys = await keysFromSecret(ledger, kernel, mnemonic);
const recipientKeys = await keysFromSecret(ledger, kernel, entropyToMnemonic(pattern(32, (i) => 11 * i + 5), wordlist));
const recipient: string = addressesOf(recipientKeys, NETWORK).shielded;
const TOKEN_A: string = ledger.shieldedToken().raw;
const TOKEN_B: string = toHex(label("ps-client-mobile transfer reference: token B"));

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

// Night registered to four Dust keys and claimed; the wallet's Dust key is the second and the fourth, the fourth with
// 0.1 NIGHT, whose Dust a day later is less than a transfer's fee.
const dustKeys = [ledger.DustSecretKey.fromSeed(label("dust filler 0")).publicKey, keys.dustPublicKey, ledger.DustSecretKey.fromSeed(label("dust filler 1")).publicKey, keys.dustPublicKey];
const nightKeys = [0, 1, 2, 3].map((i) => ledger.signatureVerifyingKey(ledger.signingKeyFromBip340(label(`night ${i}`))));
const nightValues = [1_000_000n, 10_000_000n, 2_000_000n, 100_000n];
let time = T0;
for (let i = 0; i < 4; i++) {
  const intent = ledger.Intent.new(later(time, 600));
  intent.dustActions = new ledger.DustActions("signature", "pre-proof", time, [], [new ledger.DustRegistration("signature", nightKeys[i], dustKeys[i], 0n)]);
  applyAt(ledger.Transaction.fromParts(NETWORK, undefined, undefined, intent), setup, time);
}
time = later(time, 10);
state = state.postBlockUpdate(time);
for (let i = 0; i < 4; i++) {
  state = state.testingDistributeNight(ledger.addressFromKey(nightKeys[i]), nightValues[i], time);
  const claim = new ledger.ClaimRewardsTransaction("signature-erased", NETWORK, nightValues[i], nightKeys[i], toHex(label(`claim ${i}`)), new ledger.SignatureErased());
  applyAt(ledger.Transaction.fromRewards(claim), new ledger.WellFormedStrictness(), time);
}
// A day later, seven shielded coins, four of them the wallet's.
time = later(time, 86_400);
state = state.postBlockUpdate(time);
const fillers = [0, 1, 2].map((i) => ledger.ZswapSecretKeys.fromSeed(label(`zswap filler ${i}`)));
const gifts: [string | number, string, bigint][] = [
  [0, TOKEN_A, 777n],
  ["wallet", TOKEN_A, 300_000n],
  [1, TOKEN_B, 5n],
  ["wallet", TOKEN_A, 1_200_000n],
  ["wallet", TOKEN_B, 50_000n],
  [2, TOKEN_A, 42n],
  ["wallet", TOKEN_A, 500_000n],
];
for (const [to, type, value] of gifts) {
  const owner = to === "wallet" ? { cpk: keys.coinPublicKey, epk: keys.encryptionPublicKey } : { cpk: fillers[to as number].coinPublicKey, epk: fillers[to as number].encryptionPublicKey };
  const out = ledger.ZswapOutput.new(ledger.createShieldedCoinInfo(type, value), 0, owner.cpk, owner.epk);
  applyAt(ledger.Transaction.fromParts(NETWORK, ledger.ZswapOffer.fromOutput(out, type, value)), setup, time);
}
// The block the wallet's last sync read: its time is the Dust spend's declared time.
const blockTime = later(time, 10);
state = state.postBlockUpdate(blockTime);
const now = later(blockTime, 60);
const tblock = later(now, 6);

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
const eventBytes = events.map((e: any) => e.serialize());
const freshEvents = () => eventBytes.map((b: Uint8Array) => ledger.Event.deserialize(b));
const zswapLeaves: Uint8Array[] = [];
for (const e of details.filter((d: any) => d.tag === "zswapOutput")) zswapLeaves[Number(e.mtIndex)] = fromHex(e.commitment, 32);
const zswapTree = tree(zswapLeaves);
const zswapLocal = new ledger.ZswapLocalState().replayEvents(keys.zswap, freshEvents());
if (zswapLocal.merkleTreeRoot !== leToBigInt(zswapTree.root)) throw new Error("the Zswap tree from the events does not give the chain's root");

const initial = details.filter((d: any) => d.tag === "dustInitialUtxo");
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
const ownIndexes = initial.flatMap((d: any, i: number) => (d.generation.owner === keys.dustPublicKey ? [i] : []));
if (JSON.stringify(ownIndexes) !== "[1,3]" || dustLocal.utxos.length !== 2) throw new Error("the wallet's Dust chains are not the second and the fourth");

const dustParameters = state.parameters.dust;
const parameters = { nightDustRatio: Number(dustParameters.nightDustRatio), generationDecayRate: Number(dustParameters.generationDecayRate), dustGracePeriodSeconds: Number(dustParameters.dustGracePeriodSeconds) };
const shieldedManifest = {
  module: "mod-shielded",
  height: HEIGHT,
  blockTime: blockTime.toISOString().replace(/\.\d{3}Z$/, "Z"),
  names: { commitments: { entries: zswapLeaves.length }, paths: { root: toHex(zswapTree.root), openRoot: toHex(zswapTree.roots.openRoot) } },
};
const dustManifest = {
  module: "mod-dust",
  height: HEIGHT,
  blockTime: shieldedManifest.blockTime,
  parameters,
  names: { paths: { root: toHex(commitmentTree.root) }, "generation-paths": { root: toHex(generationTree.root) } },
};
const ownCoins = [...zswapLocal.coins].map((c: any) => {
  const info = { type: c.type, nonce: c.nonce, value: c.value };
  return {
    position: Number(c.mt_index),
    commitment: ledger.coinCommitment(info, keys.coinPublicKey),
    nonce: c.nonce,
    type: c.type,
    value: c.value,
    nullifier: ledger.coinNullifier(info, keys.zswap.coinSecretKey),
    foundAt: HEIGHT,
    spentEntries: [],
    pathHeight: HEIGHT,
  };
}).sort((a: any, b: any) => a.position - b.position);
const shieldedWallet = {
  state: { manifest: shieldedManifest, coins: ownCoins },
  groups: new Map([[0, { record: zswapTree.record, full: false, height: HEIGHT }]]),
  roots: zswapTree.roots.closedRoots,
  memo: undefined,
  tree: undefined,
};
/** The wallet's Dust chain at generation index `chainIndex`: its one coin, the first, with both paths. */
function ownChain(chainIndex: number) {
  const own = initial[chainIndex];
  const ownUtxo = dustLocal.utxos.find((u: any) => u.backingNight === own.generation.nonce);
  if (ownUtxo === undefined || Number(ownUtxo.mtIndex) !== chainIndex) throw new Error(`the wallet's Dust coin of chain ${chainIndex} is not at its index`);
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
  // What the library takes: the same values, as `transfer-check` reads them.
  const forLibrary = {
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
  };
  return { chain, forLibrary };
}
const hexList = (list: readonly Uint8Array[]) => list.map((s) => toHex(s));
const larger = ownChain(1);
const smaller = ownChain(3);
const dustWallet = { state: { manifest: dustManifest, chains: [larger.chain] } };
const bothChains = { state: { manifest: dustManifest, chains: [larger.chain, smaller.chain] } };
const ledgerParameters = toHex(state.parameters.serialize());

// What the library takes: the same values, as `transfer-check` reads them. `dust` is the larger chain, the pool of
// every case that does not list its own (`dustChains`).
const input = {
  about: "A synthetic chain from made-up keys (a mnemonic from fixed entropy, other keys from fixed seeds): the wallet's coins with their paths, its Dust chains with their two paths, the ledger parameters, the time, and transfers of token A to a made-up recipient",
  network: NETWORK,
  secret: mnemonic,
  ledgerParameters,
  now: seconds(now),
  tblock: seconds(tblock),
  shielded: {
    height: HEIGHT,
    root: toHex(zswapTree.root),
    coins: ownCoins.map((c: any) => ({ position: c.position, nonce: c.nonce, type: c.type, value: c.value.toString(), siblings: hexList(coinPath(kernel, shieldedWallet, c).siblings) })),
  },
  dust: larger.forLibrary,
};

// ---- 3. The web wallet's transfers ----

const requests = [
  { name: "two coins and change", type: TOKEN_A, amount: 1_500_000n, dust: dustWallet },
  { name: "one coin and change", type: TOKEN_A, amount: 400_000n, dust: dustWallet },
  { name: "one coin, no change", type: TOKEN_A, amount: 300_000n, dust: dustWallet },
  { name: "the fee paid by two Dust chains, the smaller's whole value first", type: TOKEN_A, amount: 400_000n, dust: bothChains },
];
const INTENT_TTL_MS = 30 * 60 * 1000;
const realNow = Date.now;

/** The steps of `draftTransfer` up to the unproved transaction, as `transfer.ts` runs them. */
function webTransfer(request: { type: string; amount: bigint; dust: typeof dustWallet }) {
  const to = decodeShieldedAddress(recipient, NETWORK);
  const coins = chooseCoins(spendable(shieldedWallet, request.type), request.amount);
  const transfer = shieldedTransfer(ledger, kernel, keys, shieldedWallet, { coins, recipient: to, amount: request.amount });
  const base = ledger.Transaction.fromParts(NETWORK, transfer.offer);
  const chains = feeChains(ledger, keys, request.dust);
  const from = chains[0];
  const grace = Number(dustManifest.parameters.dustGracePeriodSeconds) * 1000;
  const goodUntil = from.ctime.getTime() + grace;
  if (now.getTime() > goodUntil - 60_000) throw new Error("the Dust paths are too old");
  const localFor = (c: any) => dustLocalState(ledger, keys, request.dust, c.chain);
  const parsed = ledger.LedgerParameters.deserialize(fromHex(ledgerParameters));
  const ttl = new Date(now.getTime() + INTENT_TTL_MS);
  const paid = payFeeWithDust(ledger, keys, { network: NETWORK, base, chains, localFor, ttl, parameters: parsed });
  return {
    transaction: toHex(paid.transaction.serialize()),
    review: {
      tokenType: transfer.type,
      amount: request.amount.toString(),
      to: recipient,
      inputs: transfer.inputs.map((i: any) => ({ position: i.position, value: i.value.toString(), nullifier: i.nullifier })),
      paymentCommitment: transfer.payment.commitment,
      change: transfer.change === null ? null : transfer.change.value.toString(),
      changeCommitment: transfer.change === null ? null : transfer.change.commitment,
      rootHeight: transfer.rootHeight,
      root: transfer.root,
      fee: paid.fee.toString(),
      feeRounds: paid.passes,
      feeChains: paid.shares.map((share: any) => ({ chain: share.coin.chain.index, pays: share.pays.toString() })),
      dustHeight: from.height,
      dustTime: seconds(from.ctime),
      goodUntil: Math.floor(goodUntil / 1000),
      ttl: seconds(ttl),
    },
    chosen: coins.map((c: any) => c.position),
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
  const seed = label(`ps-client-mobile transfer reference: case ${i}`);
  reseed(seed);
  const made = webTransfer(request);
  const requestsMade = [...stream.requests];
  // `draftTransfer` itself, with the same stream and clock, gives the same figures.
  reseed(seed);
  Date.now = () => now.getTime();
  let draftReview: any;
  try {
    const draft = await draftTransfer({ ...platform, now: () => 0 }, keys, shieldedWallet, request.dust, { network: NETWORK, prover: "http://127.0.0.1:1" }, { type: request.type, amount: request.amount, to: recipient }, ledgerParameters);
    draftReview = draft.review;
  } finally {
    Date.now = realNow;
  }
  check(`case ${i} (${request.name}): draftTransfer's own review gives the same figures`, JSON.stringify({
    type: draftReview.type, amount: draftReview.amount, to: draftReview.to, inputs: draftReview.inputs, change: draftReview.change, rootHeight: draftReview.rootHeight,
    fee: draftReview.fee, feeChains: draftReview.feeChains, dustHeight: draftReview.dustHeight, dustTime: draftReview.dustTime, goodUntil: draftReview.goodUntil,
  }) === JSON.stringify({
    type: made.review.tokenType, amount: made.review.amount, to: made.review.to, inputs: made.review.inputs.map((x: any) => ({ position: x.position, value: x.value })),
    change: made.review.change, rootHeight: made.review.rootHeight, fee: made.review.fee, feeChains: made.review.feeChains, dustHeight: made.review.dustHeight,
    dustTime: new Date(made.review.dustTime * 1000).toISOString(), goodUntil: new Date(made.review.goodUntil * 1000).toISOString(),
  }));
  check(`case ${i}: the same stream draws the same requests again`, JSON.stringify(stream.requests) === JSON.stringify(requestsMade), `${requestsMade.length} draws of ${requestsMade.reduce((a, b) => a + b, 0)} bytes`);
  const pool = request.dust === dustWallet ? {} : { dustChains: [larger.forLibrary, smaller.forLibrary] };
  cases.push({ name: request.name, request: { type: request.type, amount: request.amount.toString(), to: recipient }, coins: made.chosen, ...pool, seed: toHex(seed), web: { transaction: made.transaction, review: made.review } });
}

// ---- 4. The library's transfers ----

const run = spawnSync(CHECK, [], { input: JSON.stringify({ ...input, cases: cases.map(({ web, ...c }) => c) }), encoding: "utf8", maxBuffer: 64 << 20 });
if (run.status !== 0) throw new Error(`transfer-check failed: ${run.stderr}`);
const library = JSON.parse(run.stdout).cases;
const proverState = prover.LedgerState.deserialize(state.serialize());
for (const [i, c] of cases.entries()) {
  compare(`case ${i}`, c.web, library[i]);
  const bytes = fromHex(library[i].transaction);
  try {
    const tx = prover.Transaction.deserialize("signature", "pre-proof", "pre-binding", bytes);
    check(`case ${i}: read by ledger-v9 ${proverVersion}, the bytes written back`, toHex(tx.serialize()) === library[i].transaction, `${bytes.length} bytes`);
    const strictness = new prover.WellFormedStrictness();
    strictness.enforceBalancing = true;
    tx.wellFormed(proverState, strictness, tblock);
    check(`case ${i}: well formed in ledger-v9 ${proverVersion} against the synthetic state, balancing enforced`, true);
  } catch (error) {
    check(`case ${i}: read by ledger-v9 ${proverVersion}`, false, String((error as Error)?.message ?? error).slice(0, 300));
  }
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

// ---- 5. Proved by the proof server, verified natively ----

if (PROVE !== undefined) {
  if (VERIFIER === undefined || RUNS === undefined) throw new Error("--prove needs --verifier and --runs");
  const { proofServer } = await web("src/send/prove.ts");
  mkdirSync(RUNS, { recursive: true });
  const statePath = join(RUNS, "transfer-state.bin");
  writeFileSync(statePath, state.serialize());
  const files: string[] = [];
  for (const [i, c] of library.entries()) {
    const calls: { circuit: string; ms: number }[] = [];
    const tx = prover.Transaction.deserialize("signature", "pre-proof", "pre-binding", fromHex(c.transaction));
    const started = performance.now();
    const proved = (await tx.prove(proofServer(prover, fetch, PROVE, () => performance.now(), calls), prover.CostModel.initialCostModel())).bind();
    const bytes = proved.serialize();
    const file = join(RUNS, `transfer-case-${i}.proved.bin`);
    writeFileSync(file, bytes);
    files.push(file);
    console.log(`case ${i}: proved by ${PROVE} in ${Math.round(performance.now() - started)} ms (${calls.map((x) => x.circuit.replace(/^midnight\//, "")).join(", ")}), ${bytes.length} bytes`);
    // Copies with one byte changed, spread over the transaction.
    for (let k = 1; k <= 8; k++) {
      const copy = Uint8Array.from(bytes);
      const at = Math.floor((copy.length * k) / 9);
      copy[at] ^= 0x01;
      const name = join(RUNS, `transfer-case-${i}.corrupt-${at}.bin`);
      writeFileSync(name, copy);
      files.push(name);
    }
    const strictness = new prover.WellFormedStrictness();
    strictness.enforceBalancing = true;
    try {
      prover.Transaction.deserialize("signature", "proof", "binding", bytes).wellFormed(proverState, strictness, tblock);
      check(`case ${i}: the proved transaction well formed in ledger-v9 ${proverVersion} (its Zswap proofs verified; it does not verify Dust proofs)`, true);
    } catch (error) {
      check(`case ${i}: the proved transaction in ledger-v9 ${proverVersion}`, false, String((error as Error)?.message ?? error).slice(0, 300));
    }
  }
  const verdicts = spawnSync(VERIFIER, [statePath, String(seconds(tblock)), "1", ...files], { encoding: "utf8", maxBuffer: 64 << 20 });
  if (verdicts.status !== 0) throw new Error(`the native verifier failed: ${verdicts.stderr}`);
  const lines = verdicts.stdout.trim().split("\n").map((l) => JSON.parse(l));
  writeFileSync(join(RUNS, "transfer-verify.json"), `${JSON.stringify({ state: statePath, tblock: seconds(tblock), verdicts: lines }, null, 1)}\n`);
  for (const v of lines) {
    const corrupt = v.file.includes(".corrupt-");
    const accepted = v.deserialized && v.wellFormed && v.apply === "success";
    check(`native verifier, ${v.file.split("/").pop()}: ${corrupt ? "refused" : "accepted and applied"}`, corrupt ? !accepted : accepted, accepted ? "accepted" : (v.error ?? v.apply ?? "not deserialized"));
  }
}

console.log(`${failed === 0 ? "PASS" : "FAIL"}: ${compared} values and checks, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
