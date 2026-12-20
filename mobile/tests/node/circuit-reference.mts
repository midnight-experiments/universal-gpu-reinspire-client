// A dApp's circuit checked and proved by the library (`circuit-check`, the host build of `checkCircuit` and
// `proveCircuit`), inside the example dApp's own flow, and the library's proof checked by the ledger: the trial of spec
// 00099's "Not verified" 4 (ZKIR v3 beside v2.2.0, and whether its proofs are accepted).
//
// 1. **The flow**: the example dApp (spec 00102) deploys its counter and calls `increment` through midnight-js, with
//    its own stand-in wallet, UmbraDB stand-in and test chain (its `test/` folder), as its page test does. The stand-in
//    wallet's proving provider is replaced: each `check` and `prove` midnight-js asks goes to the library, which gets
//    the key material from the dApp's key material provider as the app does; the web wallet's ZKIR v3 package
//    (`@midnightntwrk/zkir-v3` 3.2.1) answers the same call beside it. The checks must be equal; the library's proof is
//    the one the transaction carries.
// 2. **The ledger's verdict**: a blank ledger state of the dApp's network takes the deploy, then the call must be well
//    formed with its contract proof verified against the verifier key the deploy stored (balancing not enforced: the
//    stand-in wallet pays no fee). A second call whose proof has one byte changed must be refused; a third, carrying
//    the web wallet package's proof, is checked the same way. The ledger is the library's own (`circuit-check verify`):
//    the npm package `@midnightntwrk/ledger-v9` is built without proof verification, which the script shows.
//
// The dApp's network is the transfer fixture's (`local-test`) and, with `--at <seconds>`, its clock starts at the
// fixture's time (`now` of `tests/transfer/reference.json`): the deploy and the call it hands
// `balanceUnsealedTransaction` (kept as `unbalanced`) are then balanced against that fixture's Dust in
// `tests/balance.rs`.
//
// The counter's inputs are made up, the stand-in wallet's keys are a fixed seed: nothing here is a wallet's secret.
//
//   node --import <web wallet>/node_modules/tsx/dist/esm/index.mjs circuit-reference.mts --dapp <dApp folder>
//        --web-wallet <clone> --check <mobile>/target/release/circuit-check --parameters <folder of bls_midnight_2p*>
//        [--at <seconds since 1970>] [--write <mobile>/tests/circuits]
//
// `--write` keeps the calls' preimages, the package's checks and the four transactions (`reference.json`), the
// counter's `increment` key material and the parameters of its size (`bls_midnight_2p6`, 12,676 bytes), which
// `tests/circuits.rs` reads. Prints PASS or FAIL; exits 1 on any difference.

import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const option = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i === -1 ? undefined : args[i + 1];
};
const DAPP = option("--dapp");
const WEB = option("--web-wallet");
const CHECK = option("--check");
const PARAMETERS = option("--parameters");
if (DAPP === undefined || WEB === undefined || CHECK === undefined || PARAMETERS === undefined) {
  throw new Error("usage: circuit-reference.mts --dapp <folder> --web-wallet <clone> --check <circuit-check> --parameters <folder> [--write <dir>]");
}
const WRITE = option("--write");
const AT = option("--at");
if (AT !== undefined) {
  // A clock that starts at `AT` and runs: `Date.now()` and `new Date()` alike, for every module loaded below.
  const RealDate = Date;
  const offset = Number(AT) * 1000 - RealDate.now();
  class FixedDate extends RealDate {
    constructor(...given: unknown[]) {
      if (given.length === 0) super(RealDate.now() + offset);
      else super(...(given as [string]));
    }
    static override now(): number {
      return RealDate.now() + offset;
    }
  }
  globalThis.Date = FixedDate as DateConstructor;
}

const dapp = (path: string) => import(pathToFileURL(join(DAPP, path)).href);
const { MockUmbraDB } = await dapp("test/mock-umbradb.ts");
const { TestChain } = await dapp("test/test-chain.ts");
const { StandInWallet } = await dapp("test/stand-in-wallet.ts");
const { openSession } = await dapp("src/providers.ts");
const { deployCounter, readRound } = await dapp("src/contracts/counter.ts");
const { ConnectorErrorLog, recordingConnectedAPI } = await dapp("src/connector-errors.ts");
// The ledger package the dApp's midnight-js and test chain use: the same module instance.
const ledger = await dapp("node_modules/@midnight-ntwrk/midnight-js-protocol/dist/v9.js");
const { MemoryLevel } = await dapp("node_modules/memory-level/index.js");
const ledgerVersion = JSON.parse(readFileSync(join(DAPP, "node_modules/@midnightntwrk/ledger-v9/package.json"), "utf8")).version;
const zkirV3 = await import(pathToFileURL(join(WEB, "node_modules/@midnightntwrk/zkir-v3/midnight_zkir_wasm_fs.js")).href);
const zkirV3Version = JSON.parse(readFileSync(join(WEB, "node_modules/@midnightntwrk/zkir-v3/package.json"), "utf8")).version;

const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const fromHex = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex, "hex"));

let compared = 0;
let failed = 0;
const check = (what: string, ok: boolean, note = "") => {
  compared++;
  if (!ok) failed++;
  console.log(`${ok ? "ok  " : "FAIL"} ${what}${note === "" ? "" : `: ${note}`}`);
};

/** One request to the library's test binary. */
const library = (request: Record<string, unknown>): Record<string, unknown> => {
  const run = spawnSync(CHECK, [], { input: JSON.stringify(request), encoding: "utf8", maxBuffer: 64 << 20 });
  if (run.status !== 0) throw new Error(`circuit-check failed: ${run.stderr}`);
  return JSON.parse(run.stdout);
};

const parameters = (k: number): Promise<Uint8Array> => readFile(join(PARAMETERS, `bls_midnight_2p${k}`));

// ---- 1. The flow, with the library as the wallet's prover ----

// The network of the synthetic chain of `tests/transfer/` (`transfer-reference.mts`), so the dApp's transactions kept
// here are balanced against that chain's Dust in `tests/balance.rs`.
const NETWORK = "local-test";
const UMBRADB_URL = "http://umbradb.test";
const ZK_URL = "http://page.test/zk/counter/";
const MANAGED = join(DAPP, "contracts/counter/managed");

const zkFetch = (async (input: RequestInfo | URL) => {
  const url = new URL(String(input));
  if (!url.pathname.startsWith("/zk/counter/")) return new Response("not found", { status: 404 });
  try {
    return new Response(await readFile(join(MANAGED, url.pathname.slice("/zk/counter/".length))), { headers: { "content-type": "application/octet-stream" } });
  } catch {
    return new Response("not found", { status: 404 });
  }
}) as typeof fetch;

const db = new MockUmbraDB(ledger.LedgerParameters.initialParameters().serialize(), 3);
const chain = new TestChain(db);
const wallet = new StandInWallet(chain.submit);

type Call = { kind: "check" | "prove"; keyLocation: string; preimage: string; overwriteBindingInput: string | null; skips?: (number | null)[]; ms?: number; proofBytes?: number };
const calls: Call[] = [];
/** Which proof the next `prove` hands to midnight-js: the library's, the library's with one byte changed, the package's. */
let handOver: "library" | "tampered" | "package" = "library";
const referenceProofs: Uint8Array[] = [];

const provingProvider = (material: { getZKIR(l: string): Promise<Uint8Array>; getProverKey(l: string): Promise<Uint8Array>; getVerifierKey(l: string): Promise<Uint8Array> }) => ({
  check: async (preimage: Uint8Array, keyLocation: string): Promise<(bigint | undefined)[]> => {
    const ir = await material.getZKIR(keyLocation);
    const reference = (await zkirV3.check(preimage, {
      lookupKey: async (l: string) => (l === keyLocation ? { ir, proverKey: new Uint8Array(0), verifierKey: new Uint8Array(0) } : undefined),
      getParams: parameters,
    })) as (bigint | undefined)[];
    const answer = library({ op: "check", preimage: toHex(preimage), keyLocation, ir: toHex(ir) });
    const skips = answer.skips as (number | null)[] | undefined;
    check(`check of ${keyLocation.replace(/\?vk=.*/, "")}: the library gives the package's skips`, JSON.stringify(skips) === JSON.stringify(reference.map((s) => (s === undefined ? null : Number(s)))), JSON.stringify(skips ?? answer.error));
    calls.push({ kind: "check", keyLocation, preimage: toHex(preimage), overwriteBindingInput: null, skips: skips ?? [] });
    return reference;
  },
  prove: async (preimage: Uint8Array, keyLocation: string, overwriteBindingInput?: bigint): Promise<Uint8Array> => {
    const [ir, proverKey, verifierKey] = await Promise.all([material.getZKIR(keyLocation), material.getProverKey(keyLocation), material.getVerifierKey(keyLocation)]);
    const rows = library({ op: "rows", ir: toHex(ir) }).rows as number;
    const started = performance.now();
    const answer = library({
      op: "prove",
      preimage: toHex(preimage),
      keyLocation,
      overwriteBindingInput: overwriteBindingInput === undefined ? null : overwriteBindingInput.toString(),
      ir: toHex(ir),
      proverKey: toHex(proverKey),
      verifierKey: toHex(verifierKey),
      parameters: PARAMETERS,
    });
    const ms = Math.round(performance.now() - started);
    if (typeof answer.proof !== "string") throw new Error(`the library did not prove ${keyLocation}: ${String(answer.error)}`);
    const proof = fromHex(answer.proof);
    check(`prove of ${keyLocation.replace(/\?vk=.*/, "")} (2^${rows} rows): the library's proof, verified by the library against the verifier key`, proof.length > 0, `${proof.length} bytes, ${ms} ms with the process start`);
    const reference = (await zkirV3.prove(preimage, { lookupKey: async (l: string) => (l === keyLocation ? { ir, proverKey, verifierKey } : undefined), getParams: parameters }, overwriteBindingInput)) as Uint8Array;
    referenceProofs.push(reference);
    check("the package's proof of the same input has the library's length", reference.length === proof.length, `${reference.length} bytes`);
    calls.push({ kind: "prove", keyLocation, preimage: toHex(preimage), overwriteBindingInput: overwriteBindingInput === undefined ? null : overwriteBindingInput.toString(), ms, proofBytes: proof.length });
    if (handOver === "tampered") {
      const changed = proof.slice();
      changed[changed.length - 40] ^= 1;
      return changed;
    }
    return handOver === "package" ? reference : proof;
  },
});

const standIn = wallet.initialAPI();
const entry = {
  ...standIn,
  connect: async (networkId: string) => {
    const connected = await standIn.connect(networkId);
    return {
      ...connected,
      getProvingProvider: async (material: Parameters<typeof provingProvider>[0]) => {
        await connected.getProvingProvider(material);
        return provingProvider(material);
      },
    };
  },
};
const databases = new Map<string, unknown>();
const session = await openSession({
  connected: recordingConnectedAPI(await entry.connect(NETWORK), new ConnectorErrorLog()),
  umbradbUrl: UMBRADB_URL,
  networkId: NETWORK,
  password: "Correct-Horse-Battery-9",
  umbradbFetch: db.fetch,
  zkFetch,
  levelFactory: (name: string) => {
    if (!databases.has(name)) databases.set(name, new MemoryLevel({ valueEncoding: "utf8" }));
    return databases.get(name) as never;
  },
  pollIntervalMs: 1000,
});
const providers = await session.providersFor(ZK_URL);
const deployed = await deployCounter(providers);
const address: string = deployed.deployTxData.public.contractAddress;
await deployed.callTx.increment();
check("the counter's round after the call, as the dApp reads it", (await readRound(session.umbra, address)) === 1n);
handOver = "tampered";
await deployed.callTx.increment();
handOver = "package";
await deployed.callTx.increment();
check("the dApp asked a check and a proof for each of its three calls", calls.map((c) => c.kind).join() === "check,prove,check,prove,check,prove", calls.map((c) => c.kind).join());

// ---- 2. The ledger's verdict ----
// The library's own ledger (`midnight-ledger-v9` 1.0.2 with its default features, proof verification among them): the
// npm package's wasm takes the ledger without them, so its `wellFormed` takes any contract proof (a changed one too).

const [deployTx, callTx, tamperedTx, packageTx] = chain.submitted;
const seconds = Math.floor(Date.now() / 1000);
const verdict = library({ op: "verify", network: NETWORK, deploy: toHex(deployTx.serialize()), calls: [callTx, tamperedTx, packageTx].map((tx) => toHex(tx.serialize())), seconds });
const [callVerdict, tamperedVerdict, packageVerdict] = (verdict.verdicts ?? []) as (string | null)[];
if (verdict.error !== undefined) check("the deploy applies to a blank state of the network", false, String(verdict.error));
check("the call carrying the library's proof is well formed, its contract proof verified", verdict.error === undefined && callVerdict === null, callVerdict ?? "");
check("the call whose proof has one byte changed is refused", typeof tamperedVerdict === "string", tamperedVerdict ?? "taken");
check(`the call carrying the package's proof (@midnightntwrk/zkir-v3 ${zkirV3Version}) is well formed too`, verdict.error === undefined && packageVerdict === null, packageVerdict ?? "");
const npmStrictness = new ledger.WellFormedStrictness();
npmStrictness.enforceBalancing = false;
npmStrictness.verifyContractProofs = true;
let npmState = ledger.LedgerState.blank(NETWORK);
const blockTime = { secondsSinceEpoch: BigInt(seconds), secondsSinceEpochErr: 0, parentBlockHash: "00".repeat(32), lastBlockTime: BigInt(seconds - 6) };
[npmState] = npmState.apply(deployTx.wellFormed(npmState, npmStrictness, new Date(seconds * 1000)), new ledger.TransactionContext(npmState, blockTime));
let npmTakesChanged = true;
try {
  tamperedTx.wellFormed(npmState, npmStrictness, new Date(seconds * 1000));
} catch {
  npmTakesChanged = false;
}
console.log(`note the npm ledger package (${ledgerVersion}) ${npmTakesChanged ? "takes" : "refuses"} the changed proof with verifyContractProofs on`);

if (WRITE !== undefined) {
  mkdirSync(WRITE, { recursive: true });
  const reference = {
    about: "The example dApp's counter (spec 00102, compiled by Compact 0.36.1: ZKIR v3) called twice through midnight-js with made-up inputs: each check and proof the dApp asked of the wallet, with the checks of the ledger's ZKIR v3 package; and the deploy and first call as submitted, carrying the library's proof",
    madeWith: `the example dApp's midnight-js and @midnightntwrk/ledger-v9 ${ledgerVersion}; @midnightntwrk/zkir-v3 ${zkirV3Version}`,
    network: NETWORK,
    calls: calls.map(({ ms, ...c }) => c),
    seconds,
    at: AT === undefined ? null : Number(AT),
    deploy: toHex(deployTx.serialize()),
    call: toHex(callTx.serialize()),
    tampered: toHex(tamperedTx.serialize()),
    packageCall: toHex(packageTx.serialize()),
    // What the dApp handed `balanceUnsealedTransaction`: the deploy and the first call, proved and unbound, before the
    // stand-in wallet added its intent.
    unbalanced: wallet.calls.filter((c: { method: string }) => c.method === "balanceUnsealedTransaction").slice(0, 2).map((c: { args: unknown[] }) => String(c.args[0])),
  };
  writeFileSync(join(WRITE, "reference.json"), `${JSON.stringify(reference, null, 1)}\n`);
  for (const file of ["zkir/increment.bzkir", "keys/increment.prover", "keys/increment.verifier"]) {
    writeFileSync(join(WRITE, file.replace(/^.*\//, "")), readFileSync(join(MANAGED, file)));
  }
  writeFileSync(join(WRITE, "bls_midnight_2p6"), readFileSync(join(PARAMETERS, "bls_midnight_2p6")));
  console.log(`wrote ${join(WRITE, "reference.json")} and the counter's increment material`);
}

console.log(`${failed === 0 ? "PASS" : "FAIL"}: ${compared} values and checks, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
