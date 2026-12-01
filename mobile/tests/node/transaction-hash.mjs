// The reference for the library's `transactionHash`: the ledger package's own `Transaction.transactionHash()`
// (`@midnightntwrk/ledger-v9` 1.0.2, the prover's release, the function the web wallet marks a transfer's spent coins
// with) for the proved transactions in `../prove/` (`*.proved.bin`). Those are project 00068's synthetic Zswap transfer
// and Dust spend (made-up keys, public by design), proved by this library's `prove` and verified outside it.
//
// For each it writes the package's hash, and checks that the package reads the bytes back the same and refuses the
// unproved transaction beside it; `tests/transaction_hash.rs` then compares the library's hash with these.
//
//   npm ci --ignore-scripts      (in this folder: the 1.0.2 package), or --ledger <a ledger-v9 1.0.2 package folder>
//   node transaction-hash.mjs [--ledger <folder>] [--write ../prove/transaction-hashes.json]
//
// Prints one line a transaction and PASS or FAIL; exits 1 on any failure. Nothing is sent anywhere.

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const flag = (name) => {
  const i = args.indexOf(name);
  return i === -1 ? undefined : args[i + 1];
};
const folder = flag("--ledger") ?? join(here, "node_modules/@midnightntwrk/ledger-v9");
const pkg = JSON.parse(readFileSync(join(folder, "package.json"), "utf8"));
if (pkg.version !== "1.0.2") throw new Error(`the ledger package is ${pkg.version}, not 1.0.2`);
const ledger = await import(pathToFileURL(join(folder, pkg.exports.node)).href);

const prove = join(here, "..", "prove");
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const out = {
  madeWith: `@midnightntwrk/ledger-v9 ${pkg.version} in Node ${process.version}`,
  what: "Transaction.deserialize('signature', 'proof', 'binding', bytes).transactionHash() for each proved transaction",
  transactions: {},
};
let failures = 0;
for (const file of readdirSync(prove).filter((f) => f.endsWith(".proved.bin")).sort()) {
  const bytes = new Uint8Array(readFileSync(join(prove, file)));
  const tx = ledger.Transaction.deserialize("signature", "proof", "binding", bytes);
  const hash = tx.transactionHash();
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const roundTrip = hex(tx.serialize()) === hex(bytes);
  // The package's hash is the serialized `TransactionHash`: the SHA-256 of the tagged bytes.
  const isSha256 = hash === sha256;
  // The unproved transaction beside it has no hash (the package refuses it).
  const unprovenFile = file.replace(".proved.bin", ".unproven.bin");
  let unprovenRefused = false;
  try {
    ledger.Transaction.deserialize("signature", "pre-proof", "pre-binding", new Uint8Array(readFileSync(join(prove, unprovenFile)))).transactionHash();
  } catch {
    unprovenRefused = true;
  }
  const ok = roundTrip && isSha256 && unprovenRefused;
  if (!ok) failures++;
  out.transactions[file] = { bytes: bytes.length, sha256, transactionHash: hash };
  console.log(`${file}: ${hash} (read back the same: ${roundTrip}; the SHA-256 of the bytes: ${isSha256}; ${unprovenFile} refused: ${unprovenRefused}) ${ok ? "PASS" : "FAIL"}`);
}
const write = flag("--write");
if (write) writeFileSync(write, JSON.stringify(out, null, 2) + "\n");
console.log(failures === 0 ? "PASS" : `FAIL: ${failures}`);
process.exit(failures === 0 ? 0 : 1);
