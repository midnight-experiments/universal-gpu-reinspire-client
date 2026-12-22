// The Dust coin choice of midnight-wallet c553042 (packages/dust-wallet/src/v2/Transacting.ts:204-214, 280-407,
// CoinsAndBalances.ts:35-39, capabilities/src/balancer/Balancer.ts + CounterOffer.ts), ported line for line onto
// abstract coins, to give the expected results of fee-cases.json. Run: node reference.mjs > fee-cases.json
// Price model of a case: baseFee = base (the transaction without the Dust intent); feeWith(n inputs) =
// base + intent + perSpend * n. existingDust = existing (0 unless the case gives it: the Dust a dApp's transaction
// already carries, netted on every pass as Transacting.ts:365-376 and :874-882 do). Pool order: ascending generation index (`index`); ties in value keep
// pool order (stable sort), as midnight-wallet keeps its pool's order.
const smallestFirst = (coins) => coins.filter((c) => c.value > 0n).toSorted((a, b) => (a.value < b.value ? -1 : a.value > b.value ? 1 : 0)).at(0);
const largestFirst = (coins) => coins.filter((c) => c.value > 0n).toSorted((a, b) => (b.value > a.value ? 1 : b.value < a.value ? -1 : 0)).at(0);
class Fail extends Error { constructor(tag) { super(tag); this.tag = tag; } }
// getBalanceRecipe for one fee token, outputFeeOverhead 0: take coins while the imbalance is below 0.
function selectForDeficit(remaining, deficit, overhead, choose) {
  let imbalance = -deficit; let coins = remaining; const added = [];
  while (imbalance !== 0n) {
    if (imbalance >= 0n) { imbalance = 0n; break; } // the balancer adds an output for the surplus
    const coin = choose(coins);
    if (coin === undefined) throw new Fail(coins.length > 0 ? "declined" : "exhausted");
    added.push(coin); imbalance += coin.value - overhead; coins = coins.filter((c) => c.id !== coin.id);
  }
  if (added.length === 0) throw new Fail("no-progress");
  return added;
}
const marginal = (inc, n) => (n === 0 || inc <= 0n ? 0n : (inc + BigInt(n) - 1n) / BigInt(n));
function selectDustInputs(c, choose) {
  const baseFee = c.base; const feeWith = (n) => c.base + c.intent + c.perSpend * BigInt(n);
  let remaining = c.pool, inputs = [], fee = baseFee, passes = 0;
  for (;;) {
    const covered = inputs.reduce((s, i) => s + i.value, 0n); const deficit = fee - c.existing - covered;
    if (deficit <= 0n) {
      let rest = fee - c.existing; const taken = inputs.map((i) => { const d = rest >= i.value ? i.value : rest; rest -= d; return { id: i.id, pays: d }; });
      return { fee, taken, passes };
    }
    const added = selectForDeficit(remaining, deficit, marginal(fee - baseFee, inputs.length), choose);
    passes++; inputs = [...inputs, ...added]; fee = feeWith(inputs.length);
    remaining = remaining.filter((r) => !added.some((a) => a.id === r.id));
  }
}
function choose(c) {
  try { return { ok: true, order: "smallest-first", ...selectDustInputs(c, smallestFirst) }; }
  catch (e) {
    if (!(e instanceof Fail)) throw e;
    if (e.tag !== "exhausted") return { ok: false, reason: e.tag };
    try { return { ok: true, order: "largest-first", ...selectDustInputs(c, largestFirst) }; }
    catch (e2) { if (!(e2 instanceof Fail)) throw e2; return { ok: false, reason: e2.tag }; }
  }
}
const D = 10n ** 15n; // specks in a DUST
const cases = [
  { name: "one coin holds the fee: the smallest worth more than 0 pays", coins: [["c7", 7, 5000n], ["c3", 3, 900n], ["c9", 9, 2000n]], base: 200n, intent: 50n, perSpend: 40n },
  { name: "coins worth less than the fee taken first, completed by the next", coins: [["a", 1, 100n], ["b", 2, 1000n]], base: 200n, intent: 50n, perSpend: 40n },
  { name: "a second pass when the price grows past the first pass's coins", coins: [["a", 1, 250n], ["b", 2, 1000n]], base: 200n, intent: 50n, perSpend: 40n },
  { name: "two passes over four coins take three", coins: [["a", 1, 100n], ["b", 2, 150n], ["c", 3, 1000n], ["d", 4, 5000n]], base: 200n, intent: 50n, perSpend: 40n },
  { name: "smallest first runs out: the retry takes the largest first", coins: [["a", 1, 60n], ["b", 2, 60n], ["c", 3, 60n], ["d", 4, 60n], ["e", 5, 500n]], base: 200n, intent: 50n, perSpend: 100n },
  { name: "a coin worth 0 left in the pool: smallest first declines, no retry", coins: [["a", 1, 60n], ["b", 2, 60n], ["c", 3, 60n], ["d", 4, 60n], ["e", 5, 500n], ["z", 6, 0n]], base: 200n, intent: 50n, perSpend: 100n },
  { name: "coins worth 0 are never taken", coins: [["z", 1, 0n], ["a", 2, 1000n]], base: 200n, intent: 50n, perSpend: 40n },
  { name: "not enough in either order", coins: [["a", 1, 100n], ["b", 2, 100n]], base: 200n, intent: 50n, perSpend: 40n },
  { name: "no coin at all", coins: [], base: 200n, intent: 50n, perSpend: 40n },
  { name: "equal values keep the pool's order (ascending generation index)", coins: [["p", 7, 500n], ["q", 3, 500n]], base: 200n, intent: 50n, perSpend: 40n },
  { name: "the cost of each spend leaves two coins short though they hold the fee: a third is taken", coins: [["a", 1, 200n], ["b", 2, 260n], ["c", 3, 1000n]], base: 200n, intent: 50n, perSpend: 100n },
  { name: "the use case: chain 1051 (NIGHT spent, 3,857.2 DUST) is smaller than chain 1052 (25,005 DUST) and pays", coins: [["1052", 1052, 25005n * D], ["1051", 1051, 38572n * D / 10n]], base: 300n * 10n ** 12n, intent: 455n * 10n ** 11n, perSpend: 40n * 10n ** 12n },
];
// Cases with Dust the transaction already carries (`existing`), for the dApp fee (Decision 6). Written by
// `node reference.mjs carried > dapp-fee-cases.json`.
const carried = [
  { name: "the use case: a 0.2 DUST allowance toward a 0.5 DUST fee takes chains for 0.3 DUST", coins: [["a", 1, D / 10n], ["b", 2, D / 4n], ["c", 3, D]], base: D / 2n, intent: 0n, perSpend: 0n, existing: D / 5n },
  { name: "the carried Dust covers the whole fee: no chain is taken", coins: [["a", 1, 1000n]], base: 500n, intent: 50n, perSpend: 40n, existing: 600n },
  { name: "the carried Dust covers the whole fee and no chain is free: no refusal", coins: [], base: 500n, intent: 50n, perSpend: 40n, existing: 500n },
  { name: "the carried Dust and a second pass as the price grows", coins: [["a", 1, 400n], ["b", 2, 1000n]], base: 500n, intent: 50n, perSpend: 100n, existing: 200n },
  { name: "the carried Dust leaves a shortfall the chains cannot cover", coins: [["a", 1, 100n]], base: 500n, intent: 50n, perSpend: 40n, existing: 200n },
  { name: "the carried Dust leaves a shortfall and no chain is free", coins: [], base: 500n, intent: 50n, perSpend: 40n, existing: 200n },
  { name: "the carried Dust, then only a coin worth 0 left: declined", coins: [["a", 1, 100n], ["z", 2, 0n]], base: 500n, intent: 50n, perSpend: 40n, existing: 200n },
];
const which = process.argv[2] === "carried" ? carried : cases;
const out = which.map((c) => {
  const pool = c.coins.map(([id, index, value]) => ({ id, index, value })).toSorted((a, b) => a.index - b.index);
  const r = choose({ pool, base: c.base, intent: c.intent, perSpend: c.perSpend, existing: c.existing ?? 0n });
  const big = (v) => v.toString();
  return {
    name: c.name,
    coins: c.coins.map(([id, index, value]) => ({ id, index, value: big(value) })),
    price: { base: big(c.base), intent: big(c.intent), perSpend: big(c.perSpend), ...(c.existing === undefined ? {} : { existing: big(c.existing) }) },
    expected: r.ok ? { ok: true, order: r.order, fee: big(r.fee), passes: r.passes, taken: r.taken.map((t) => ({ id: t.id, pays: big(t.pays) })) } : { ok: false, reason: r.reason },
  };
});
console.log(JSON.stringify(which === carried ? {
  about: "Dust fee choice cases with Dust the transaction already carries, for a dApp's fee: expected results from midnight-wallet c553042's selection ported onto abstract coins (reference.mjs carried). price: baseFee = base; the fee with n Dust inputs = base + intent + perSpend*n; existingDust = existing, netted on every pass; the shares add up to the fee less existing. An empty taken list with ok true: the transaction's own Dust covers its fee, no chain is taken and no intent is added. Pool order: ascending index; equal values keep that order. reason: 'exhausted' or 'declined', as in fee-cases.json. Values in specks, as decimal strings.",
  cases: out,
} : {
  about: "Dust fee choice cases, expected results from midnight-wallet c553042's selection ported onto abstract coins (reference.mjs). price: baseFee = base; the fee with n Dust inputs = base + intent + perSpend*n; existingDust 0. Pool order: ascending index; equal values keep that order. reason: 'exhausted' (no coin left in either order) or 'declined' (only coins worth 0 left under smallest first; no retry). Values in specks, as decimal strings.",
  cases: out,
}, null, 1));
