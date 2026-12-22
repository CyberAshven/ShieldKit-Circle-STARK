import test from "node:test";
import assert from "node:assert/strict";
import { checkSilentAir } from "../src/silent/air.ts";
import { buildSilentTrace, COL, jobBase, silentRingLayout } from "../src/silent/sha-trace.ts";
import { fixtureTrace, fixtureWitness } from "./silent-fixture.ts";

test("silent AIR: honest trace satisfies C1..C14", () => {
  const { trace } = fixtureTrace();
  checkSilentAir(trace);
});

test("silent AIR: varied amounts and path bits satisfy C1..C14", () => {
  for (const [i, w] of [
    fixtureWitness({ amount1: 0n, amount2: 0n, withdraw: 0n }),
    fixtureWitness({ amount1: (1n << 28n) - 1n, amount2: (1n << 28n) - 1n, withdraw: (1n << 28n) - 1n }),
    fixtureWitness({ amount1: 1n << 55n, amount2: 1n, withdraw: 12345n }),
  ].entries()) {
    const t = buildSilentTrace(w, { seed: 100 + i });
    checkSilentAir(t);
  }
});

test("silent AIR: tampering an active cell breaks a constraint", () => {
  const { trace } = fixtureTrace();
  // Flip a bit in a block-1 round row (row 4..67 of job 0 is active).
  trace.rows[10]![COL.A_BITS] = trace.rows[10]![COL.A_BITS] === 1n ? 0n : 1n;
  assert.throws(() => checkSilentAir(trace), /C1|C2|C4|C5/);
});

test("silent AIR: random idle cells do not affect selected constraints", () => {
  const { trace } = fixtureTrace();
  // Idle rows 432..511 are random for non-D columns; changing them must keep the AIR satisfied.
  for (let r = 432; r <= 511; r += 1) {
    for (let c = 0; c < COL.DLO; c += 1) trace.rows[r]![c] = 1234567n;
  }
  checkSilentAir(trace);
});

test("silent AIR: D random rows are free, D lanes load/hold are not", () => {
  const t = fixtureTrace().trace;
  const { load, hold } = silentRingLayout();
  // Row 20 is D-random (job 0 u=20).
  assert.equal(load.has(20), false);
  assert.equal(hold.has(20), false);
  t.rows[20]![COL.DLO] = 42n;
  t.rows[20]![COL.DHI] = 43n;
  checkSilentAir(t);
  // Corrupt a load row.
  const loadRow = jobBase(0) + 138;
  t.rows[loadRow]![COL.DLO] = t.rows[loadRow]![COL.DLO]! + 1n;
  assert.throws(() => checkSilentAir(t), /C13 load/);
});
