import test from "node:test";
import assert from "node:assert/strict";
import { evaluateQuotient, QUOTIENT_CONSTRAINTS, splitQuotientChunks } from "../src/silent/quotient.ts";
import { SILENT_T } from "../src/silent/sha-trace.ts";
import { fixtureTrace } from "./silent-fixture.ts";

test("silent quotient: combined constraint vanishes on trace domain", () => {
  const { trace } = fixtureTrace();
  const raw = evaluateQuotient(trace, { M: SILENT_T, rawC: true });
  assert.equal(raw.constraintCount, QUOTIENT_CONSTRAINTS);
  for (let l = 0; l < 4; l += 1) {
    for (let r = 0; r < SILENT_T; r += 1) {
      assert.equal(raw.coeffs[l]![r], 0, `trace-domain C limb ${l} row ${r}`);
    }
  }
});

test("silent quotient: support is exactly [-3T/2, 3T/2] and chunks split", () => {
  const { trace } = fixtureTrace();
  const q = evaluateQuotient(trace, { M: 4 * SILENT_T });
  assert.equal(q.constraintCount, QUOTIENT_CONSTRAINTS);
  assert.deepEqual(q.nonzeroRange, [(-3 * SILENT_T) / 2, (3 * SILENT_T) / 2]);
  // All coefficients inside the support; endpoint coefficient is present.
  const half = q.M / 2;
  let nonzero = 0;
  for (let idx = 0; idx < q.M; idx += 1) {
    let any = false;
    for (let l = 0; l < 4; l += 1) if (q.coeffs[l]![idx] !== 0) any = true;
    if (any) nonzero += 1;
  }
  assert.equal(nonzero, 3 * SILENT_T + 1);
  const chunks = splitQuotientChunks(q);
  assert.equal(chunks[0]![0]!.length, (3 * SILENT_T) / 4);
  assert.equal(chunks[3]![0]!.length, (3 * SILENT_T) / 4 + 1);
  // Endpoint Q[3T/2] lands at q_3[3T/4].
  const topIdx = (3 * SILENT_T) / 2 + half;
  for (let l = 0; l < 4; l += 1) {
    assert.equal(chunks[3]![l]![(3 * SILENT_T) / 4], q.coeffs[l]![topIdx]);
  }
});
