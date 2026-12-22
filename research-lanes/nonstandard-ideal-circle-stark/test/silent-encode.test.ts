import test from "node:test";
import assert from "node:assert/strict";
import { decodeSilentProof, encodeSilentProof, SILENT_PROOF_BYTES } from "../src/silent/encode.ts";
import { SILENT_CLAIM_COUNT } from "../src/silent/deep.ts";
import type { SilentProof } from "../src/silent/proof.ts";

function fakeProof(): SilentProof {
  const root = (n: number) => Uint8Array.from({ length: 32 }, (_, i) => (i + n) & 0xff);
  const path = (d: number, n: number) => Array.from({ length: d }, (_, i) => root(n + i));
  const k4 = (n: number): [number, number, number, number] => [n, n + 1, n + 2, n + 3];
  return {
    traceRoot: root(1),
    quotientRoot: root(2),
    friRoots: [root(3), root(4), root(5)],
    finalCoeffs: Array.from({ length: 8 }, (_, i) => k4(10 + i)),
    grindNonce: 123456,
    claims: Array.from({ length: SILENT_CLAIM_COUNT }, (_, i) => k4(i % 1000)),
    qtSamples: Array.from({ length: 4 }, (_, i) => k4(50 + i)),
    queries: Array.from({ length: 27 }, (_, qi) => ({
      index: qi * 1000 + 7,
      traceRow: Uint8Array.from({ length: 488 }, (_, i) => (i + qi) & 0xff),
      tracePath: path(18, qi),
      fixedRow: Uint8Array.from({ length: 220 }, (_, i) => (i * 5 + qi) & 0xff),
      fixedPath: path(18, qi + 150),
      quotientRow: Uint8Array.from({ length: 64 }, (_, i) => (i * 3 + qi) & 0xff),
      quotientPath: path(18, qi + 100),
      cosets: [
        { values: Array.from({ length: 8 }, (_, k) => k4(qi + k)), path: path(15, qi + 200) },
        { values: Array.from({ length: 8 }, (_, k) => k4(qi + k + 20)), path: path(12, qi + 300) },
        { values: Array.from({ length: 8 }, (_, k) => k4(qi + k + 40)), path: path(9, qi + 400) },
      ],
    })),
  };
}

test("silent proof wire format round-trips and has fixed size", () => {
  const p = fakeProof();
  const bytes = encodeSilentProof(p);
  assert.equal(bytes.length, SILENT_PROOF_BYTES);
  const q = decodeSilentProof(bytes);
  assert.equal(q.queries.length, 27);
  assert.equal(q.claims.length, SILENT_CLAIM_COUNT);
  assert.equal(q.grindNonce, p.grindNonce);
  assert.deepEqual(q.finalCoeffs, p.finalCoeffs);
  assert.deepEqual(q.qtSamples, p.qtSamples);
  assert.deepEqual(q.friRoots, p.friRoots);
  assert.deepEqual(q.queries[3]!.cosets[1]!.values, p.queries[3]!.cosets[1]!.values);
  assert.deepEqual(q.queries[26]!.tracePath, p.queries[26]!.tracePath);
  assert.equal(bytes.length, 116932);
});
