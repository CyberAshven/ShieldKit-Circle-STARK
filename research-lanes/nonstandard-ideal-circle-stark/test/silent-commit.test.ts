import test from "node:test";
import assert from "node:assert/strict";
import {
  blindQuotientChunks,
  buildQuotientCommitment,
  buildTraceCommitment,
  makeM31Rng,
  makeMCommit,
  quotientChunkLde,
} from "../src/silent/commit.ts";
import {
  encodeQuotientRow,
  encodeTraceRow,
  readU32Le,
  SilentMerkle,
  TRACE_ROW_BYTES,
  QUOTIENT_ROW_BYTES,
} from "../src/silent/merkle.ts";
import { buildColumnDomain } from "../src/silent/quotient.ts";
import { ldeColumn } from "../src/silent/fastfield.ts";
import { silentFixedTableLaurent } from "../src/silent/deep.ts";
import { SILENT_T } from "../src/silent/sha-trace.ts";
import { fixtureTrace } from "./silent-fixture.ts";

test("silent merkle: path verify and tamper rejection", () => {
  const rows: Uint8Array[] = [];
  for (let i = 0; i < 16; i += 1) rows.push(Uint8Array.of(i, i + 1, i + 2));
  const tree = SilentMerkle.fromRows(rows);
  for (const idx of [0, 1, 5, 15]) {
    assert.equal(SilentMerkle.verifyRow(rows[idx]!, idx, tree.path(idx), tree.root), true);
  }
  assert.equal(SilentMerkle.verifyRow(Uint8Array.of(9, 9, 9), 3, tree.path(3), tree.root), false);
  assert.equal(SilentMerkle.verifyRow(rows[3]!, 4, tree.path(3), tree.root), false);
});

test("silent commit: row encodings preserve limbs", () => {
  const cols = Array.from({ length: 161 }, (_, c) => Float64Array.of(c + 1, c + 2));
  const m = Array.from({ length: 4 }, (_, l) => Float64Array.of(100 + l, 200 + l));
  const row = encodeTraceRow(cols, m, 1);
  assert.equal(row.length, TRACE_ROW_BYTES);
  assert.equal(readU32Le(row, 0), 2);
  assert.equal(readU32Le(row, 117 * 4), 119);
  assert.equal(readU32Le(row, 161 * 4), 200);
  assert.equal(readU32Le(row, 164 * 4), 203);

  const qt = Array.from({ length: 4 }, (_, e) =>
    Array.from({ length: 4 }, (_, l) => Float64Array.of(e * 10 + l, e * 10 + l + 100)),
  );
  const qrow = encodeQuotientRow(qt, 1);
  assert.equal(qrow.length, QUOTIENT_ROW_BYTES);
  assert.equal(readU32Le(qrow, 0), 100);
  assert.equal(readU32Le(qrow, 15 * 4), 133);
});

test("silent commit: blinding telescopes and leaves Q unchanged", () => {
  const T = SILENT_T;
  const chunkLen = (3 * T) / 4;
  const chunks: Float64Array[][] = [];
  for (let i = 0; i < 4; i += 1) {
    const len = i === 3 ? chunkLen + 1 : chunkLen;
    chunks.push(Array.from({ length: 4 }, (_, l) => Float64Array.from({ length: len }, (_, j) => (i * 100000 + l * 1000 + j) % 2147483647)));
  }
  const blinded = blindQuotientChunks(chunks, makeM31Rng(42));
  assert.equal(blinded.q[0]![0]!.length, T);
  // Compare sum_i zeta^{i*3T/4} q_i coefficients before and after blinding.
  for (let l = 0; l < 4; l += 1) {
    const before = new Float64Array(3 * T + 1).fill(0);
    const after = new Float64Array(3 * T + 1).fill(0);
    for (let i = 0; i < 4; i += 1) {
      const off = (i * 3 * T) / 4;
      for (let j = 0; j < chunks[i]![l]!.length; j += 1) {
        before[off + j] = (before[off + j]! + chunks[i]![l]![j]!) % 2147483647;
      }
      for (let j = 0; j < T; j += 1) {
        after[off + j] = (after[off + j]! + blinded.q[i]![l]![j]!) % 2147483647;
      }
    }
    assert.deepEqual(Array.from(after), Array.from(before));
  }
});

test("silent commit: trace and quotient Merkle commitments at N=4T", () => {
  const N = 4 * SILENT_T;
  const { trace } = fixtureTrace();
  const domain = buildColumnDomain(trace.rows, N);
  const fixedLC = silentFixedTableLaurent(trace.public);
  const fixedL = fixedLC.map((lc) => ldeColumn(lc, N));
  const allL = [...domain.L, ...fixedL];
  const rng = makeM31Rng(123);
  const M = makeMCommit(N, rng);
  assert.equal(M.lde.length, 4);
  assert.equal(M.lde[0]!.length, N);
  const tree = buildTraceCommitment(allL, M);
  assert.equal(tree.depth, Math.log2(N));
  const idx = 1234;
  const row = encodeTraceRow(allL, M.lde, idx);
  assert.equal(SilentMerkle.verifyRow(row, idx, tree.path(idx), tree.root), true);

  // Quotient commit with synthetic chunks (dominant cost is LDE per chunk).
  const quarter = SILENT_T / 4;
  const chunkLen = (3 * SILENT_T) / 4;
  const chunks: Float64Array[][] = [];
  for (let i = 0; i < 4; i += 1) {
    const len = i === 3 ? chunkLen + 1 : chunkLen;
    chunks.push(Array.from({ length: 4 }, (_, l) => Float64Array.from({ length: len }, (_, j) => (i * 7 + l * 13 + j * 3) % 2147483647)));
  }
  const blinded = blindQuotientChunks(chunks, rng);
  void quarter;
  const qt = quotientChunkLde(blinded, N);
  const qtree = buildQuotientCommitment(qt);
  assert.equal(qtree.depth, Math.log2(N));
  const qrow = encodeQuotientRow(qt, idx);
  assert.equal(SilentMerkle.verifyRow(qrow, idx, qtree.path(idx), qtree.root), true);
});
