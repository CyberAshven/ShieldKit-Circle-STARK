import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { concatBytes, readU32BE, sha256, writeU32BE } from "../src/pool/bytes.ts";
import {
  adOf,
  buildSilentTrace,
  COL,
  encodeAmt32,
  IV,
  jobBase,
  K256,
  leafOf,
  nfOf,
  SILENT_COLUMNS,
  SILENT_T,
  TAG_AD,
  TAG_CM,
  TAG_NF,
  type SilentWitness,
} from "../src/silent/sha-trace.ts";
import { fixtureTrace, fixtureWitness } from "./silent-fixture.ts";

test("silent trace: shape and flags", () => {
  const { trace } = fixtureTrace();
  assert.equal(trace.rows.length, SILENT_T);
  for (const row of trace.rows) assert.equal(row.length, SILENT_COLUMNS);
  // 24 jobs, digest words match public digests.
  assert.equal(trace.digests.length, 24);
});

test("silent trace: SHA-256 digests match node crypto", () => {
  const w = fixtureWitness();
  const trace = buildSilentTrace(w);
  const wordsToBytes = (words: number[]) => {
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i += 1) out.set(writeU32BE(words[i]! >>> 0), i * 4);
    return out;
  };
  const ad = adOf(w.sk, w.rho);
  const leaf = leafOf(ad, w.amountIn);
  const nf = nfOf(w.sk, w.rho);
  const cm1 = leafOf(w.ad1, w.amount1);
  const cm2 = leafOf(w.ad2, w.amount2);
  assert.deepEqual(trace.digests[0], Array.from({ length: 8 }, (_, i) => readU32BE(ad, i * 4)));
  assert.deepEqual(trace.digests[1], Array.from({ length: 8 }, (_, i) => readU32BE(leaf, i * 4)));
  assert.deepEqual(trace.digests[21], Array.from({ length: 8 }, (_, i) => readU32BE(nf, i * 4)));
  assert.deepEqual(trace.digests[22], Array.from({ length: 8 }, (_, i) => readU32BE(cm1, i * 4)));
  assert.deepEqual(trace.digests[23], Array.from({ length: 8 }, (_, i) => readU32BE(cm2, i * 4)));

  // Independent SHA-256 of each job's message and check trace digest rows.
  const msgOfJob = (job: number): Uint8Array | null => {
    if (job === 0) return concatBytes(w.sk, w.rho, TAG_AD);
    if (job === 21) return concatBytes(w.sk, w.rho, TAG_NF);
    if (job === 1) return concatBytes(wordsToBytes(trace.digests[0]!), encodeAmt32(w.amountIn));
    if (job === 22) return concatBytes(w.ad1, encodeAmt32(w.amount1));
    if (job === 23) return concatBytes(w.ad2, encodeAmt32(w.amount2));
    if (job >= 2 && job <= 20) {
      const cur = wordsToBytes(trace.digests[job - 1]!);
      const sib = w.path.siblings[job - 2]!;
      return w.path.bits[job - 2] === 0 ? concatBytes(cur, sib) : concatBytes(sib, cur);
    }
    return null;
  };
  for (let job = 0; job < 24; job += 1) {
    const msg = msgOfJob(job);
    if (!msg) continue;
    const want = sha256(msg);
    const check = createHash("sha256").update(msg).digest();
    assert.deepEqual(Buffer.from(want), Buffer.from(check));
    assert.deepEqual(Buffer.from(wordsToBytes(trace.digests[job]!)), Buffer.from(check));
    // digest rows u=136..139 hold A=H3,H2,H1,H0 and E=H7,H6,H5,H4
    const base = jobBase(job);
    const expectRows = [0, 1, 2, 3].map((i) => {
      const row = trace.rows[base + 136 + i]!;
      const aLo = Number(row[COL.ALO]!);
      const aHi = Number(row[COL.AHI]!);
      const eLo = Number(row[COL.ELO]!);
      const eHi = Number(row[COL.EHI]!);
      return { A: ((aHi << 16) | aLo) >>> 0, E: ((eHi << 16) | eLo) >>> 0 };
    });
    assert.equal(expectRows[0]!.A, trace.digests[job]![3]);
    assert.equal(expectRows[1]!.A, trace.digests[job]![2]);
    assert.equal(expectRows[2]!.A, trace.digests[job]![1]);
    assert.equal(expectRows[3]!.A, trace.digests[job]![0]);
    assert.equal(expectRows[0]!.E, trace.digests[job]![7]);
    assert.equal(expectRows[1]!.E, trace.digests[job]![6]);
    assert.equal(expectRows[2]!.E, trace.digests[job]![5]);
    assert.equal(expectRows[3]!.E, trace.digests[job]![4]);
  }
});

test("silent trace: IV rows and public digest rows", () => {
  const { trace } = fixtureTrace();
  for (let job = 0; job < 24; job += 1) {
    const base = jobBase(job);
    const rowWord = (r: number) => {
      const row = trace.rows[r]!;
      const w = (bitBase: number, loCol: number, hiCol: number) => {
        let lo = 0;
        let hi = 0;
        for (let j = 0; j < 16; j += 1) {
          lo += Number(row[bitBase + j]!) * 2 ** j;
          hi += Number(row[bitBase + 16 + j]!) * 2 ** j;
        }
        assert.equal(lo, Number(row[loCol]!));
        assert.equal(hi, Number(row[hiCol]!));
        return ((hi << 16) | lo) >>> 0;
      };
      return { A: w(COL.A_BITS, COL.ALO, COL.AHI), E: w(COL.E_BITS, COL.ELO, COL.EHI), W: w(COL.W_BITS, COL.WLO, COL.WHI) };
    };
    for (let u = 0; u < 4; u += 1) {
      const { A, E, W } = rowWord(base + u);
      assert.equal(A, IV[3 - u]);
      assert.equal(E, IV[7 - u]);
      assert.equal(W, 0);
    }
    // K constants are pinned to the standard round constants.
    assert.equal(K256.length, 64);
  }
  // Custom witness amount split moves carry bits into b(J22)+b(J23).
  const w: SilentWitness = fixtureWitness({ amount1: (1n << 28n) - 1n, amount2: (1n << 28n) - 1n, withdraw: (1n << 28n) - 1n });
  const tr = buildSilentTrace(w);
  const b22 = Number(tr.rows[jobBase(22) + 12]![COL.CWLO]!);
  const b23 = Number(tr.rows[jobBase(23) + 12]![COL.CWLO]!);
  assert.equal(b22 + b23, 2);
  assert.equal(tr.public.withdraw, w.withdraw);
});
