import test from "node:test";
import assert from "node:assert/strict";
import { fixtureTrace } from "./silent-fixture.ts";
import { buildColumnDomain, evaluateQuotient, splitQuotientChunks } from "../src/silent/quotient.ts";
import { blindQuotientChunks, makeM31Rng, makeMCommit, quotientChunkLde } from "../src/silent/commit.ts";
import { evalKLaurentAt, k4Add, k4Eq, k4Mul, ldeColumn } from "../src/silent/fastfield.ts";
import { kEl } from "../src/silent/field.ts";
import {
  buildClaimGroups,
  deepFOnDomain,
  evaluateConstraintsAtPoint,
  silentFixedTableLaurent,
  extractKLaurentCoeffs,
  makeTraceClaimSampler,
  quotientValueAtZ,
  silentAlphaPowers,
  silentClaimSpecs,
  zTAt,
} from "../src/silent/deep.ts";
import { SILENT_T } from "../src/silent/sha-trace.ts";
import { proveSilent } from "../src/silent/prover.ts";
import { verifySilentProof } from "../src/silent/verifier.ts";
import { decodeSilentProof, encodeSilentProof, SILENT_PROOF_BYTES } from "../src/silent/encode.ts";

test("silent deep: point AIR identity and F degree at M=4T", () => {
  const T = SILENT_T;
  const M = 4 * T;
  const { trace } = fixtureTrace();
  const alpha = kEl(0x1111111n, 0x2222222n, 0x3333333n, 0x4444444n);
  const q = evaluateQuotient(trace, { M, alpha });
  const chunks = splitQuotientChunks(q);
  const blinded = blindQuotientChunks(chunks, makeM31Rng(777));
  const Mpoly = makeMCommit(M, makeM31Rng(1234));
  const domain = buildColumnDomain(trace.rows, M);
  const fixedLC = silentFixedTableLaurent(trace.public);
  const fixedL = fixedLC.map((lc) => ldeColumn(lc, M));
  const allLC = [...domain.LC, ...fixedLC];
  const allL = [...domain.L, ...fixedL];
  const qtLde = quotientChunkLde(blinded, M);
  const z = [0x1234567, 0x2345678, 0x3456789, 0x456789a] as const;
  const gamma = [0x7654321, 0x6543210, 0x5432109, 0x4321098] as const;
  const delta = [0x0abcdef, 0x1bcdef0, 0x2cdef01, 0x3def012] as const;
  const qtSamples = blinded.q.map((qi) => evalKLaurentAt(qi, z));
  const specs = silentClaimSpecs();
  const sampler = makeTraceClaimSampler(allLC, z);
  const claims: (readonly [number, number, number, number])[] = [];
  const claimMap = new Map<string, typeof claims[number]>();
  for (const sp of specs) {
    const v = sampler(sp.column, sp.offset);
    claims.push(v);
    claimMap.set(`${sp.offset}:${sp.column}`, v);
  }
  const claimLookup = (col: number, offset: number) => {
    const v = claimMap.get(`${offset}:${col}`);
    if (!v) throw new Error("missing");
    return v;
  };
  const point = evaluateConstraintsAtPoint(claimLookup, {
    alphaPows: silentAlphaPowers(alpha, 180),
    pub: trace.public,
  });
  const Qz = quotientValueAtZ(z, qtSamples);
  assert.equal(k4Eq(point.value, k4Mul(zTAt(z), Qz)), true);

  const F = deepFOnDomain({
    columnsLde: allL,
    mLde: Mpoly.lde,
    qtLde,
    claimSampler: claimLookup,
    qtSamples,
    z,
    gamma,
    delta,
  });
  const coeffs = extractKLaurentCoeffs(F, M);
  let outside = 0;
  let inside = 0;
  const half = M / 2;
  for (let idx = 0; idx < M; idx += 1) {
    const k = idx - half;
    let any = false;
    for (let l = 0; l < 4; l += 1) if (coeffs[l]![idx] !== 0) any = true;
    if (!any) continue;
    if (k < -T / 2 || k >= T / 2) outside += 1;
    else inside += 1;
  }
  assert.equal(outside, 0);
  assert.equal(inside, T);
  assert.equal(buildClaimGroups().reduce((n, g) => n + g.claims.length, 0), specs.length + 4);
});

test(
  "silent proof: full proof verifies and mutations reject",
  { skip: !process.env.SILENT_FULL_PROOF, timeout: 300000 },
  () => {
    const { trace } = fixtureTrace();
    const seed = new Uint8Array(32).fill(7);
    const proof = proveSilent(trace, { seed, mRng: makeM31Rng(12345), blindRng: makeM31Rng(67890) });
    assert.deepEqual(verifySilentProof(proof, trace.public, seed), { ok: true });
    const wire = encodeSilentProof(proof);
    assert.equal(wire.length, SILENT_PROOF_BYTES);
    const decoded = decodeSilentProof(wire);
    assert.deepEqual(verifySilentProof(decoded, trace.public, seed), { ok: true });
    // Mutations.
    const badClaim = proof.claims.slice();
    badClaim[0] = k4Add(badClaim[0]!, [1, 0, 0, 0]);
    assert.equal(verifySilentProof({ ...proof, claims: badClaim }, trace.public, seed).ok, false);
    const badQt = proof.qtSamples.slice();
    badQt[0] = k4Add(badQt[0]!, [1, 0, 0, 0]);
    assert.equal(verifySilentProof({ ...proof, qtSamples: badQt }, trace.public, seed).ok, false);
    const badFinal = proof.finalCoeffs.slice();
    badFinal[0] = k4Add(badFinal[0]!, [1, 0, 0, 0]);
    assert.equal(verifySilentProof({ ...proof, finalCoeffs: badFinal }, trace.public, seed).ok, false);
    assert.equal(verifySilentProof({ ...proof, grindNonce: proof.grindNonce + 1 }, trace.public, seed).ok, false);
    const badQuery = proof.queries.map((q) => ({ ...q }));
    badQuery[0] = { ...badQuery[0]!, index: badQuery[0]!.index ^ 1 };
    assert.equal(verifySilentProof({ ...proof, queries: badQuery }, trace.public, seed).ok, false);
    const badRoot = proof.traceRoot.slice();
    badRoot[0] = badRoot[0]! ^ 1;
    assert.equal(verifySilentProof({ ...proof, traceRoot: badRoot }, trace.public, seed).ok, false);
  },
);
