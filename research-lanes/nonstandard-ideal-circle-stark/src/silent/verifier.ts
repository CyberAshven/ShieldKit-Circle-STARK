/**
 * Silent-spend verifier (lab oracle in JS; mirrors the Script checks).
 * Verifies commit1/commit2 Merkle openings, the AIR identity at z from sample
 * claims, DEEP F opening at FRI queries, the three arity-8 FRI layers, the
 * final 8-coefficient Laurent polynomial, grind, and query sampling.
 */
import {
  k4Add,
  k4Eq,
  k4Inv,
  k4Mul,
  k4MulCm,
  k4Scale,
  k4Sub,
  K4_ZERO,
  fsub,
  cmPowNum,
  generatorCm,
  type K4,
} from "./fastfield.ts";
import { kElToK4, k4ToKEl } from "./deep.ts";
import {
  buildClaimGroups,
  evaluateConstraintsAtPoint,
  SILENT_TRACE_COMMIT_COLUMNS,
  quotientValueAtZ,
  silentAlphaPowers,
  silentClaimSpecs,
  zTAt,
} from "./deep.ts";
import { decodeK4, domainPointK4, finalPolyEval, foldCoset, verifyFriCoset, FRI_FINAL_SIZE, FRI_LAYER_SIZES, FRI_QUERIES, GRIND_BITS } from "./fri.ts";
import { FIXED_ROW_BYTES, FIXED_TABLE_COLUMNS, readU32Le, SilentMerkle, TRACE_ROW_BYTES } from "./merkle.ts";
import { SILENT_FIXED_ROOT } from "./fixedRoot.ts";
import { SILENT_T } from "./sha-trace.ts";
import {
  deriveAlpha,
  deriveDelta,
  deriveGamma,
  deriveLambda,
  deriveQueryIndices,
  deriveZ,
  grindHash,
  grindOk,
} from "./transcript.ts";
import type { SilentProof } from "./proof.ts";
import type { SilentPublic } from "./sha-trace.ts";
import { encodeK4List } from "./fri.ts";

export type VerifyResult = { ok: true } | { ok: false; reason: string };

const fail = (reason: string): VerifyResult => ({ ok: false, reason });

export function verifySilentProof(proof: SilentProof, pub: SilentPublic, seed: Uint8Array): VerifyResult {
  try {
    if (seed.length !== 32) return fail("seed width");
    const specs = silentClaimSpecs();
    if (proof.claims.length !== specs.length) return fail("claims length");
    if (proof.qtSamples.length !== 4) return fail("qt samples length");
    if (proof.friRoots.length !== 3) return fail("fri roots length");
    if (proof.finalCoeffs.length !== 8) return fail("final coeffs length");
    if (proof.queries.length !== FRI_QUERIES) return fail("query count");
    for (const root of [proof.traceRoot, proof.quotientRoot, ...proof.friRoots]) {
      if (root.length !== 32) return fail("root width");
    }
    const N = FRI_LAYER_SIZES[0];
    const N1 = FRI_LAYER_SIZES[1];
    const N2 = FRI_LAYER_SIZES[2];
    const N3 = FRI_LAYER_SIZES[3];

    const claimsBytes = encodeK4List([...proof.claims, ...proof.qtSamples]);
    const alpha4 = deriveAlpha(seed, proof.traceRoot);
    const z = deriveZ(seed, proof.traceRoot, proof.quotientRoot);
    const gamma = deriveGamma(seed, proof.traceRoot, proof.quotientRoot, z, claimsBytes);
    const delta = deriveDelta(seed, proof.traceRoot, proof.quotientRoot, z, claimsBytes, gamma);
    const lambda1 = deriveLambda(seed, 0, proof.traceRoot, proof.quotientRoot, claimsBytes, [proof.friRoots[0]!]);
    const lambda2 = deriveLambda(seed, 1, proof.traceRoot, proof.quotientRoot, claimsBytes, [
      proof.friRoots[0]!,
      proof.friRoots[1]!,
    ]);
    const lambda3 = deriveLambda(seed, 2, proof.traceRoot, proof.quotientRoot, claimsBytes, [
      proof.friRoots[0]!,
      proof.friRoots[1]!,
      proof.friRoots[2]!,
    ]);

    // Grind and query indices.
    const gh = grindHash(
      seed,
      proof.traceRoot,
      proof.quotientRoot,
      claimsBytes,
      proof.friRoots,
      proof.finalCoeffs,
      proof.grindNonce,
    );
    if (!grindOk(gh, GRIND_BITS)) return fail("grind");
    const indices = deriveQueryIndices(
      seed,
      proof.traceRoot,
      proof.quotientRoot,
      claimsBytes,
      proof.friRoots,
      proof.finalCoeffs,
      proof.grindNonce,
      N,
    );

    // Claim lookup + AIR identity at z.
    const claimMap = new Map<string, K4>();
    for (let i = 0; i < specs.length; i += 1) {
      const sp = specs[i]!;
      claimMap.set(`${sp.offset}:${sp.column}`, proof.claims[i]!);
    }
    const claimLookup = (col: number, offset: number): K4 => {
      const v = claimMap.get(`${offset}:${col}`);
      if (v === undefined) throw new Error(`missing claim ${col}@${offset}`);
      return v;
    };
    const alphaPows = silentAlphaPowers(k4ToKEl(alpha4), 180);
    const point = evaluateConstraintsAtPoint(claimLookup, { alphaPows, pub });
    const Cz = point.value;
    const Qz = quotientValueAtZ(z, proof.qtSamples);
    if (!k4Eq(Cz, k4Mul(zTAt(z), Qz))) return fail("AIR identity at z");

    // DEEP groups.
    const groups = buildClaimGroups();
    const gT = generatorCm(SILENT_T);
    const zjList = groups.map((g) => k4MulCm(z, cmPowNum(gT, BigInt(g.offset))));
    const groupPows: K4[][] = [];
    const groupV: K4[] = [];
    for (const grp of groups) {
      const pows: K4[] = [];
      let gp: K4 = [1, 0, 0, 0];
      let V = K4_ZERO;
      for (const cl of grp.claims) {
        pows.push(gp);
        const value =
          cl.kind === "column" ? claimLookup(cl.column, grp.offset) : proof.qtSamples[cl.index]!;
        V = k4Add(V, k4Mul(gp, value));
        gp = k4Mul(gp, gamma);
      }
      groupPows.push(pows);
      groupV.push(V);
    }
    const deltaPows: K4[] = [];
    {
      let dp: K4 = [1, 0, 0, 0];
      for (let j = 0; j < groups.length; j += 1) {
        deltaPows.push(dp);
        dp = k4Mul(dp, delta);
      }
    }

    for (let qi = 0; qi < proof.queries.length; qi += 1) {
      const qp = proof.queries[qi]!;
      const q = qp.index;
      if (q !== indices[qi]) return fail(`query ${qi} index mismatch`);
      if (q < 0 || q >= N) return fail(`query ${qi} range`);
      if (qp.traceRow.length !== TRACE_ROW_BYTES) return fail(`query ${qi} trace row length`);
      if (qp.fixedRow.length !== FIXED_ROW_BYTES) return fail(`query ${qi} fixed row length`);
      if (qp.quotientRow.length !== 64) return fail(`query ${qi} quotient row length`);
      if (!SilentMerkle.verifyRow(qp.traceRow, q, qp.tracePath, proof.traceRoot)) {
        return fail(`query ${qi} trace merkle`);
      }
      if (!SilentMerkle.verifyRow(qp.fixedRow, q, qp.fixedPath, SILENT_FIXED_ROOT)) {
        return fail(`query ${qi} fixed table merkle`);
      }
      if (!SilentMerkle.verifyRow(qp.quotientRow, q, qp.quotientPath, proof.quotientRoot)) {
        return fail(`query ${qi} quotient merkle`);
      }
      // Decode rows.
      const cols = new Array<number>(SILENT_TRACE_COMMIT_COLUMNS);
      for (let c = 0; c < SILENT_TRACE_COMMIT_COLUMNS; c += 1) cols[c] = readU32Le(qp.traceRow, 4 * c);
      const fixedCols = new Array<number>(FIXED_TABLE_COLUMNS);
      for (let c = 0; c < FIXED_TABLE_COLUMNS; c += 1) fixedCols[c] = readU32Le(qp.fixedRow, 4 * c);
      const mAt = [
        readU32Le(qp.traceRow, 4 * SILENT_TRACE_COMMIT_COLUMNS),
        readU32Le(qp.traceRow, 4 * (SILENT_TRACE_COMMIT_COLUMNS + 1)),
        readU32Le(qp.traceRow, 4 * (SILENT_TRACE_COMMIT_COLUMNS + 2)),
        readU32Le(qp.traceRow, 4 * (SILENT_TRACE_COMMIT_COLUMNS + 3)),
      ] as K4;
      const qtAt: K4[] = [];
      for (let e = 0; e < 4; e += 1) qtAt.push(decodeK4(qp.quotientRow, 16 * e));
      const dq = domainPointK4(N, q);

      // DEEP F(d_q) from the opened rows.
      let Fq: K4 = mAt;
      for (let j = 0; j < groups.length; j += 1) {
        const grp = groups[j]!;
        let Gj = K4_ZERO;
        for (let k = 0; k < grp.claims.length; k += 1) {
          const cl = grp.claims[k]!;
          const w = groupPows[j]![k]!;
          if (cl.kind === "column") {
            const scalar =
              cl.column < SILENT_TRACE_COMMIT_COLUMNS
                ? cols[cl.column]!
                : fixedCols[cl.column - SILENT_TRACE_COMMIT_COLUMNS]!;
            Gj = k4Add(Gj, k4Scale(w, scalar));
          } else {
            Gj = k4Add(Gj, k4Mul(w, qtAt[cl.index]!));
          }
        }
        const denom = k4Sub(dq, zjList[j]!);
        const inv = k4Inv(denom);
        const term = k4Mul(deltaPows[j]!, k4Mul(k4Sub(Gj, groupV[j]!), inv));
        Fq = k4Add(Fq, term);
      }

      // FRI layer 0.
      const i0 = q % N1;
      const k0 = Math.floor(q / N1);
      const op0 = qp.cosets[0]!;
      if (!verifyFriCoset(op0.values, N, i0, op0.path, proof.friRoots[0]!)) {
        return fail(`query ${qi} fri layer0 merkle`);
      }
      if (!k4Eq(op0.values[k0]!, Fq)) return fail(`query ${qi} F opening`);
      const folded1 = foldCoset(op0.values, domainPointK4(N, i0), lambda1);

      // FRI layer 1.
      const i1 = i0 % N2;
      const k1 = Math.floor(i0 / N2);
      const op1 = qp.cosets[1]!;
      if (!verifyFriCoset(op1.values, N1, i1, op1.path, proof.friRoots[1]!)) {
        return fail(`query ${qi} fri layer1 merkle`);
      }
      if (!k4Eq(op1.values[k1]!, folded1)) return fail(`query ${qi} fold1`);
      const folded2 = foldCoset(op1.values, domainPointK4(N1, i1), lambda2);

      // FRI layer 2.
      const i2 = i1 % N3;
      const k2 = Math.floor(i1 / N3);
      const op2 = qp.cosets[2]!;
      if (!verifyFriCoset(op2.values, N2, i2, op2.path, proof.friRoots[2]!)) {
        return fail(`query ${qi} fri layer2 merkle`);
      }
      if (!k4Eq(op2.values[k2]!, folded2)) return fail(`query ${qi} fold2`);
      const folded3 = foldCoset(op2.values, domainPointK4(N2, i2), lambda3);

      // Final Laurent polynomial.
      const w = domainPointK4(FRI_FINAL_SIZE, i2);
      const expected = finalPolyEval(proof.finalCoeffs, w);
      if (!k4Eq(folded3, expected)) return fail(`query ${qi} final polynomial`);
    }
    return { ok: true };
  } catch (e) {
    return fail(`exception: ${(e as Error).message}`);
  }
}
