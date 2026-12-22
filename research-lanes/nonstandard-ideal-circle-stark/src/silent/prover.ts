/**
 * Silent-spend prover: commit1 (trace+M), commit2 (blinded quotient), point
 * samples/AIR check, DEEP F, three arity-8 FRI folds, grind, 27 queries.
 */
import { sha256 } from "../pool/bytes.ts";
import {
  F_P,
  evalKLaurentAt,
  fadd,
  k4Add,
  k4Eq,
  k4FromLimbs,
  ldeColumn,
  k4Inv,
  k4Mul,
  k4Pow,
  K4_ZERO,
  type K4,
} from "./fastfield.ts";
import { kElToK4, k4ToKEl } from "./deep.ts";
import {
  blindQuotientChunks,
  buildFixedCommitment,
  buildQuotientCommitment,
  buildTraceCommitment,
  makeM31Rng,
  makeMCommit,
  quotientChunkLde,
  type M31Rng,
} from "./commit.ts";
import { buildColumnDomain, evaluateQuotient, splitQuotientChunks } from "./quotient.ts";
import { SILENT_T } from "./sha-trace.ts";
import {
  evaluateConstraintsAtPoint,
  makeTraceClaimSampler,
  silentFixedTableLaurent,
  quotientValueAtZ,
  silentAlphaPowers,
  silentClaimSpecs,
  zTAt,
  deepFOnDomain,
  buildClaimGroups,
} from "./deep.ts";
import {
  buildFriTree,
  encodeK4List,
  friCosetPath,
  finalCoeffsFromLayer3,
  foldLayer,
  FRI_LAYER_SIZES,
} from "./fri.ts";
import { encodeFixedRow, encodeQuotientRow, encodeTraceRow } from "./merkle.ts";
import { SILENT_FIXED_ROOT } from "./fixedRoot.ts";
import { bytesToHex } from "../pool/bytes.ts";
import {
  deriveAlpha,
  deriveDelta,
  deriveGamma,
  deriveLambda,
  deriveQueryIndices,
  deriveZ,
  grindNonce,
} from "./transcript.ts";
import type { SilentProof, SilentQueryProof } from "./proof.ts";
import type { SilentTrace } from "./sha-trace.ts";

function cryptoM31Rng(): M31Rng {
  return () => {
    const b = new Uint32Array(1);
    crypto.getRandomValues(b);
    return b[0]! % F_P;
  };
}

function evalQtAt(qLimbs: readonly Float64Array[], z: K4, zInvHalf: K4): K4 {
  let acc = K4_ZERO;
  for (let j = SILENT_T - 1; j >= 0; j -= 1) {
    acc = k4Add(k4Mul(acc, z), [qLimbs[0]![j]!, qLimbs[1]![j]!, qLimbs[2]![j]!, qLimbs[3]![j]!]);
  }
  return k4Mul(acc, zInvHalf);
}

export type ProveSilentOptions = {
  seed: Uint8Array;
  mRng?: M31Rng;
  blindRng?: M31Rng;
};

export function proveSilent(trace: SilentTrace, opts: ProveSilentOptions): SilentProof {
  const { seed } = opts;
  if (seed.length !== 32) throw new Error("silent prover seed width");
  const N = FRI_LAYER_SIZES[0];
  const N1 = FRI_LAYER_SIZES[1];
  const N2 = FRI_LAYER_SIZES[2];
  const N3 = FRI_LAYER_SIZES[3];
  const mRng = opts.mRng ?? cryptoM31Rng();
  const blindRng = opts.blindRng ?? cryptoM31Rng();
  const pub = trace.public;

  // Commit 1: trace columns + M.
  const domain = buildColumnDomain(trace.rows, N);
  const fixedLC = silentFixedTableLaurent(pub);
  const fixedL = fixedLC.map((lc) => ldeColumn(lc, N));
  const fixedTree = buildFixedCommitment(fixedL);
  if (bytesToHex(fixedTree.root) !== bytesToHex(SILENT_FIXED_ROOT)) {
    throw new Error("silent prover: fixed table root mismatch");
  }
  const allLC = [...domain.LC, ...fixedLC];
  const allL = [...domain.L, ...fixedL];
  const mCommit = makeMCommit(N, mRng);
  const traceTree = buildTraceCommitment(domain.L, mCommit);
  const traceRoot = traceTree.root;

  // alpha and commit 2.
  const alpha4 = deriveAlpha(seed, traceRoot);
  const alpha = k4ToKEl(alpha4);
  const q = evaluateQuotient(trace, { M: 4 * SILENT_T, alpha });
  const chunks = splitQuotientChunks(q);
  const blinded = blindQuotientChunks(chunks, blindRng);
  const qtLde = quotientChunkLde(blinded, N);
  const quotientTree = buildQuotientCommitment(qtLde);
  const quotientRoot = quotientTree.root;

  // z, samples.
  const z = deriveZ(seed, traceRoot, quotientRoot);
  const specs = silentClaimSpecs();
  const sampler = makeTraceClaimSampler(allLC, z);
  const claims: K4[] = [];
  const claimMap = new Map<string, K4>();
  for (const sp of specs) {
    const v = sampler(sp.column, sp.offset);
    claims.push(v);
    claimMap.set(`${sp.offset}:${sp.column}`, v);
  }
  const zInv = k4Inv(z);
  const zInvHalf = k4Pow(zInv, BigInt(SILENT_T / 2));
  const qtSamples = blinded.q.map((qi) => evalQtAt(qi, z, zInvHalf));

  // AIR identity at z: C(z) = Z_T(z) Q(z).
  const alphaPows = silentAlphaPowers(alpha, 180);
  const claimLookup = (col: number, offset: number): K4 => {
    const v = claimMap.get(`${offset}:${col}`);
    if (v === undefined) throw new Error(`missing claim ${col}@${offset}`);
    return v;
  };
  const pointCheck = evaluateConstraintsAtPoint(claimLookup, { alphaPows, pub });
  const Cz = pointCheck.value;
  const Qz = quotientValueAtZ(z, qtSamples);
  if (!k4Eq(Cz, k4Mul(zTAt(z), Qz))) throw new Error("silent prover: AIR identity failed at z");

  const claimsBytes = encodeK4List([...claims, ...qtSamples]);
  const gamma = deriveGamma(seed, traceRoot, quotientRoot, z, claimsBytes);
  const delta = deriveDelta(seed, traceRoot, quotientRoot, z, claimsBytes, gamma);

  // DEEP F on the LDE domain.
  const F = deepFOnDomain({
    columnsLde: allL,
    mLde: mCommit.lde,
    qtLde,
    claimSampler: claimLookup,
    qtSamples,
    z,
    gamma,
    delta,
  });
  const values0: K4[] = new Array(N);
  for (let i = 0; i < N; i += 1) {
    values0[i] = k4FromLimbs(F[0]![i]!, F[1]![i]!, F[2]![i]!, F[3]![i]!);
  }

  // FRI fold 1.
  const friTree0 = buildFriTree(values0);
  const root0 = friTree0.root;
  const lambda1 = deriveLambda(seed, 0, traceRoot, quotientRoot, claimsBytes, [root0]);
  const values1 = foldLayer(values0, N, lambda1);

  // FRI fold 2.
  const friTree1 = buildFriTree(values1);
  const root1 = friTree1.root;
  const lambda2 = deriveLambda(seed, 1, traceRoot, quotientRoot, claimsBytes, [root0, root1]);
  const values2 = foldLayer(values1, N1, lambda2);

  // FRI fold 3.
  const friTree2 = buildFriTree(values2);
  const root2 = friTree2.root;
  const lambda3 = deriveLambda(seed, 2, traceRoot, quotientRoot, claimsBytes, [root0, root1, root2]);
  const values3 = foldLayer(values2, N2, lambda3);
  const finalRes = finalCoeffsFromLayer3(values3);
  if (finalRes.outside !== 0) throw new Error(`silent prover: final support outside ${finalRes.outside}`);
  const finalCoeffs = finalRes.coeffs;
  const friRoots = [root0, root1, root2];

  const nonce = grindNonce(seed, traceRoot, quotientRoot, claimsBytes, friRoots, finalCoeffs, 20);
  const indices = deriveQueryIndices(seed, traceRoot, quotientRoot, claimsBytes, friRoots, finalCoeffs, nonce, N);

  const queries: SilentQueryProof[] = indices.map((q) => {
    const traceRow = encodeTraceRow(domain.L, mCommit.lde, q);
    const tracePath = traceTree.path(q);
    const fixedRow = encodeFixedRow(fixedL, q);
    const fixedPath = fixedTree.path(q);
    const quotientRow = encodeQuotientRow(qtLde, q);
    const quotientPath = quotientTree.path(q);
    const i0 = q % N1;
    const y0 = Array.from({ length: 8 }, (_, k) => values0[i0 + k * N1]!);
    const p0 = friCosetPath(friTree0, N, i0);
    const i1 = i0 % N2;
    const y1 = Array.from({ length: 8 }, (_, k) => values1[i1 + k * N2]!);
    const p1 = friCosetPath(friTree1, N1, i1);
    const i2 = i1 % N3;
    const y2 = Array.from({ length: 8 }, (_, k) => values2[i2 + k * N3]!);
    const p2 = friCosetPath(friTree2, N2, i2);
    return {
      index: q,
      traceRow,
      tracePath,
      fixedRow,
      fixedPath,
      quotientRow,
      quotientPath,
      cosets: [
        { values: y0, path: p0 },
        { values: y1, path: p1 },
        { values: y2, path: p2 },
      ],
    };
  });

  return {
    traceRoot,
    quotientRoot,
    friRoots,
    finalCoeffs,
    grindNonce: nonce,
    claims,
    qtSamples,
    queries,
  };
}

