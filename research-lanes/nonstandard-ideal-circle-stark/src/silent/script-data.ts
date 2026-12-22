/**
 * Wire data layout shared by the BCH Script verifier kernels.
 * - Data A (7844 bytes): proof header without the 8-byte magic:
 *   traceRoot(32) quotRoot(32) friRoots(96) finalCoeffs(128) nonce(4)
 *   claims(468*16) qtSamples(64).
 * - Data B (8786 bytes): transcript-derived public values and claim tables:
 *   alpha(16) z(16) gamma(16) delta(16) lambda[3](48)
 *   deltaPow[13](208) zj[13](208) Vj[13](208)
 *   groupLen[13] u16 LE (26) descriptors[472] u8 weights[472](16 each, 7552).
 */
import { concatBytes, sha256 } from "../pool/bytes.ts";
import {
  cmPowNum,
  generatorCm,
  k4Add,
  k4Mul,
  k4MulCm,
  K4_ZERO,
  type K4,
} from "./fastfield.ts";
import { encodeK4, encodeK4List } from "./fri.ts";
import { buildClaimGroups, silentClaimSpecs } from "./deep.ts";
import {
  deriveAlpha,
  deriveDelta,
  deriveGamma,
  deriveLambda,
  deriveZ,
} from "./transcript.ts";
import { SILENT_T } from "./sha-trace.ts";
import type { SilentProof } from "./proof.ts";
import type { SilentPublic } from "./sha-trace.ts";
import { encodeSilentProof } from "./encode.ts";

export const DATA_A_BYTES = 7844;
export const DATA_B_HEADER_BYTES = 112; // alpha,z,gamma,delta,lambdas
export const DATA_B_DELTA_POWS_OFF = 112;
export const DATA_B_ZJ_OFF = 112 + 13 * 16;
export const DATA_B_VJ_OFF = DATA_B_ZJ_OFF + 13 * 16;
export const DATA_B_COUNTS_OFF = DATA_B_VJ_OFF + 13 * 16;
export const DATA_B_DESC_OFF = DATA_B_COUNTS_OFF + 13 * 2;
export const DATA_B_WEIGHTS_OFF = DATA_B_DESC_OFF + 472;
export const DATA_B_BYTES = DATA_B_WEIGHTS_OFF + 472 * 16;
export const SILENT_CLAIM_GROUPS_TOTAL = 472;

export type SilentScriptData = {
  dataA: Uint8Array;
  dataB: Uint8Array;
  alpha: K4;
  z: K4;
  gamma: K4;
  delta: K4;
  lambdas: K4[];
  deltaPows: K4[];
  zj: K4[];
  Vj: K4[];
  groupLens: number[];
  descriptors: Uint8Array;
  weights: K4[];
  descriptorHash: Uint8Array;
};

export function buildSilentScriptData(proof: SilentProof, pub: SilentPublic, seed: Uint8Array): SilentScriptData {
  const claimsBytes = encodeK4List([...proof.claims, ...proof.qtSamples]);
  const alpha = deriveAlpha(seed, proof.traceRoot);
  const z = deriveZ(seed, proof.traceRoot, proof.quotientRoot);
  const gamma = deriveGamma(seed, proof.traceRoot, proof.quotientRoot, z, claimsBytes);
  const delta = deriveDelta(seed, proof.traceRoot, proof.quotientRoot, z, claimsBytes, gamma);
  const lambdas = [
    deriveLambda(seed, 0, proof.traceRoot, proof.quotientRoot, claimsBytes, [proof.friRoots[0]!]),
    deriveLambda(seed, 1, proof.traceRoot, proof.quotientRoot, claimsBytes, [proof.friRoots[0]!, proof.friRoots[1]!]),
    deriveLambda(seed, 2, proof.traceRoot, proof.quotientRoot, claimsBytes, [
      proof.friRoots[0]!,
      proof.friRoots[1]!,
      proof.friRoots[2]!,
    ]),
  ];
  const groups = buildClaimGroups();
  const deltaPows: K4[] = [];
  let dp: K4 = [1, 0, 0, 0];
  for (let j = 0; j < groups.length; j += 1) {
    deltaPows.push(dp);
    dp = k4Mul(dp, delta);
  }
  const gT = generatorCm(SILENT_T);
  const zj = groups.map((g) => k4MulCm(z, cmPowNum(gT, BigInt(g.offset))));
  const Vj: K4[] = [];
  const weights: K4[] = [];
  const descriptors: number[] = [];
  const groupLens: number[] = [];
  const claimMap = new Map<string, K4>();
  // caller must supply proof claims in silentClaimSpecs order; map via group offsets.
  const specs = silentClaimSpecs();
  for (let i = 0; i < specs.length; i += 1) {
    const sp = specs[i]!;
    claimMap.set(`${sp.offset}:${sp.column}`, proof.claims[i]!);
  }
  for (const grp of groups) {
    groupLens.push(grp.claims.length);
    let gp: K4 = [1, 0, 0, 0];
    let V = K4_ZERO;
    for (const cl of grp.claims) {
      weights.push(gp);
      if (cl.kind === "column") {
        const val = claimMap.get(`${grp.offset}:${cl.column}`);
        if (!val) throw new Error(`missing claim ${cl.column}@${grp.offset}`);
        V = k4Add(V, k4Mul(gp, val));
        descriptors.push(cl.column);
      } else {
        V = k4Add(V, k4Mul(gp, proof.qtSamples[cl.index]!));
        descriptors.push(200 + cl.index);
      }
      gp = k4Mul(gp, gamma);
    }
    Vj.push(V);
  }
  if (weights.length !== SILENT_CLAIM_GROUPS_TOTAL) throw new Error(`weights ${weights.length}`);
  const descBytes = Uint8Array.from(descriptors);
  const countBytes = new Uint8Array(26);
  for (let i = 0; i < 13; i += 1) {
    countBytes[2 * i] = groupLens[i]! & 0xff;
    countBytes[2 * i + 1] = groupLens[i]! >> 8;
  }
  const parts: Uint8Array[] = [
    encodeK4(alpha),
    encodeK4(z),
    encodeK4(gamma),
    encodeK4(delta),
    ...lambdas.map(encodeK4),
    ...deltaPows.map(encodeK4),
    ...zj.map(encodeK4),
    ...Vj.map(encodeK4),
    countBytes,
    descBytes,
    ...weights.map(encodeK4),
  ];
  const dataB = concatBytes(...parts);
  if (dataB.length !== DATA_B_BYTES) throw new Error(`dataB size ${dataB.length}`);
  // Data A from encoded proof header (without magic).
  const proofBytes = encodeSilentProof(proof);
  const dataA = proofBytes.slice(8, 8 + DATA_A_BYTES);
  const descriptorHash = sha256(concatBytes(countBytes, descBytes));
  return {
    dataA,
    dataB,
    alpha,
    z,
    gamma,
    delta,
    lambdas,
    deltaPows,
    zj,
    Vj,
    groupLens,
    descriptors: descBytes,
    weights,
    descriptorHash,
  };
}

