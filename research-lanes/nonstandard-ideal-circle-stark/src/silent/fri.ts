/**
 * Silent-spend FRI primitives (arity 8, three folds) and bit-reversed FRI Merkle trees.
 * Layer sizes: N=2^18 -> 2^15 -> 2^12 -> 2^9 (final Laurent polynomial, 8 coeffs, exponents -4..3).
 * FRI tree leaf position = bitReverse(domain index, log2(size)), so each fold coset
 * {i + k*size/8} is an aligned 8-leaf subtree; an opening needs only log2(size)-3 siblings.
 */
import { concatBytes, sha256 } from "../pool/bytes.ts";
import {
  cmAdd,
  cmConj,
  cmMul,
  cmPow,
  cmPowNum,
  fadd,
  finv,
  fmul,
  fneg,
  fsub,
  generatorCm,
  k4Add,
  k4Mul,
  k4MulCm,
  k4Scale,
  k4Pow,
  K4_ZERO,
  K4_ONE,
  type Cm,
  type K4,
  kPowers,
  k4Eq,
} from "./fastfield.ts";
import { SilentMerkle } from "./merkle.ts";
import { extractKLaurentCoeffs } from "./deep.ts";
import { SILENT_FRI_FOLDS, SILENT_FRI_QUERIES, SILENT_GRIND_BITS, SILENT_N, SILENT_T } from "./domain.ts";

export const FRI_ARITY = 8;
export const FRI_N = SILENT_N;
export const FRI_LAYER_SIZES = [FRI_N, FRI_N / 8, FRI_N / 64, FRI_N / 512] as const;
export const FRI_FINAL_SIZE = FRI_LAYER_SIZES[3];
export const FRI_FINAL_EXP_MIN = -4;
export const FRI_FINAL_EXP_MAX = 3;
export const FRI_FINAL_LEN = 8;
export const FRI_QUERIES = SILENT_FRI_QUERIES;
export const GRIND_BITS = SILENT_GRIND_BITS;

function log2(n: number): number {
  if (n < 1 || (n & (n - 1)) !== 0) throw new Error("log2 power of two");
  return Math.log2(n);
}

export function bitReverse(x: number, bits: number): number {
  let r = 0;
  for (let i = 0; i < bits; i += 1) {
    r = (r << 1) | (x & 1);
    x >>= 1;
  }
  return r;
}

export function encodeK4(value: K4): Uint8Array {
  const out = new Uint8Array(16);
  for (let l = 0; l < 4; l += 1) {
    const v = value[l]!;
    const o = 4 * l;
    out[o] = v & 0xff;
    out[o + 1] = (v >>> 8) & 0xff;
    out[o + 2] = (v >>> 16) & 0xff;
    out[o + 3] = (v >>> 24) & 0xff;
  }
  return out;
}

export function decodeK4(bytes: Uint8Array, offset = 0): K4 {
  if (bytes.length < offset + 16) throw new Error("decodeK4 short");
  const limb = (o: number): number => {
    const v =
      (bytes[offset + o]! |
        (bytes[offset + o + 1]! << 8) |
        (bytes[offset + o + 2]! << 16) |
        (bytes[offset + o + 3]! << 24)) >>>
      0;
    if (v >= 2147483647) throw new Error("decodeK4 limb");
    return v;
  };
  return [limb(0), limb(4), limb(8), limb(12)] as const;
}

export function encodeK4List(values: readonly K4[]): Uint8Array {
  const out = new Uint8Array(values.length * 16);
  for (let i = 0; i < values.length; i += 1) out.set(encodeK4(values[i]!), i * 16);
  return out;
}

export function friLeafHash(value: K4): Uint8Array {
  return sha256(encodeK4(value));
}

/** Build a FRI Merkle tree with leaves in bit-reversed domain-index order. */
export function buildFriTree(values: readonly K4[]): SilentMerkle {
  const n = values.length;
  const bits = log2(n);
  const natural: Uint8Array[] = new Array(n);
  for (let i = 0; i < n; i += 1) natural[i] = friLeafHash(values[i]!);
  const ordered: Uint8Array[] = new Array(n);
  for (let pos = 0; pos < n; pos += 1) ordered[pos] = natural[bitReverse(pos, bits)]!;
  return new SilentMerkle(ordered);
}

/** Sibling hashes for an aligned 8-leaf coset subtree (bottom-up, log2(L)-3 nodes). */
export function friCosetPath(tree: SilentMerkle, layerSize: number, baseIndex: number): Uint8Array[] {
  const bits = log2(layerSize);
  const block = bitReverse(baseIndex, bits - 3);
  const path: Uint8Array[] = [];
  let idx = block;
  for (let level = 3; level < tree.depth; level += 1) {
    path.push(tree.layers[level]![idx ^ 1]!);
    idx >>= 1;
  }
  if (path.length !== bits - 3) throw new Error("friCosetPath length");
  return path;
}

/** Verify an aligned 8-leaf coset opening against a bit-reversed FRI tree root. */
export function verifyFriCoset(
  values: readonly K4[],
  layerSize: number,
  baseIndex: number,
  path: readonly Uint8Array[],
  root: Uint8Array,
): boolean {
  if (values.length !== 8) return false;
  const bits = log2(layerSize);
  if (baseIndex < 0 || baseIndex >= layerSize / 8) return false;
  if (path.length !== bits - 3) return false;
  const block = bitReverse(baseIndex, bits - 3);
  // Position r within the block corresponds to domain index k = bitReverse(r,3).
  const leafPos: Uint8Array[] = new Array(8);
  for (let r = 0; r < 8; r += 1) {
    const k = bitReverse(r, 3);
    leafPos[r] = friLeafHash(values[k]!);
  }
  let layer = leafPos;
  for (let d = 0; d < 3; d += 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < layer.length; i += 2) next.push(sha256(concatBytes(layer[i]!, layer[i + 1]!)));
    layer = next;
  }
  let acc = layer[0]!;
  let idx = block;
  for (const sib of path) {
    if (sib.length !== 32) return false;
    acc = sha256(idx & 1 ? concatBytes(sib, acc) : concatBytes(acc, sib));
    idx >>= 1;
  }
  if (idx !== 0) return false;
  for (let j = 0; j < 32; j += 1) if (acc[j] !== root[j]) return false;
  return true;
}

const OMEGA8 = generatorCm(8);
const INV8 = finv(8);
const FOLD_TWIDDLE: Cm[][] = (() => {
  const out: Cm[][] = [];
  for (let m = 0; m < 8; m += 1) {
    const row: Cm[] = [];
    for (let k = 0; k < 8; k += 1) {
      const e = (8 - ((k * m) % 8)) % 8;
      row.push(cmPowNum(OMEGA8, BigInt(e)));
    }
    out.push(row);
  }
  return out;
})();

/** Inverse of a K element known to be a circle point [x-2y,0,y,0]. */
export function circleK4Inverse(z: K4): K4 {
  if (z[1] !== 0 || z[3] !== 0) throw new Error("circleK4Inverse: not a circle point");
  const y = z[2];
  const fourY = fadd(fadd(y, y), fadd(y, y));
  return [fadd(z[0], fourY), 0, fneg(y), 0];
}

/**
 * Arity-8 fold of one coset: interpolate the degree<8 polynomial through
 * y_k at z*omega8^k and evaluate it at lambda.
 */
export function foldCoset(y: readonly K4[], zK: K4, lambda: K4): K4 {
  if (y.length !== 8) throw new Error("foldCoset length");
  const d: K4[] = new Array(8);
  for (let m = 0; m < 8; m += 1) {
    let sum = K4_ZERO;
    for (let k = 0; k < 8; k += 1) {
      sum = k4Add(sum, k4MulCm(y[k]!, FOLD_TWIDDLE[m]![k]!));
    }
    d[m] = k4Scale(sum, INV8);
  }
  const ratio = k4Mul(lambda, circleK4Inverse(zK));
  let acc = d[7]!;
  for (let m = 6; m >= 0; m -= 1) acc = k4Add(k4Mul(acc, ratio), d[m]!);
  return acc;
}

/** Domain point d_i = g_{2L}^{2i+1} for a layer of size L, as K4. */
export function domainPointK4(layerSize: number, index: number): K4 {
  const g2L = generatorCm(2 * layerSize);
  const gL = generatorCm(layerSize);
  const z = cmMul(g2L, cmPowNum(gL, BigInt(index)));
  return [fsub(z[0], fadd(z[1], z[1])), 0, z[1], 0];
}

/** Fold a full layer of size L to size L/8 at challenge lambda. */
export function foldLayer(values: readonly K4[], L: number, lambda: K4): K4[] {
  if (values.length !== L || (L & (L - 1)) !== 0 || L < 8) throw new Error("foldLayer size");
  const outLen = L / 8;
  const out: K4[] = new Array(outLen);
  const g2L = generatorCm(2 * L);
  const step = generatorCm(L);
  let cur: Cm = [g2L[0], g2L[1]];
  for (let i = 0; i < outLen; i += 1) {
    const zK: K4 = [fsub(cur[0], fadd(cur[1], cur[1])), 0, cur[1], 0];
    const y: K4[] = new Array(8);
    for (let k = 0; k < 8; k += 1) y[k] = values[i + k * outLen]!;
    out[i] = foldCoset(y, zK, lambda);
    cur = cmMul(cur, step);
  }
  return out;
}

/** Evaluate the final 8-coefficient Laurent polynomial (exponents -4..3) at circle point wK. */
export function finalPolyEval(coeffs: readonly K4[], wK: K4): K4 {
  if (coeffs.length !== 8) throw new Error("finalPolyEval coeffs");
  const wInv = circleK4Inverse(wK);
  // Start at w^{-4} = (w^{-1})^4, then step by *w for exponents -4..3.
  let pw = k4Scale(k4Mul(k4Mul(wInv, wInv), k4Mul(wInv, wInv)), 1);
  let acc = K4_ZERO;
  for (let i = 0; i < 8; i += 1) {
    acc = k4Add(acc, k4Mul(coeffs[i]!, pw));
    if (i < 7) pw = k4Mul(pw, wK);
  }
  return acc;
}

/** Extract the final Laurent polynomial (exponents -4..3) from layer-3 values. */
export function finalCoeffsFromLayer3(values: readonly K4[]): { coeffs: K4[]; outside: number } {
  const n = values.length;
  if (n !== FRI_FINAL_SIZE) throw new Error("finalCoeffsFromLayer3 size");
  const limbs = [new Float64Array(n), new Float64Array(n), new Float64Array(n), new Float64Array(n)];
  for (let i = 0; i < n; i += 1) {
    const v = values[i]!;
    limbs[0]![i] = v[0];
    limbs[1]![i] = v[1];
    limbs[2]![i] = v[2];
    limbs[3]![i] = v[3];
  }
  const all = extractKLaurentCoeffs(limbs, n);
  const half = n / 2;
  let outside = 0;
  for (let idx = 0; idx < n; idx += 1) {
    const k = idx - half;
    if (k >= FRI_FINAL_EXP_MIN && k <= FRI_FINAL_EXP_MAX) continue;
    if (
      all[0]![idx] !== 0 ||
      all[1]![idx] !== 0 ||
      all[2]![idx] !== 0 ||
      all[3]![idx] !== 0
    ) {
      outside += 1;
    }
  }
  const coeffs: K4[] = [];
  for (let k = FRI_FINAL_EXP_MIN; k <= FRI_FINAL_EXP_MAX; k += 1) {
    const idx = k + half;
    coeffs.push([all[0]![idx]!, all[1]![idx]!, all[2]![idx]!, all[3]![idx]!]);
  }
  return { coeffs, outside };
}
