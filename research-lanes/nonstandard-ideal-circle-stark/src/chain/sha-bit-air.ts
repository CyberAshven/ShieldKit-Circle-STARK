/**
 * AmountCommit SHA-256 bit-AIR (compression 0, 96 columns) fused into occupancy.
 * TRACE bits are 0/1; LDE interpolants are M31. Booleanity C = T(T−1) vanishes
 * on TRACE, Q = C/Z is the occupancy FRI target (public algebraicC is already 0).
 * 36 query openings of 16 columns sit in each of 6 fold unlockings (same queries,
 * not extra inputs). Occupancy tLde mixes booleanity Q. Note-auth concatenates
 * T into 384-byte leaves, walks hashBitRoot, and EQUALVERIFYs T(T−1) vs packed C.
 * Round-function next-row gates stay JS until cargo allows T(ωx).
 */
import { vanishingOnTrace } from "../backends/circle/air.ts";
import type { CirclePoint } from "../backends/circle/group.ts";
import { interpolateCircle, evalCirclePoly } from "../backends/circle/interpolate.ts";
import { MerkleTree } from "../backends/circle/merkle.ts";
import { add, encodeLe, inv, mul, sub, type M31El } from "../backends/circle/m31.ts";
import { FRI_QUERIES, TRACE_LEN } from "../backends/circle/params.ts";
import type { InternalHash } from "../backends/circle/internal-hash.ts";
import { concatBytes } from "../pool/bytes.ts";
import {
  BITS_PER_GROUP,
  buildHashBitTrace,
  noteAuthPublicsFromWitness,
  type NoteAuthWitness,
} from "./note-auth-air.ts";
import { shaPublicPrefix } from "./sha-lde.ts";

export const SHA_BIT_GROUP_COLS = BITS_PER_GROUP;
export const SHA_BIT_FOLDS = 6;
export const SHA_BIT_COLS_PER_FOLD = SHA_BIT_GROUP_COLS / SHA_BIT_FOLDS;
/** 32 query-independent 256-leaf LDE (depth 8). Occupancy mix is on FRI_N separately. */
export const SHA_BIT_QUERIES = 32;
export const SHA_BIT_N = TRACE_LEN * 4;
export const SHA_BIT_PREFIX = 12;
export const SHA_BIT_FELT_BYTES = SHA_BIT_GROUP_COLS * 4;
export const SHA_BIT_LEAF_BYTES = SHA_BIT_PREFIX + SHA_BIT_FELT_BYTES;
export const SHA_BIT_SHARD_BYTES = SHA_BIT_QUERIES * SHA_BIT_COLS_PER_FOLD * 4;
export const SHA_BIT_PATH_DEPTH = 8;
const PATH_STEP = 33;
export const SHA_BIT_COMPACT = SHA_BIT_PATH_DEPTH * PATH_STEP;
export const SHA_BIT_COMPACT_LEN = SHA_BIT_QUERIES * SHA_BIT_COMPACT;

function fullPath(parentIndex: number, parentPath: Uint8Array[]): Uint8Array {
  const n = parentPath.length;
  const out = new Uint8Array(n * PATH_STEP);
  let i = parentIndex;
  for (let s = 0; s < n; s += 1) {
    out[s * PATH_STEP] = i & 1;
    out.set(parentPath[s]!, s * PATH_STEP + 1);
    i >>= 1;
  }
  return out;
}

export function amountCommitColumns(w: NoteAuthWitness): M31El[][] {
  return buildHashBitTrace(w).columns.slice(0, SHA_BIT_GROUP_COLS);
}

export function columnLde(col: M31El[], small: CirclePoint[], big: CirclePoint[]): M31El[] {
  const interp = interpolateCircle(small, col);
  return big.map((p) => evalCirclePoly(interp, p));
}

export function encodeShaBitLeaf(prefix: Uint8Array, felts: M31El[]): Uint8Array {
  if (prefix.length !== SHA_BIT_PREFIX) throw new Error("sha-bit prefix");
  if (felts.length !== SHA_BIT_GROUP_COLS) throw new Error("sha-bit leaf");
  const out = new Uint8Array(SHA_BIT_LEAF_BYTES);
  out.set(prefix, 0);
  for (let i = 0; i < felts.length; i += 1) out.set(encodeLe(felts[i]!), SHA_BIT_PREFIX + i * 4);
  return out;
}

export function parseFeltBytes(bytes: Uint8Array): M31El[] {
  if (bytes.length !== SHA_BIT_FELT_BYTES) throw new Error("sha-bit felts");
  const out: M31El[] = [];
  for (let i = 0; i < SHA_BIT_GROUP_COLS; i += 1) {
    const o = i * 4;
    out.push(BigInt(bytes[o]!) | (BigInt(bytes[o + 1]!) << 8n) | (BigInt(bytes[o + 2]!) << 16n) | (BigInt(bytes[o + 3]!) << 24n));
  }
  return out;
}

export function decodeShaBitFelts(leaf: Uint8Array): M31El[] {
  if (leaf.length !== SHA_BIT_LEAF_BYTES) throw new Error("sha-bit leaf bytes");
  return parseFeltBytes(leaf.subarray(SHA_BIT_PREFIX));
}

export function shaBitLdeLeaves(
  w: NoteAuthWitness,
  small: CirclePoint[],
  big: CirclePoint[],
  prefixOverride?: Uint8Array,
): {
  columnsLde: M31El[][];
  leaves: Uint8Array[];
  prefix: Uint8Array;
} {
  const cols = amountCommitColumns(w);
  const columnsLde = cols.map((c) => columnLde(c, small, big));
  const prefix = prefixOverride ?? shaPublicPrefix(noteAuthPublicsFromWitness(w));
  if (prefix.length !== SHA_BIT_PREFIX) throw new Error("sha-bit prefix");
  const leaves = Array.from({ length: big.length }, (_, i) =>
    encodeShaBitLeaf(prefix, columnsLde.map((c) => c[i]!)),
  );
  return { columnsLde, leaves, prefix };
}

/** Booleanity Q on `big` (occupancy FRI_N). Honest C = T(T−1) vanishes on TRACE. */
export function booleanityMixLde(
  columnsLde: M31El[][],
  small: CirclePoint[],
  big: CirclePoint[],
  hash: InternalHash,
  bitRoot: Uint8Array,
): { qLde: M31El[]; cLde: M31El[] } {
  const alpha = booleanityAlpha(hash, bitRoot);
  const qLde = booleanityBatchQLde(columnsLde, small, big, alpha);
  const zLde = vanishingOnTrace(big, small);
  const cLde = qLde.map((q, i) => mul(q, zLde[i]!));
  return { qLde, cLde };
}

type Poly = M31El[];

function trimPoly(p: Poly): Poly {
  let i = p.length - 1;
  while (i > 0 && p[i] === 0n) i -= 1;
  return p.slice(0, i + 1);
}

function polyAdd(a: Poly, b: Poly): Poly {
  const n = Math.max(a.length, b.length);
  const out: Poly = [];
  for (let i = 0; i < n; i += 1) out.push(add(a[i] ?? 0n, b[i] ?? 0n));
  return trimPoly(out);
}

function polySub(a: Poly, b: Poly): Poly {
  const n = Math.max(a.length, b.length);
  const out: Poly = [];
  for (let i = 0; i < n; i += 1) out.push(sub(a[i] ?? 0n, b[i] ?? 0n));
  return trimPoly(out);
}

function polyMul(a: Poly, b: Poly): Poly {
  const out: Poly = Array.from({ length: a.length + b.length - 1 }, () => 0n);
  for (let i = 0; i < a.length; i += 1) {
    for (let j = 0; j < b.length; j += 1) {
      out[i + j] = add(out[i + j]!, mul(a[i]!, b[j]!));
    }
  }
  return trimPoly(out);
}

function polyScale(a: Poly, c: M31El): Poly {
  return a.map((v) => mul(v, c));
}

function polyDivMod(a: Poly, b: Poly): { q: Poly; r: Poly } {
  let r = trimPoly(a.slice());
  const q: Poly = Array.from({ length: Math.max(0, r.length - b.length + 1) }, () => 0n);
  const invLead = inv(b[b.length - 1]!);
  while (r.length >= b.length && !(r.length === 1 && r[0] === 0n)) {
    const shift = r.length - b.length;
    const c = mul(r[r.length - 1]!, invLead);
    q[shift] = add(q[shift]!, c);
    for (let j = 0; j < b.length; j += 1) {
      r[shift + j] = sub(r[shift + j]!, mul(c, b[j]!));
    }
    r = trimPoly(r);
  }
  return { q: trimPoly(q), r: trimPoly(r) };
}

function polyEval(p: Poly, x: M31El): M31El {
  let acc = 0n;
  for (let i = p.length - 1; i >= 0; i -= 1) acc = add(mul(acc, x), p[i]!);
  return acc;
}

/** Convert Newton form (xs, coeffs) to power basis over M31. */
function newtonToPower(xs: M31El[], coeffs: M31El[]): Poly {
  let basis: Poly = [1n];
  let out: Poly = [0n];
  for (let i = 0; i < coeffs.length; i += 1) {
    out = polyAdd(out, polyScale(basis, coeffs[i]!));
    if (i < xs.length) basis = polyMul(basis, [sub(0n, xs[i]!), 1n]);
  }
  return trimPoly(out);
}

/**
 * Booleanity Q = C / Z on the occupancy FRI domain, where
 * C = sum_c alpha^c T_c(T_c - 1) is a circle polynomial (T_c = E_c(x)+y O_c(x)).
 *
 * C vanishes on the trace domain, so C_e and C_o are exact multiples of
 * Z(x) = prod_{i < n/2} (x - x_i). Pointwise division by zLde set the
 * removable values at Z = 0 to zero, producing a full-support function on the
 * FRI domain and no low-degree codeword at all. Compute the polynomial
 * quotient instead: Q = (C_e/Z)(x) + y (C_o/Z)(x), evaluated at every point.
 */
export function booleanityBatchQLde(
  columnsLde: M31El[][],
  small: CirclePoint[],
  big: CirclePoint[],
  alpha: M31El,
): M31El[] {
  const xs = small.slice(0, small.length / 2).map((p) => p.x);
  let zPoly: Poly = [1n];
  for (const x of xs) zPoly = polyMul(zPoly, [sub(0n, x), 1n]);

  let ce: Poly = [0n];
  let co: Poly = [0n];
  let pow = 1n;
  const step = big.length / small.length;
  const oneMinusX2: Poly = [1n, 0n, sub(0n, 1n)];

  for (let c = 0; c < columnsLde.length; c += 1) {
    const colLde = columnsLde[c]!;
    const traceCol = small.map((_, k) => colLde[k * step]!);
    const interp = interpolateCircle(small, traceCol);
    const e = newtonToPower(interp.xs, interp.even);
    const o = newtonToPower(interp.xs, interp.odd);
    const e2 = polyMul(e, e);
    const o2 = polyMul(o, o);
    const ceTerm = polySub(polyAdd(e2, polyMul(oneMinusX2, o2)), e);
    const coTerm = polySub(polyScale(polyMul(e, o), 2n), o);
    ce = polyAdd(ce, polyScale(ceTerm, pow));
    co = polyAdd(co, polyScale(coTerm, pow));
    pow = mul(pow, alpha);
  }

  const qe = polyDivMod(ce, zPoly);
  const qo = polyDivMod(co, zPoly);
  if (!qe.r.every((v) => v === 0n) || !qo.r.every((v) => v === 0n)) {
    throw new Error("booleanity numerator not divisible by trace vanishing polynomial");
  }
  return big.map((p) => add(polyEval(qe.q, p.x), mul(p.y, polyEval(qo.q, p.x))));
}

export function booleanityAlpha(_hash: InternalHash, bitRoot: Uint8Array): M31El {
  return (
    (BigInt(bitRoot[0]!) |
      (BigInt(bitRoot[1]!) << 8n) |
      (BigInt(bitRoot[2]!) << 16n) |
      (BigInt(bitRoot[3]! & 0x7f) << 24n)) %
    2147483647n
  );
}

export function booleanityCAt(
  felts: M31El[],
  alpha: M31El,
): M31El {
  let acc = 0n;
  let pow = 1n;
  for (const bit of felts) {
    acc = add(acc, mul(pow, mul(bit, sub(bit, 1n))));
    pow = mul(pow, alpha);
  }
  return acc;
}

export type ShaBitProof = {
  root: Uint8Array;
  table: Uint8Array;
  compact: Uint8Array;
  shards: Uint8Array[];
  leaves: Uint8Array[];
};

export function openShaBit(
  leaves: Uint8Array[],
  queryIndex: number[],
  columnsLde: M31El[][],
  hash: InternalHash,
): ShaBitProof {
  if (leaves.length !== SHA_BIT_N) throw new Error("sha-bit leaves");
  if (queryIndex.length !== SHA_BIT_QUERIES) throw new Error("sha-bit queries");
  const tree = new MerkleTree(leaves, hash);
  const compact = concatBytes(
    ...queryIndex.map((index) => fullPath(index, tree.path(index))),
  );
  const shards = Array.from({ length: SHA_BIT_FOLDS }, (_, f) => {
    const out = new Uint8Array(SHA_BIT_SHARD_BYTES);
    for (let q = 0; q < SHA_BIT_QUERIES; q += 1) {
      const idx = queryIndex[q]!;
      for (let c = 0; c < SHA_BIT_COLS_PER_FOLD; c += 1) {
        const col = f * SHA_BIT_COLS_PER_FOLD + c;
        out.set(encodeLe(columnsLde[col]![idx]!), (q * SHA_BIT_COLS_PER_FOLD + c) * 4);
      }
    }
    return out;
  });
  return { root: tree.root, table: new Uint8Array(0), compact, shards, leaves };
}

/** 36 occupancy-query openings of FRI_N bit columns (16 cols per fold shard). */
/** Occupancy-query T openings (FRI_N LDE). Three kernels of 12×96 felts. */
export const BOOL_QUERIES = FRI_QUERIES;
export const BOOL_KERNEL_COUNT = 3;
export const BOOL_SHARD_QUERIES = BOOL_QUERIES / BOOL_KERNEL_COUNT;
export const BOOL_SHARD_BYTES = BOOL_SHARD_QUERIES * SHA_BIT_FELT_BYTES;

export function encodeOccupancyBoolShards(columnsLde: M31El[][], queryIndex: number[]): Uint8Array[] {
  if (queryIndex.length !== BOOL_QUERIES) throw new Error("bool queries");
  if (columnsLde.length !== SHA_BIT_GROUP_COLS) throw new Error("bool cols");
  return Array.from({ length: BOOL_KERNEL_COUNT }, (_, s) => {
    const out = new Uint8Array(BOOL_SHARD_BYTES);
    for (let q = 0; q < BOOL_SHARD_QUERIES; q += 1) {
      const idx = queryIndex[s * BOOL_SHARD_QUERIES + q]!;
      for (let c = 0; c < SHA_BIT_GROUP_COLS; c += 1) {
        out.set(encodeLe(columnsLde[c]![idx]!), (q * SHA_BIT_GROUP_COLS + c) * 4);
      }
    }
    return out;
  });
}

export function encodeFriBitShards(columnsLde: M31El[][], queryIndex: number[]): Uint8Array[] {
  if (queryIndex.length !== SHA_BIT_QUERIES) throw new Error("sha-bit queries");
  return Array.from({ length: SHA_BIT_FOLDS }, (_, f) => {
    const out = new Uint8Array(SHA_BIT_SHARD_BYTES);
    for (let q = 0; q < SHA_BIT_QUERIES; q += 1) {
      const idx = queryIndex[q]!;
      for (let c = 0; c < SHA_BIT_COLS_PER_FOLD; c += 1) {
        const col = f * SHA_BIT_COLS_PER_FOLD + c;
        out.set(encodeLe(columnsLde[col]![idx]!), (q * SHA_BIT_COLS_PER_FOLD + c) * 4);
      }
    }
    return out;
  });
}

export function walkShaBitLeaf(
  value: Uint8Array,
  compact: Uint8Array,
  table: Uint8Array,
  root: Uint8Array,
  hash: InternalHash,
): boolean {
  if (compact.length !== SHA_BIT_COMPACT) return false;
  let acc = hash.digest(value);
  for (let s = 0; s < SHA_BIT_PATH_DEPTH; s += 1) {
    const o = s * PATH_STEP;
    const bit = compact[o]!;
    const sib = compact.subarray(o + 1, o + PATH_STEP);
    acc = bit === 0 ? hash.digest(concatBytes(acc, sib)) : hash.digest(concatBytes(sib, acc));
  }
  return acc.length === 32 && root.length === 32 && acc.every((b, i) => b === root[i]);
}

export function reconstructFeltsFromShards(shards: Uint8Array[], query: number): Uint8Array {
  const felts = new Uint8Array(SHA_BIT_FELT_BYTES);
  for (let f = 0; f < SHA_BIT_FOLDS; f += 1) {
    const shard = shards[f]!;
    const o = query * SHA_BIT_COLS_PER_FOLD * 4;
    felts.set(shard.subarray(o, o + SHA_BIT_COLS_PER_FOLD * 4), f * SHA_BIT_COLS_PER_FOLD * 4);
  }
  return felts;
}

export function encodeShaBitBlob(proof: ShaBitProof): Uint8Array {
  return proof.compact;
}

export function decodeShaBitBlob(blob: Uint8Array): { compact: Uint8Array; table: Uint8Array } {
  const cLen = SHA_BIT_COMPACT_LEN;
  return { compact: blob.subarray(0, cLen), table: blob.subarray(cLen) };
}
