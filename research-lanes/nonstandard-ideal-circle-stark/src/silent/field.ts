/**
 * Silent-spend field: K = GF(p)[u]/(u^4 - 4u^2 + 5) in the power basis (1,u,u^2,u^3).
 * p = 2^31 - 1. With i = u^2 - 2 we have i^2 = -1, so K is Stwo QM31 written in the
 * power basis: elements are four little-endian M31 limbs, limb j = coefficient of u^j.
 * Circle points (x,y) embed as zeta = x + i*y = (x - 2y, 0, y, 0); zeta^-1 = conj(zeta).
 */
import { M31, add as mAdd, el, encodeLe, inv as mInv, mul as mMul, neg as mNeg, sub as mSub, type M31El } from "../backends/circle/m31.ts";
import type { CirclePoint } from "../backends/circle/group.ts";

export type KEl = readonly [M31El, M31El, M31El, M31El];

export const K_ZERO: KEl = [0n, 0n, 0n, 0n];
export const K_ONE: KEl = [1n, 0n, 0n, 0n];

/** i = u^2 - 2 in the power basis. */
export const K_I: KEl = [norm(-2n), 0n, 1n, 0n];

function norm(x: bigint): M31El {
  const r = x % M31;
  return r < 0n ? r + M31 : r;
}

export function kEl(a: bigint, b: bigint, c: bigint, d: bigint): KEl {
  return [el(a, "k0"), el(b, "k1"), el(c, "k2"), el(d, "k3")];
}

export function kAdd(a: KEl, b: KEl): KEl {
  return [mAdd(a[0], b[0]), mAdd(a[1], b[1]), mAdd(a[2], b[2]), mAdd(a[3], b[3])];
}

export function kSub(a: KEl, b: KEl): KEl {
  return [mSub(a[0], b[0]), mSub(a[1], b[1]), mSub(a[2], b[2]), mSub(a[3], b[3])];
}

export function kNeg(a: KEl): KEl {
  return [mNeg(a[0]), mNeg(a[1]), mNeg(a[2]), mNeg(a[3])];
}

export function kScale(a: KEl, s: M31El): KEl {
  return [mMul(a[0], s), mMul(a[1], s), mMul(a[2], s), mMul(a[3], s)];
}

/** (u^4 = 4u^2 - 5, u^5 = 4u^3 - 5u, u^6 = 11u^2 - 20). */
export function kMul(a: KEl, b: KEl): KEl {
  const c0 = a[0] * b[0];
  const c1 = a[0] * b[1] + a[1] * b[0];
  const c2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0];
  const c3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0];
  const c4 = a[1] * b[3] + a[2] * b[2] + a[3] * b[1];
  const c5 = a[2] * b[3] + a[3] * b[2];
  const c6 = a[3] * b[3];
  return [
    norm(c0 - 5n * c4 - 20n * c6),
    norm(c1 - 5n * c5),
    norm(c2 + 4n * c4 + 11n * c6),
    norm(c3 + 4n * c5),
  ];
}

export function kSquare(a: KEl): KEl {
  return kMul(a, a);
}

export function kEq(a: KEl, b: KEl): boolean {
  return a[0] === b[0] && a[1] === b[1] && a[2] === b[2] && a[3] === b[3];
}

export function kPow(a: KEl, e: bigint): KEl {
  if (e < 0n) throw new Error("kPow: negative exponent");
  let acc = K_ONE;
  let base = a;
  let n = e;
  while (n > 0n) {
    if (n & 1n) acc = kMul(acc, base);
    base = kSquare(base);
    n >>= 1n;
  }
  return acc;
}

/** Solve a*x = 1 by 4x4 Gauss-Jordan over F_p (columns are a*basis_j). */
export function kInv(a: KEl): KEl {
  if (a[0] === 0n && a[1] === 0n && a[2] === 0n && a[3] === 0n) throw new Error("zero has no inverse");
  const basis: KEl[] = [K_ONE, [0n, 1n, 0n, 0n], [0n, 0n, 1n, 0n], [0n, 0n, 0n, 1n]];
  const m: M31El[][] = Array.from({ length: 4 }, () => [0n, 0n, 0n, 0n, 0n]);
  for (let j = 0; j < 4; j += 1) {
    const col = kMul(a, basis[j]!);
    for (let i = 0; i < 4; i += 1) m[i]![j] = col[i]!;
  }
  m[0]![4] = 1n;
  for (let col = 0; col < 4; col += 1) {
    let pivot = col;
    while (pivot < 4 && m[pivot]![col] === 0n) pivot += 1;
    if (pivot === 4) throw new Error("kInv: singular");
    if (pivot !== col) [m[pivot], m[col]] = [m[col]!, m[pivot]!];
    const invP = mInv(m[col]![col]!);
    for (let j = col; j < 5; j += 1) m[col]![j] = mMul(m[col]![j]!, invP);
    for (let i = 0; i < 4; i += 1) {
      if (i === col) continue;
      const factor = m[i]![col]!;
      if (factor === 0n) continue;
      for (let j = col; j < 5; j += 1) {
        m[i]![j] = mSub(m[i]![j]!, mMul(factor, m[col]![j]!));
      }
    }
  }
  return [m[0]![4]!, m[1]![4]!, m[2]![4]!, m[3]![4]!];
}

export function kDiv(a: KEl, b: KEl): KEl {
  return kMul(a, kInv(b));
}

export function encodeK(a: KEl): Uint8Array {
  const out = new Uint8Array(16);
  for (let j = 0; j < 4; j += 1) out.set(encodeLe(a[j]!), j * 4);
  return out;
}

export function decodeK(bytes: Uint8Array, offset = 0): KEl {
  if (bytes.length < offset + 16) throw new Error("decodeK: short buffer");
  const limb = (o: number): M31El => {
    const v =
      BigInt(bytes[offset + o]!) |
      (BigInt(bytes[offset + o + 1]!) << 8n) |
      (BigInt(bytes[offset + o + 2]!) << 16n) |
      (BigInt(bytes[offset + o + 3]!) << 24n);
    if (v >= M31) throw new Error("decodeK: limb not in [0,p)");
    return v;
  };
  return [limb(0), limb(4), limb(8), limb(12)];
}

/** Circle point (x,y) ↦ zeta = x + i y in K. */
export function circleToK(p: CirclePoint): KEl {
  return [norm(p.x - 2n * p.y), 0n, p.y, 0n];
}

/** Conjugation on a CM31 element embedded in K: x + i y ↦ x - i y. */
export function kConjCm(z: KEl): KEl {
  // z = (z0, 0, z2, 0): x = z0 + 2 z2, y = z2; conj = (x + 2 y, 0, -y, 0).
  if (z[1] !== 0n || z[3] !== 0n) throw new Error("kConjCm: not in CM31");
  return [norm(z[0] + 4n * z[2]), 0n, norm(-z[2]), 0n];
}

/** The nontrivial K automorphism over CM31 (u ↦ -u). */
export function kConjOverCm(z: KEl): KEl {
  return [z[0], mNeg(z[1]), z[2], mNeg(z[3])];
}

export function kIsInM31(z: KEl): boolean {
  return z[1] === 0n && z[2] === 0n && z[3] === 0n;
}
