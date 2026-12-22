/**
 * One-time pad for the published note preimage (rho, owner, amounts).
 * viewingKey is 80 uniform bytes, never written into encodeFriProof.
 * Masked fields are statistically independent of the witness (OTP).
 */
import { concatBytes, readU64BE, writeU64BE } from "../../pool/bytes.ts";
import type { FriAuth } from "./air.ts";
import { defaultInternalHash, type InternalHash } from "./internal-hash.ts";
import { add, mul } from "./m31.ts";
import { addPoints, CIRCLE_GEN, CIRCLE_ONE, scalarMul, type CirclePoint } from "./group.ts";
import { FRI_N } from "./params.ts";

export const VIEWING_TAG = new TextEncoder().encode("PAA1-VIEW-v1");
export const FRI_OPEN_MASK_TAG = new TextEncoder().encode("fri-open-mask");
export const VIEWING_PAD_LEN = 80;

export function freshViewingKey(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(VIEWING_PAD_LEN));
}

export function viewingCommit(key: Uint8Array, hash: InternalHash = defaultInternalHash()): Uint8Array {
  if (key.length !== VIEWING_PAD_LEN) throw new Error("viewing key width");
  return hash.digest(concatBytes(VIEWING_TAG, key));
}

export function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const n = Math.min(a.length, b.length);
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 1) out[i] = a[i]! ^ b[i]!;
  return out;
}

export function maskAuth(auth: FriAuth, key: Uint8Array): FriAuth {
  if (key.length !== VIEWING_PAD_LEN) throw new Error("viewing key width");
  return {
    ...auth,
    rho: xorBytes(auth.rho, key.subarray(0, 32)),
    owner: xorBytes(auth.owner, key.subarray(32, 64)),
    amountSats: readU64BE(xorBytes(writeU64BE(auth.amountSats), key.subarray(64, 72)), 0),
    publicDeltaSats: readU64BE(xorBytes(writeU64BE(auth.publicDeltaSats), key.subarray(72, 80)), 0),
  };
}

export function unmaskAuth(auth: FriAuth, key: Uint8Array): FriAuth {
  return maskAuth(auth, key);
}

/**
 * Degree-0 mask felt. Leftover for contrast tests: opened[i]−opened[j] = Q[i]−Q[j]
 * because the constant cancels. Production openings use `openingMaskAt` (on-domain
 * poly plus off-domain Z·R, ePrint 2024/1037-style). Coeffs are a PRF of the
 * **published** viewingCommit so a public verifier can check N=(opened−R)Z.
 * A key-only PRF would not be checkable after encodeFriProof drops the key.
 * Not a Lean HVZK theorem.
 */
export function openingMaskFelt(commit: Uint8Array, hash: InternalHash = defaultInternalHash()): bigint {
  if (commit.length !== 32) throw new Error("viewing commit width");
  const h = hash.digest(concatBytes(VIEWING_TAG, commit, FRI_OPEN_MASK_TAG));
  const n =
    BigInt(h[0]!) |
    (BigInt(h[1]!) << 8n) |
    (BigInt(h[2]!) << 16n) |
    (BigInt(h[3]! & 0x7f) << 24n);
  return n % 2147483647n;
}

/** On-domain polynomial degree in the circle x-coordinate. Off-domain Z·R uses OPEN_MASK_OFF_DEGREE. */
export const OPEN_MASK_DEGREE = 7;
/** Off-trace randomizer degree (ePrint 2024/1037 ZH·R). With Z(x) of degree 32
 * this keeps Z·R_off inside the FRI Laurent space [-63, 63] (total degree 62).
 * Not a Lean HVZK theorem. */
export const OPEN_MASK_OFF_DEGREE = 30;

function feltFromHash(h: Uint8Array): bigint {
  const n =
    BigInt(h[0]!) |
    (BigInt(h[1]!) << 8n) |
    (BigInt(h[2]!) << 16n) |
    (BigInt(h[3]! & 0x7f) << 24n);
  return n % 2147483647n;
}

export function openingMaskCoeffs(
  commit: Uint8Array,
  hash: InternalHash = defaultInternalHash(),
  which: "on" | "off" = "on",
): bigint[] {
  if (commit.length !== 32) throw new Error("viewing commit width");
  const deg = which === "on" ? OPEN_MASK_DEGREE : OPEN_MASK_OFF_DEGREE;
  const stream = which === "on" ? 0 : 1;
  const out: bigint[] = [];
  for (let block = 0; out.length <= deg; block += 1) {
    const h = hash.digest(concatBytes(VIEWING_TAG, commit, FRI_OPEN_MASK_TAG, Uint8Array.of(stream, block)));
    for (let i = 0; i < 8 && out.length <= deg; i += 1) {
      out.push(feltFromHash(h.subarray(i * 4, i * 4 + 4)));
    }
  }
  return out;
}

let maskPointsCache: CirclePoint[] | null = null;

/** One LDE domain point: circleDomain(FRI_N)[index]. Cached. */
export function maskLdePoint(index: number): CirclePoint {
  if (!maskPointsCache) {
    const gen = scalarMul(CIRCLE_GEN, 2n ** 21n);
    const pts: CirclePoint[] = [CIRCLE_ONE];
    let acc = gen;
    for (let i = 1; i < FRI_N; i += 1) {
      pts.push(acc);
      acc = addPoints(acc, gen);
    }
    maskPointsCache = pts;
  }
  const p = maskPointsCache[index % FRI_N];
  if (!p) throw new Error("mask index out of range");
  return p;
}

/** Evaluate R(x) = c0 + c1 x + ... at the circle point x-coordinate over M31. */
export function evalMaskPoly(coeffs: readonly bigint[], x: bigint): bigint {
  let acc = 0n;
  for (let i = coeffs.length - 1; i >= 0; i -= 1) {
    acc = (acc * (x % 2147483647n) + (coeffs[i]! % 2147483647n)) % 2147483647n;
  }
  return acc;
}

/**
 * R(x(P))_on + Z(P)·R(x(P))_off. A polynomial in the circle point's
 * x-coordinate, so it is a low-degree circle polynomial on the LDE domain.
 * Z=0 on the trace so AIR-on-H is only R_on.
 */
export function openingMaskAt(
  commit: Uint8Array,
  index: number,
  hash: InternalHash = defaultInternalHash(),
  zAt = 0n,
): bigint {
  const h = hash ?? defaultInternalHash();
  const x = maskLdePoint(index).x;
  const on = evalMaskPoly(openingMaskCoeffs(commit, h, "on"), x);
  if (zAt === 0n) return on;
  return add(on, mul(zAt, evalMaskPoly(openingMaskCoeffs(commit, h, "off"), x)));
}
