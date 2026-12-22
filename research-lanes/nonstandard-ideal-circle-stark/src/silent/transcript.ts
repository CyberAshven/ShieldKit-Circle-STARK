/**
 * Silent-spend Fiat-Shamir transcript (SHA-256).
 * seed is the 32-byte transaction/public-statement digest.
 * K challenges are four big-endian u32 limbs from a SHA-256 hash, reduced mod M31.
 */
import { concatBytes, readU32BE, sha256, writeU32BE } from "../pool/bytes.ts";
import { F_P, type K4 } from "./fastfield.ts";
import { encodeK4List, FRI_QUERIES } from "./fri.ts";

const enc = new TextEncoder();
const T_ALPHA = enc.encode("silent/alpha");
const T_Z = enc.encode("silent/z");
const T_GAMMA = enc.encode("silent/gamma");
const T_DELTA = enc.encode("silent/delta");
const T_LAMBDA = enc.encode("silent/lambda");
const T_GRIND = enc.encode("silent/grind");
const T_QUERY = enc.encode("silent/query");

function u32(n: number): Uint8Array {
  return writeU32BE(n >>> 0);
}

function u32ToK(bytes: Uint8Array, offset = 0): K4 {
  const vals: number[] = [];
  for (let l = 0; l < 4; l += 1) {
    const v = readU32BE(bytes, offset + 4 * l);
    vals.push(v % F_P);
  }
  return [vals[0]!, vals[1]!, vals[2]!, vals[3]!];
}

export function hashToK(tag: Uint8Array, parts: Uint8Array[]): K4 {
  const h = sha256(concatBytes(tag, ...parts));
  return u32ToK(h, 0);
}

export function deriveAlpha(seed: Uint8Array, traceRoot: Uint8Array): K4 {
  return hashToK(T_ALPHA, [seed, traceRoot]);
}

export function deriveZ(seed: Uint8Array, traceRoot: Uint8Array, quotientRoot: Uint8Array): K4 {
  return hashToK(T_Z, [seed, traceRoot, quotientRoot]);
}

export function deriveGamma(
  seed: Uint8Array,
  traceRoot: Uint8Array,
  quotientRoot: Uint8Array,
  z: K4,
  claimsBytes: Uint8Array,
): K4 {
  return hashToK(T_GAMMA, [seed, traceRoot, quotientRoot, encodeK4List([z]), claimsBytes]);
}

export function deriveDelta(
  seed: Uint8Array,
  traceRoot: Uint8Array,
  quotientRoot: Uint8Array,
  z: K4,
  claimsBytes: Uint8Array,
  gamma: K4,
): K4 {
  return hashToK(T_DELTA, [
    seed,
    traceRoot,
    quotientRoot,
    encodeK4List([z]),
    claimsBytes,
    encodeK4List([gamma]),
  ]);
}

export function deriveLambda(
  seed: Uint8Array,
  stage: number,
  traceRoot: Uint8Array,
  quotientRoot: Uint8Array,
  claimsBytes: Uint8Array,
  friRootsSoFar: Uint8Array[],
): K4 {
  return hashToK(T_LAMBDA, [
    seed,
    u32(stage),
    traceRoot,
    quotientRoot,
    claimsBytes,
    ...friRootsSoFar,
  ]);
}

export function grindHash(
  seed: Uint8Array,
  traceRoot: Uint8Array,
  quotientRoot: Uint8Array,
  claimsBytes: Uint8Array,
  friRoots: Uint8Array[],
  finalCoeffs: readonly K4[],
  nonce: number,
): Uint8Array {
  return sha256(
    concatBytes(
      T_GRIND,
      seed,
      traceRoot,
      quotientRoot,
      claimsBytes,
      ...friRoots,
      encodeK4List(finalCoeffs),
      u32(nonce),
    ),
  );
}

export function grindOk(hash: Uint8Array, bits: number): boolean {
  let remaining = bits;
  let i = 0;
  while (remaining >= 8) {
    if (hash[i] !== 0) return false;
    remaining -= 8;
    i += 1;
  }
  if (remaining > 0) {
    if ((hash[i]! >>> (8 - remaining)) !== 0) return false;
  }
  return true;
}

export function grindNonce(
  seed: Uint8Array,
  traceRoot: Uint8Array,
  quotientRoot: Uint8Array,
  claimsBytes: Uint8Array,
  friRoots: Uint8Array[],
  finalCoeffs: readonly K4[],
  bits: number,
  maxTries = 1 << 26,
): number {
  const prefix = concatBytes(
    T_GRIND,
    seed,
    traceRoot,
    quotientRoot,
    claimsBytes,
    ...friRoots,
    encodeK4List(finalCoeffs),
  );
  for (let nonce = 0; nonce < maxTries; nonce += 1) {
    const h = sha256(concatBytes(prefix, u32(nonce)));
    if (grindOk(h, bits)) return nonce;
  }
  throw new Error(`grind failed after ${maxTries} tries`);
}

export function querySeed(
  seed: Uint8Array,
  traceRoot: Uint8Array,
  quotientRoot: Uint8Array,
  claimsBytes: Uint8Array,
  friRoots: Uint8Array[],
  finalCoeffs: readonly K4[],
  nonce: number,
): Uint8Array {
  return sha256(
    concatBytes(
      T_QUERY,
      seed,
      traceRoot,
      quotientRoot,
      claimsBytes,
      ...friRoots,
      encodeK4List(finalCoeffs),
      u32(nonce),
    ),
  );
}

/** 27 unique first-fold orbits (index mod N/8) sampled from the query seed. */
export function deriveQueryIndices(
  seed: Uint8Array,
  traceRoot: Uint8Array,
  quotientRoot: Uint8Array,
  claimsBytes: Uint8Array,
  friRoots: Uint8Array[],
  finalCoeffs: readonly K4[],
  nonce: number,
  N: number,
  count = FRI_QUERIES,
): number[] {
  const qseed = querySeed(seed, traceRoot, quotientRoot, claimsBytes, friRoots, finalCoeffs, nonce);
  const firstOrbit = N / 8;
  const out: number[] = [];
  const usedOrbit = new Set<number>();
  let counter = 0;
  while (out.length < count) {
    const h = sha256(concatBytes(qseed, u32(counter)));
    counter += 1;
    const q = readU32BE(h, 0) % N;
    const orbit = q % firstOrbit;
    if (usedOrbit.has(orbit)) continue;
    usedOrbit.add(orbit);
    out.push(q);
  }
  return out;
}

/** Counter value that produced each accepted query index. */
export function deriveQueryCounters(
  seed: Uint8Array,
  traceRoot: Uint8Array,
  quotientRoot: Uint8Array,
  claimsBytes: Uint8Array,
  friRoots: Uint8Array[],
  finalCoeffs: readonly K4[],
  nonce: number,
  N: number,
  count = FRI_QUERIES,
): number[] {
  const qseed = querySeed(seed, traceRoot, quotientRoot, claimsBytes, friRoots, finalCoeffs, nonce);
  const firstOrbit = N / 8;
  const out: number[] = [];
  const usedOrbit = new Set<number>();
  let counter = 0;
  while (out.length < count) {
    const h = sha256(concatBytes(qseed, u32(counter)));
    const used = counter;
    counter += 1;
    const q = readU32BE(h, 0) % N;
    const orbit = q % firstOrbit;
    if (usedOrbit.has(orbit)) continue;
    usedOrbit.add(orbit);
    out.push(used);
  }
  return out;
}
