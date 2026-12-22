/**
 * Silent-spend SHA-256 AIR trace.
 *
 * T = 4096 = 8 superblocks x 512 rows. Each superblock holds 3 jobs of 144 rows
 * (offsets 0,144,288) plus 80 idle rows (432..511). Jobs 0..23 in order:
 *   J0 ad, J1 leaf, J2..J20 19 tree parents, J21 nf, J22 cm1, J23 cm2.
 *
 * Row layout inside a job (local u = 0..143):
 *   u 0..3     IV in A/E (A=H3,H2,H1,H0; E=H7,H6,H5,H4)
 *   u 4..67    block-1 rounds t=0..63 (A,E = new state words; W_t)
 *   u 68..71   feed-forward words (output H3,H2,H1,H0 / H7,H6,H5,H4)
 *   u 72..135  block-2 rounds (padding block folded into K'_t = K_t + W'_t)
 *   u 136..139 feed-forward digest words
 *   u 140..143 unused by A,E,W
 *
 * 118 columns in M31: 96 bits (A,E,W), 6 limbs, 14 carry bits, ring D limbs.
 */
import { M31, type M31El } from "../backends/circle/m31.ts";
import { concatBytes, readU32BE, sha256, writeU32BE } from "../pool/bytes.ts";

export const SILENT_T = 4096;
export const JOBS = 24;
export const JOB_ROWS = 144;
export const SUPERBLOCK_ROWS = 512;
export const SILENT_COLUMNS = 118;

export const COL = {
  A_BITS: 0,
  E_BITS: 32,
  W_BITS: 64,
  ALO: 96,
  AHI: 97,
  ELO: 98,
  EHI: 99,
  WLO: 100,
  WHI: 101,
  CELO: 102,
  CEHI: 105,
  CALO: 108,
  CAHI: 110,
  CWLO: 112,
  CWHI: 114,
  DLO: 116,
  DHI: 117,
} as const;

export const IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

export const K256 = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

export const TAG_AD = new TextEncoder().encode("SAD1");
export const TAG_NF = new TextEncoder().encode("SNF1");
export const TAG_CM = new TextEncoder().encode("SCM1");

const TAG_AD_WORD = readU32BE(TAG_AD, 0);
const TAG_NF_WORD = readU32BE(TAG_NF, 0);
const TAG_CM_WORD = readU32BE(TAG_CM, 0);

const MASK28 = (1n << 28n) - 1n;
const MASK56 = (1n << 56n) - 1n;

function rotr(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}
function shaS1(x: number): number {
  return (rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)) >>> 0;
}
function shaS0(x: number): number {
  return (rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)) >>> 0;
}
function shaCh(e: number, f: number, g: number): number {
  return ((e & f) ^ (~e & g)) >>> 0;
}
function shaMaj(a: number, b: number, c: number): number {
  return ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
}
function sig1(x: number): number {
  return (rotr(x, 17) ^ rotr(x, 19) ^ (x >>> 10)) >>> 0;
}
function sig0(x: number): number {
  return (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) >>> 0;
}
const lo = (x: number): number => x & 0xffff;
const hi = (x: number): number => (x >>> 16) & 0xffff;

function amtWords(a: bigint): number[] {
  if (a < 0n || a > MASK56) throw new Error(`amount out of [0,2^56): ${a}`);
  return [Number(a >> 28n), Number(a & MASK28), 0, 0, 0, 0, 0, TAG_CM_WORD];
}

function bytesToWords32(b: Uint8Array): number[] {
  if (b.length % 4 !== 0) throw new Error("bytesToWords32: length not multiple of 4");
  const out: number[] = [];
  for (let o = 0; o < b.length; o += 4) out.push(readU32BE(b, o));
  return out;
}

function wordsToBytes32(words: readonly number[]): Uint8Array {
  const out = new Uint8Array(words.length * 4);
  for (let i = 0; i < words.length; i += 1) out.set(writeU32BE(words[i]! >>> 0), i * 4);
  return out;
}

export function encodeAmt32(a: bigint): Uint8Array {
  if (a < 0n || a > MASK56) throw new Error(`amount out of [0,2^56): ${a}`);
  const out = new Uint8Array(32);
  out.set(writeU32BE(Number(a >> 28n)), 0);
  out.set(writeU32BE(Number(a & MASK28)), 4);
  out.set(TAG_CM, 28);
  return out;
}

export function adOf(sk: Uint8Array, rho: Uint8Array): Uint8Array {
  if (sk.length !== 32 || rho.length !== 28) throw new Error("adOf width");
  return sha256(concatBytes(sk, rho, TAG_AD));
}

export function nfOf(sk: Uint8Array, rho: Uint8Array): Uint8Array {
  if (sk.length !== 32 || rho.length !== 28) throw new Error("nfOf width");
  return sha256(concatBytes(sk, rho, TAG_NF));
}

export function leafOf(ad: Uint8Array, amount: bigint): Uint8Array {
  if (ad.length !== 32) throw new Error("leafOf ad width");
  return sha256(concatBytes(ad, encodeAmt32(amount)));
}

export type SilentWitness = {
  sk: Uint8Array;
  rho: Uint8Array;
  amountIn: bigint;
  path: { siblings: Uint8Array[]; bits: number[] };
  amount1: bigint;
  amount2: bigint;
  withdraw: bigint;
  ad1: Uint8Array;
  ad2: Uint8Array;
};

export type SilentPublic = {
  root: Uint8Array;
  nf: Uint8Array;
  cm1: Uint8Array;
  cm2: Uint8Array;
  withdraw: bigint;
};

export function silentPublics(w: SilentWitness): SilentPublic {
  if (w.sk.length !== 32 || w.rho.length !== 28) throw new Error("witness key width");
  if (w.ad1.length !== 32 || w.ad2.length !== 32) throw new Error("witness address width");
  if (w.path.siblings.length !== 19 || w.path.bits.length !== 19) throw new Error("path depth must be 19");
  for (const v of [w.amountIn, w.amount1, w.amount2, w.withdraw]) {
    if (v < 0n || v > MASK56) throw new Error("amount out of range");
  }
  if (w.amountIn !== w.amount1 + w.amount2 + w.withdraw) throw new Error("amount conservation");
  for (const b of w.path.bits) if (b !== 0 && b !== 1) throw new Error("path bit");
  const ad = adOf(w.sk, w.rho);
  let cur = leafOf(ad, w.amountIn);
  for (let l = 0; l < 19; l += 1) {
    const sib = w.path.siblings[l]!;
    if (sib.length !== 32) throw new Error("sibling width");
    cur = w.path.bits[l] === 0 ? sha256(concatBytes(cur, sib)) : sha256(concatBytes(sib, cur));
  }
  return {
    root: cur,
    nf: nfOf(w.sk, w.rho),
    cm1: leafOf(w.ad1, w.amount1),
    cm2: leafOf(w.ad2, w.amount2),
    withdraw: w.withdraw,
  };
}

/** Padding block for a 64-byte message: 0x80, zeros, length 512 bits in word 15. */
function paddingBlockWords(): number[] {
  const w = new Array<number>(64).fill(0);
  w[0] = 0x80000000;
  w[15] = 512;
  for (let t = 16; t < 64; t += 1) {
    w[t] = (sig1(w[t - 2]!) + w[t - 7]! + sig0(w[t - 15]!) + w[t - 16]!) >>> 0;
  }
  return w;
}
export const WPAD = paddingBlockWords();
export const K2 = K256.map((k, t) => (k + WPAD[t]!) >>> 0);

/** Ring-D classification: load row -> (source job, lane k), hold row -> previous row (r-8). */
export function silentRingLayout(): {
  load: Map<number, { job: number; k: number }>;
  hold: Map<number, number>;
} {
  const load = new Map<number, { job: number; k: number }>();
  const hold = new Map<number, number>();
  for (let job = 0; job < JOBS; job += 1) {
    const base = jobBase(job);
    for (let k = 0; k < 8; k += 1) {
      const r = (base + 138 + k) % SILENT_T;
      load.set(r, { job, k });
    }
    const nextBase = jobBase((job + 1) % JOBS);
    const nextAbs = nextBase > base ? nextBase : nextBase + SILENT_T;
    for (let r = base + 146; r <= nextAbs + 19; r += 1) {
      const rr = r % SILENT_T;
      hold.set(rr, (rr - 8 + SILENT_T) % SILENT_T);
    }
  }
  return { load, hold };
}

export function jobBase(job: number): number {
  const s = Math.floor(job / 3);
  const slot = job % 3;
  return s * SUPERBLOCK_ROWS + slot * JOB_ROWS;
}

function flagsFor(job: number): { fFree: number; fAmt: number; fNf: number } {
  return {
    fFree: job === 0 || job === 21 || job === 22 || job === 23 ? 1 : 0,
    fAmt: job === 1 || job === 22 || job === 23 ? 1 : 0,
    fNf: job === 21 ? 1 : 0,
  };
}

type JobSpec = {
  job: number;
  msg16: number[];
  bBit: number;
  fFree: number;
  fAmt: number;
  fNf: number;
};

function writeWord(row: M31El[], bitBase: number, loCol: number, hiCol: number, word: number): void {
  for (let j = 0; j < 32; j += 1) row[bitBase + j] = BigInt((word >>> j) & 1);
  row[loCol] = BigInt(lo(word));
  row[hiCol] = BigInt(hi(word));
}

function setBits(row: M31El[], base: number, count: number, value: number): void {
  for (let j = 0; j < count; j += 1) row[base + j] = BigInt((value >>> j) & 1);
}

function setLimbs(row: M31El[], base: number, count: number, value: number): void {
  if (value < 0 || value >= 1 << count || !Number.isInteger(value)) {
    throw new Error(`carry ${value} does not fit ${count} bits`);
  }
  setBits(row, base, count, value);
}

function fillJobNonD(rows: M31El[][], spec: JobSpec): number[] {
  const base = jobBase(spec.job);
  const { msg16, bBit, fFree, fAmt, fNf } = spec;
  if (msg16.length !== 16) throw new Error("msg16 length");
  const W = new Array<number>(64).fill(0);
  for (let t = 0; t < 16; t += 1) W[t] = msg16[t]! >>> 0;
  for (let t = 16; t < 64; t += 1) {
    W[t] = (sig1(W[t - 2]!) + W[t - 7]! + sig0(W[t - 15]!) + W[t - 16]!) >>> 0;
  }

  const Aw = new Array<number>(144).fill(0);
  const Ew = new Array<number>(144).fill(0);
  const Ww = new Array<number>(144).fill(0);

  // IV rows 0..3 (reversed layout).
  Aw[0] = IV[3]!;
  Aw[1] = IV[2]!;
  Aw[2] = IV[1]!;
  Aw[3] = IV[0]!;
  Ew[0] = IV[7]!;
  Ew[1] = IV[6]!;
  Ew[2] = IV[5]!;
  Ew[3] = IV[4]!;

  // Block 1 rounds, t = 0..63 at u = 4+t.
  let [a, b, c, d, e, f, g, h] = IV as [number, number, number, number, number, number, number, number];
  for (let t = 0; t < 64; t += 1) {
    const u = 4 + t;
    const T1 = (h + shaS1(e) + shaCh(e, f, g) + K256[t]! + W[t]!) >>> 0;
    const T2 = (shaS0(a) + shaMaj(a, b, c)) >>> 0;
    const aNew = (T1 + T2) >>> 0;
    const eNew = (d + T1) >>> 0;
    Aw[u] = aNew;
    Ew[u] = eNew;
    Ww[u] = W[t]!;
    [a, b, c, d, e, f, g, h] = [aNew, a, b, c, eNew, e, f, g];
  }

  // Block 1 feed-forward proofing rows u=68..71.
  for (let u = 68; u <= 71; u += 1) {
    Aw[u] = (Aw[u - 4]! + Aw[u - 68]!) >>> 0;
    Ew[u] = (Ew[u - 4]! + Ew[u - 68]!) >>> 0;
  }

  // Block 2 state from block-1 output rows.
  [a, b, c, d, e, f, g, h] = [Aw[71]!, Aw[70]!, Aw[69]!, Aw[68]!, Ew[71]!, Ew[70]!, Ew[69]!, Ew[68]!];
  for (let t = 0; t < 64; t += 1) {
    const u = 72 + t;
    const T1 = (h + shaS1(e) + shaCh(e, f, g) + K2[t]!) >>> 0;
    const T2 = (shaS0(a) + shaMaj(a, b, c)) >>> 0;
    const aNew = (T1 + T2) >>> 0;
    const eNew = (d + T1) >>> 0;
    Aw[u] = aNew;
    Ew[u] = eNew;
    Ww[u] = 0;
    [a, b, c, d, e, f, g, h] = [aNew, a, b, c, eNew, e, f, g];
  }

  // Block 2 feed-forward digest rows u=136..139.
  for (let u = 136; u <= 139; u += 1) {
    Aw[u] = (Aw[u - 4]! + Aw[u - 68]!) >>> 0;
    Ew[u] = (Ew[u - 4]! + Ew[u - 68]!) >>> 0;
  }

  // Write bits/limbs for every local row.
  for (let u = 0; u < 144; u += 1) {
    const row = rows[(base + u) % SILENT_T]!;
    writeWord(row, COL.A_BITS, COL.ALO, COL.AHI, Aw[u]!);
    writeWord(row, COL.E_BITS, COL.ELO, COL.EHI, Ew[u]!);
    writeWord(row, COL.W_BITS, COL.WLO, COL.WHI, Ww[u]!);
  }

  // Round carries and schedule carries.
  for (let u = 4; u <= 67; u += 1) {
    const row = rows[(base + u) % SILENT_T]!;
    const kterm = K256[u - 4]!;
    const s1sel = 1;
    // E limb carries.
    const s1Word = shaS1(Ew[u - 1]!);
    const chWord = shaCh(Ew[u - 1]!, Ew[u - 2]!, Ew[u - 3]!);
    const sumLoE = lo(Aw[u - 4]!) + lo(Ew[u - 4]!) + lo(s1Word) + lo(chWord) + lo(kterm) + s1sel * lo(Ww[u]!);
    const cElo = (sumLoE - lo(Ew[u]!)) / 65536;
    setLimbs(row, COL.CELO, 3, cElo);
    const sumHiE = hi(Aw[u - 4]!) + hi(Ew[u - 4]!) + hi(s1Word) + hi(chWord) + hi(kterm) + s1sel * hi(Ww[u]!);
    const cEhi = (sumHiE + cElo - hi(Ew[u]!)) / 65536;
    setLimbs(row, COL.CEHI, 3, cEhi);
    // A limb carries.
    const xLo = lo(Aw[u]!) + lo(Aw[u - 4]!);
    const s0Word = shaS0(Aw[u - 1]!);
    const majWord = shaMaj(Aw[u - 1]!, Aw[u - 2]!, Aw[u - 3]!);
    const sLo = lo(Ew[u]!) + lo(s0Word) + lo(majWord);
    const cAlo = 1 + (sLo - xLo) / 65536;
    setLimbs(row, COL.CALO, 2, cAlo);
    const xHi = hi(Aw[u]!) + hi(Aw[u - 4]!);
    const sHi = hi(Ew[u]!) + hi(s0Word) + hi(majWord);
    const cAhi = 1 + (sHi + (cAlo - 1) - xHi) / 65536;
    setLimbs(row, COL.CAHI, 2, cAhi);
  }
  for (let u = 20; u <= 67; u += 1) {
    const row = rows[(base + u) % SILENT_T]!;
    const sg1 = sig1(Ww[u - 2]!);
    const sg0 = sig0(Ww[u - 15]!);
    const sumLo = lo(sg1) + lo(Ww[u - 7]!) + lo(sg0) + lo(Ww[u - 16]!);
    const cWlo = (sumLo - lo(Ww[u]!)) / 65536;
    setLimbs(row, COL.CWLO, 2, cWlo);
    const sumHi = hi(sg1) + hi(Ww[u - 7]!) + hi(sg0) + hi(Ww[u - 16]!);
    const cWhi = (sumHi + cWlo - hi(Ww[u]!)) / 65536;
    setLimbs(row, COL.CWHI, 2, cWhi);
  }
  // Block 2 round carries (s1 = 0, K' includes W').
  for (let u = 72; u <= 135; u += 1) {
    const row = rows[(base + u) % SILENT_T]!;
    const kterm = K2[u - 72]!;
    const s1Word = shaS1(Ew[u - 1]!);
    const chWord = shaCh(Ew[u - 1]!, Ew[u - 2]!, Ew[u - 3]!);
    const sumLoE = lo(Aw[u - 4]!) + lo(Ew[u - 4]!) + lo(s1Word) + lo(chWord) + lo(kterm);
    const cElo = (sumLoE - lo(Ew[u]!)) / 65536;
    setLimbs(row, COL.CELO, 3, cElo);
    const sumHiE = hi(Aw[u - 4]!) + hi(Ew[u - 4]!) + hi(s1Word) + hi(chWord) + hi(kterm);
    const cEhi = (sumHiE + cElo - hi(Ew[u]!)) / 65536;
    setLimbs(row, COL.CEHI, 3, cEhi);
    const xLo = lo(Aw[u]!) + lo(Aw[u - 4]!);
    const s0Word = shaS0(Aw[u - 1]!);
    const majWord = shaMaj(Aw[u - 1]!, Aw[u - 2]!, Aw[u - 3]!);
    const sLo = lo(Ew[u]!) + lo(s0Word) + lo(majWord);
    const cAlo = 1 + (sLo - xLo) / 65536;
    setLimbs(row, COL.CALO, 2, cAlo);
    const xHi = hi(Aw[u]!) + hi(Aw[u - 4]!);
    const sHi = hi(Ew[u]!) + hi(s0Word) + hi(majWord);
    const cAhi = 1 + (sHi + (cAlo - 1) - xHi) / 65536;
    setLimbs(row, COL.CAHI, 2, cAhi);
  }
  // Feed-forward carries: single carry bits in [0], other bit zero.
  for (const u of [68, 69, 70, 71, 136, 137, 138, 139]) {
    const row = rows[(base + u) % SILENT_T]!;
    const aLoSum = lo(Aw[u - 4]!) + lo(Aw[u - 68]!);
    const aLoCarry = (aLoSum - lo(Aw[u]!)) / 65536;
    const aHiSum = hi(Aw[u - 4]!) + hi(Aw[u - 68]!);
    const aHiCarry = (aHiSum + aLoCarry - hi(Aw[u]!)) / 65536;
    setLimbs(row, COL.CALO, 2, aLoCarry);
    setLimbs(row, COL.CAHI, 2, aHiCarry);
    const eLoSum = lo(Ew[u - 4]!) + lo(Ew[u - 68]!);
    const eLoCarry = (eLoSum - lo(Ew[u]!)) / 65536;
    const eHiSum = hi(Ew[u - 4]!) + hi(Ew[u - 68]!);
    const eHiCarry = (eHiSum + eLoCarry - hi(Ew[u]!)) / 65536;
    setLimbs(row, COL.CELO, 3, eLoCarry);
    setLimbs(row, COL.CEHI, 3, eHiCarry);
    // cW columns are 0 in feed-forward rows.
    row[COL.CWLO] = 0n;
    row[COL.CWLO + 1] = 0n;
    row[COL.CWHI] = 0n;
    row[COL.CWHI + 1] = 0n;
  }
  // Message-row flags (u=4..19): cWlo = b + 2 f_free, cWhi = f_amt + 2 f_nf.
  for (let u = 4; u <= 19; u += 1) {
    const row = rows[(base + u) % SILENT_T]!;
    row[COL.CWLO] = BigInt(bBit);
    row[COL.CWLO + 1] = BigInt(fFree);
    row[COL.CWHI] = BigInt(fAmt);
    row[COL.CWHI + 1] = BigInt(fNf);
  }
  // u=140..143 stay zero (no A/E/W work).

  // Digest words H0..H7 in order.
  return [Aw[139]!, Aw[138]!, Aw[137]!, Aw[136]!, Ew[139]!, Ew[138]!, Ew[137]!, Ew[136]!];
}

function deterministicRng(seed: number): () => M31El {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    const r = ((t ^ (t >>> 14)) >>> 0) % 2147483647;
    return BigInt(r);
  };
}

export type SilentTrace = {
  /** rows[r][col], 4096 x 118 M31 values (random rows included). */
  rows: M31El[][];
  /** digest words H0..H7 for each of the 24 jobs. */
  digests: number[][];
  public: SilentPublic;
};

export function buildSilentTrace(w: SilentWitness, opts: { seed?: number } = {}): SilentTrace {
  const pub = silentPublics(w);
  const rows: M31El[][] = Array.from({ length: SILENT_T }, () => new Array<M31El>(SILENT_COLUMNS).fill(0n));
  const digests: number[][] = new Array(24);

  const skRho = concatBytes(w.sk, w.rho);
  const skRhoWords = bytesToWords32(skRho); // 15 words

  // J0 ad and J21 nf.
  digests[0] = fillJobNonD(rows, {
    job: 0,
    msg16: [...skRhoWords, TAG_AD_WORD],
    bBit: 0,
    ...flagsFor(0),
  });
  digests[21] = fillJobNonD(rows, {
    job: 21,
    msg16: [...skRhoWords, TAG_NF_WORD],
    bBit: 0,
    ...flagsFor(21),
  });

  // J1 leaf consumes J0 digest (ad words) as its first half.
  const adWords = digests[0]!;
  digests[1] = fillJobNonD(rows, {
    job: 1,
    msg16: [...adWords, ...amtWords(w.amountIn)],
    bBit: 0,
    ...flagsFor(1),
  });

  // J2..J20 tree parents.
  for (let level = 0; level < 19; level += 1) {
    const job = 2 + level;
    const current = digests[job - 1]!;
    const sib = w.path.siblings[level]!;
    if (sib.length !== 32) throw new Error("sibling width");
    const sibWords = bytesToWords32(sib);
    const bit = w.path.bits[level]!;
    const msg16 = bit === 0 ? [...current, ...sibWords] : [...sibWords, ...current];
    digests[job] = fillJobNonD(rows, { job, msg16, bBit: bit, ...flagsFor(job) });
  }

  // Split carries b(J22) + b(J23) = floor((L1 + L2 + w0) / 2^28).
  const lIn = w.amountIn & MASK28;
  const l1 = w.amount1 & MASK28;
  const l2 = w.amount2 & MASK28;
  const w0 = w.withdraw & MASK28;
  const carry = (l1 + l2 + w0 - lIn) / (1n << 28n);
  if (carry < 0n || carry > 2n) throw new Error("amount split carry out of range");
  const b22 = carry > 0n ? 1 : 0;
  const b23 = Number(carry) - b22;

  digests[22] = fillJobNonD(rows, {
    job: 22,
    msg16: [...bytesToWords32(w.ad1), ...amtWords(w.amount1)],
    bBit: b22,
    ...flagsFor(22),
  });
  digests[23] = fillJobNonD(rows, {
    job: 23,
    msg16: [...bytesToWords32(w.ad2), ...amtWords(w.amount2)],
    bBit: b23,
    ...flagsFor(23),
  });

  // Ring D: load each job's digest words into 8 lanes, hold to next job's u=19.
  const { load: loadMap, hold: holdMap } = silentRingLayout();
  const wordForK = [6, 7, 0, 1, 2, 3, 4, 5];
  for (const r of loadMap.keys()) {
    if (holdMap.has(r)) throw new Error(`ring row ${r} is both load and hold`);
  }
  const dLo: (M31El | undefined)[] = new Array(SILENT_T).fill(undefined);
  const dHi: (M31El | undefined)[] = new Array(SILENT_T).fill(undefined);
  for (const [r, { job, k }] of loadMap) {
    const word = digests[job]![wordForK[k]!]!;
    dLo[r] = BigInt(lo(word));
    dHi[r] = BigInt(hi(word));
  }
  const resolve = (r: number, stack: number[] = []): void => {
    if (dLo[r] !== undefined) return;
    const prev = holdMap.get(r);
    if (prev === undefined) throw new Error(`ring hold row ${r} chains to random row`);
    if (stack.length > 100) throw new Error("ring hold cycle");
    resolve(prev, [...stack, r]);
    dLo[r] = dLo[prev];
    dHi[r] = dHi[prev];
  };
  const rng = deterministicRng(opts.seed ?? 0x51e17);
  for (let r = 0; r < SILENT_T; r += 1) {
    if (dLo[r] === undefined) {
      if (holdMap.has(r)) resolve(r);
      else {
        // D random row (u=20..137 of a job).
        dLo[r] = rng();
        dHi[r] = rng();
      }
    }
    rows[r]![COL.DLO] = dLo[r]!;
    rows[r]![COL.DHI] = dHi[r]!;
  }

  // Zero-knowledge random rows: idle rows 432..511 of every superblock, all non-D columns.
  for (let s = 0; s < 8; s += 1) {
    const idleStart = s * SUPERBLOCK_ROWS + 432;
    for (let r = idleStart; r < idleStart + 80; r += 1) {
      const row = rows[r]!;
      for (let c = 0; c < COL.DLO; c += 1) row[c] = rng();
    }
  }

  // Check digests against the public digest values.
  const expect: Uint8Array[] = [pub.root, pub.nf, pub.cm1, pub.cm2];
  for (let j = 20; j <= 23; j += 1) {
    const got = wordsToBytes32(digests[j]!);
    const want = expect[j - 20]!;
    for (let i = 0; i < 32; i += 1) {
      if (got[i] !== want[i]) throw new Error(`job ${j} digest mismatch at byte ${i}`);
    }
  }
  return { rows, digests, public: pub };
}
