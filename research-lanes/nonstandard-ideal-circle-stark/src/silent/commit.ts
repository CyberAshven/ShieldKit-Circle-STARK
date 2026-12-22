/**
 * Silent-spend commit-1 / commit-2 builders:
 *  - random K-valued Laurent polynomial M (4 limbs, support [-T/2, T/2-1])
 *  - blinded quotient chunks q_i += zeta^{3T/4} t_i - t_{i-1}, t_{-1}=t_3=0
 *  - qt_i = zeta^{-T/2} q_i LDE values on the N-point domain
 *  - streaming Merkle trees over 488-byte trace+M rows and 64-byte quotient rows
 */
import { fadd, fsub, F_P, ldeKLaurent } from "./fastfield.ts";
import {
  encodeFixedRow,
  encodeQuotientRow,
  encodeTraceRow,
  SilentMerkle,
  FIXED_ROW_BYTES,
  FIXED_TABLE_COLUMNS,
  QUOTIENT_ROW_BYTES,
  TRACE_COMMIT_COLUMNS,
  TRACE_ROW_BYTES,
} from "./merkle.ts";
import { sha256 } from "../pool/bytes.ts";
import { SILENT_T } from "./sha-trace.ts";

export type M31Rng = () => number;

export function makeM31Rng(seed: number): M31Rng {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) % F_P;
  };
}

export type SilentMCommit = {
  /** 4 limbs x T coefficients indexed k+T/2 (support [-T/2, T/2-1]). */
  coeffs: Float64Array[];
  /** 4 limbs x N LDE values. */
  lde: Float64Array[];
};

/** Random K-valued polynomial M with support exponents [-T/2, T/2-1]. */
export function makeMCommit(N: number, rng: M31Rng): SilentMCommit {
  const half = SILENT_T / 2;
  const coeffs: Float64Array[] = [];
  for (let l = 0; l < 4; l += 1) {
    const c = new Float64Array(SILENT_T);
    for (let i = 0; i < SILENT_T; i += 1) c[i] = rng();
    coeffs.push(c);
  }
  const lde = ldeKLaurent(coeffs, N);
  void half;
  return { coeffs, lde };
}

export type BlindedChunks = {
  /** q'_i polynomial coefficients: 4 chunks x 4 limbs x T coefficients (degree < T). */
  q: Float64Array[][];
  /** Blinding polynomials t_0,t_1,t_2: 3 x 4 limbs x T/4 coefficients. */
  t: Float64Array[][];
};

/**
 * Input chunks are splitQuotientChunks output: chunk i limbs arrays of length
 * 3T/4 (i<3) or 3T/4+1 (i=3). Output q'_i arrays have length T.
 */
export function blindQuotientChunks(chunks: Float64Array[][], rng: M31Rng): BlindedChunks {
  const T = SILENT_T;
  const quarter = T / 4;
  const shift = (3 * T) / 4;
  const q: Float64Array[][] = [];
  for (let i = 0; i < 4; i += 1) {
    const limbs: Float64Array[] = [];
    for (let l = 0; l < 4; l += 1) {
      const arr = new Float64Array(T);
      const src = chunks[i]![l]!;
      for (let j = 0; j < src.length; j += 1) arr[j] = src[j]!;
      limbs.push(arr);
    }
    q.push(limbs);
  }
  const t: Float64Array[][] = [];
  for (let i = 0; i < 3; i += 1) {
    const limbs: Float64Array[] = [];
    for (let l = 0; l < 4; l += 1) {
      const arr = new Float64Array(quarter);
      for (let j = 0; j < quarter; j += 1) arr[j] = rng();
      limbs.push(arr);
    }
    t.push(limbs);
  }
  const addAt = (chunk: number, limb: number, idx: number, val: number, sign: 1 | -1): void => {
    const arr = q[chunk]![limb]!;
    arr[idx] = sign === 1 ? fadd(arr[idx]!, val) : fsub(arr[idx]!, val);
  };
  for (let l = 0; l < 4; l += 1) {
    const t0 = t[0]![l]!;
    const t1 = t[1]![l]!;
    const t2 = t[2]![l]!;
    for (let j = 0; j < quarter; j += 1) {
      // q0 += zeta^shift t0
      addAt(0, l, shift + j, t0[j]!, 1);
      // q1 += -t0 + zeta^shift t1
      addAt(1, l, j, t0[j]!, -1);
      addAt(1, l, shift + j, t1[j]!, 1);
      // q2 += -t1 + zeta^shift t2
      addAt(2, l, j, t1[j]!, -1);
      addAt(2, l, shift + j, t2[j]!, 1);
      // q3 += -t2
      addAt(3, l, j, t2[j]!, -1);
    }
  }
  return { q, t };
}

/** LDE values of qt_i = zeta^{-T/2} q'_i on the N-point circle domain. */
export function quotientChunkLde(blinded: BlindedChunks, N: number): Float64Array[][] {
  const out: Float64Array[][] = [];
  for (let i = 0; i < 4; i += 1) {
    // q'_i[j] is the coefficient of zeta^{j - T/2}; that is index j in
    // ldeKLaurent's support k = -T/2 .. T/2-1.
    out.push(ldeKLaurent(blinded.q[i]!, N));
  }
  return out;
}

/** Streaming commit 1: 488-byte rows = 118 column values + 4 M limbs. */
export function buildTraceCommitment(lde: Float64Array[], m: SilentMCommit): SilentMerkle {
  const n = m.lde[0]!.length;
  if (lde.length !== TRACE_COMMIT_COLUMNS) throw new Error("trace commitment columns");
  for (const c of lde) if (c.length !== n) throw new Error("trace commitment width");
  const hashes: Uint8Array[] = new Array(n);
  const buf = new Uint8Array(TRACE_ROW_BYTES);
  for (let i = 0; i < n; i += 1) {
    encodeTraceRow(lde, m.lde, i, buf);
    hashes[i] = sha256(buf);
  }
  return new SilentMerkle(hashes);
}

/** Streaming commit 2: 64-byte rows = 4 K quotient elements (16 limbs). */
export function buildQuotientCommitment(qtLde: Float64Array[][]): SilentMerkle {
  if (qtLde.length !== 4) throw new Error("quotient commitment polynomials");
  const n = qtLde[0]![0]!.length;
  const hashes: Uint8Array[] = new Array(n);
  const buf = new Uint8Array(QUOTIENT_ROW_BYTES);
  for (let i = 0; i < n; i += 1) {
    encodeQuotientRow(qtLde, i, buf);
    hashes[i] = sha256(buf);
  }
  return new SilentMerkle(hashes);
}


/** Static fixed-table Merkle tree over the N-point LDE domain (root is a protocol constant). */
export function buildFixedCommitment(fixedLde: Float64Array[]): SilentMerkle {
  if (fixedLde.length !== FIXED_TABLE_COLUMNS) throw new Error("fixed commitment columns");
  const n = fixedLde[0]!.length;
  const hashes: Uint8Array[] = new Array(n);
  const buf = new Uint8Array(FIXED_ROW_BYTES);
  for (let i = 0; i < n; i += 1) {
    encodeFixedRow(fixedLde, i, buf);
    hashes[i] = sha256(buf);
  }
  return new SilentMerkle(hashes);
}
