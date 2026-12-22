/**
 * Fast Number-based M31/CM31 arithmetic for the silent-spend prover.
 * Values are integers in [0, p), p = 2^31 - 1. Products are kept exact in
 * IEEE doubles by splitting operands at 16 bits and using Mersenne reduction.
 */
import { addPoints, scalarMul, type CirclePoint } from "../backends/circle/group.ts";
import { CIRCLE_GEN } from "../backends/circle/group.ts";

export const F_P = 2147483647;
const TWO31 = 2147483648;

export type Cm = readonly [number, number];

export function fadd(a: number, b: number): number {
  const s = a + b;
  return s >= F_P ? s - F_P : s;
}

export function fsub(a: number, b: number): number {
  const d = a - b;
  return d < 0 ? d + F_P : d;
}

export function fneg(a: number): number {
  return a === 0 ? 0 : F_P - a;
}

/** x mod (2^31 - 1) for integer 0 <= x < 2^53. */
function red31(x: number): number {
  const q = Math.floor(x / TWO31);
  let r = x - q * TWO31 + q;
  if (r >= F_P) r -= F_P;
  if (r >= F_P) r -= F_P;
  return r;
}

/** a*b mod p, exact for a,b in [0,p). */
export function fmul(a: number, b: number): number {
  const alo = a & 0xffff;
  const ahi = a >>> 16;
  const blo = b & 0xffff;
  const bhi = b >>> 16;
  const t0 = alo * blo; // < 2^32
  const t1 = alo * bhi + ahi * blo; // < 2^32
  const t2 = ahi * bhi; // < 2^30
  const r0 = red31(t0);
  const r1 = red31(t1 * 65536); // < 2^48
  const r2 = t2 * 2 >= F_P ? t2 * 2 - F_P : t2 * 2;
  let r = r0 + r1 + r2;
  if (r >= F_P) r -= F_P;
  if (r >= F_P) r -= F_P;
  if (r >= F_P) r -= F_P;
  return r;
}

export function fpow(a: number, e: bigint): number {
  let acc = 1;
  let base = a;
  let n = e;
  while (n > 0n) {
    if (n & 1n) acc = fmul(acc, base);
    base = fmul(base, base);
    n >>= 1n;
  }
  return acc;
}

export function finv(a: number): number {
  if (a === 0) throw new Error("finv(0)");
  return fpow(a, BigInt(F_P) - 2n);
}

export function cmAdd(a: Cm, b: Cm): Cm {
  return [fadd(a[0], b[0]), fadd(a[1], b[1])];
}
export function cmSub(a: Cm, b: Cm): Cm {
  return [fsub(a[0], b[0]), fsub(a[1], b[1])];
}
export function cmNeg(a: Cm): Cm {
  return [fneg(a[0]), fneg(a[1])];
}
export function cmConj(a: Cm): Cm {
  return [a[0], fneg(a[1])];
}
/** (a+bi)(c+di). */
export function cmMul(a: Cm, b: Cm): Cm {
  const ac = fmul(a[0], b[0]);
  const bd = fmul(a[1], b[1]);
  const ad = fmul(a[0], b[1]);
  const bc = fmul(a[1], b[0]);
  return [fsub(ac, bd), fadd(ad, bc)];
}
export function cmScale(a: Cm, s: number): Cm {
  return [fmul(a[0], s), fmul(a[1], s)];
}

export function pointToCm(p: CirclePoint): Cm {
  return [Number(p.x), Number(p.y)];
}

export function cmPow(a: Cm, e: bigint): Cm {
  let acc: Cm = [1, 0];
  let base = a;
  let n = e;
  while (n > 0n) {
    if (n & 1n) acc = cmMul(acc, base);
    base = cmMul(base, base);
    n >>= 1n;
  }
  return acc;
}

/** g_order as CM31 (order must divide 2^31). */
export function generatorCm(order: number): Cm {
  if ((order & (order - 1)) !== 0) throw new Error("generatorCm order");
  return pointToCm(scalarMul(CIRCLE_GEN, (1n << 31n) / BigInt(order)));
}

/**
 * In-place radix-2 NTT over CM31.
 * Forward: Y[k] = sum_j a[j] * w^(j*k). Inverse: n^-1 sum_j a[j] * w^(-j*k).
 */
export function cmNtt(re: Float64Array, im: Float64Array, w: Cm, invert: boolean): void {
  const n = re.length;
  if (im.length !== n || (n & (n - 1)) !== 0) throw new Error("cmNtt size");
  for (let i = 1, j = 0; i < n; i += 1) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      const tr = re[i]!;
      re[i] = re[j]!;
      re[j] = tr;
      const ti = im[i]!;
      im[i] = im[j]!;
      im[j] = ti;
    }
  }
  const baseW: Cm = invert ? [w[0], fneg(w[1])] : w;
  for (let len = 2; len <= n; len <<= 1) {
    const wl = cmPow(baseW, BigInt(n / len));
    const wRe = wl[0];
    const wIm = wl[1];
    const half = len >> 1;
    for (let i = 0; i < n; i += len) {
      let curRe = 1;
      let curIm = 0;
      for (let j = 0; j < half; j += 1) {
        const uRe = re[i + j]!;
        const uIm = im[i + j]!;
        const vRe = re[i + j + half]!;
        const vIm = im[i + j + half]!;
        const tRe = fsub(fmul(vRe, curRe), fmul(vIm, curIm));
        const tIm = fadd(fmul(vRe, curIm), fmul(vIm, curRe));
        re[i + j] = fadd(uRe, tRe);
        im[i + j] = fadd(uIm, tIm);
        re[i + j + half] = fsub(uRe, tRe);
        im[i + j + half] = fsub(uIm, tIm);
        // cur *= wl
        const nRe = fsub(fmul(curRe, wRe), fmul(curIm, wIm));
        const nIm = fadd(fmul(curRe, wIm), fmul(curIm, wRe));
        curRe = nRe;
        curIm = nIm;
      }
    }
  }
  if (invert) {
    const nInv = finv(n % F_P);
    for (let i = 0; i < n; i += 1) {
      re[i] = fmul(re[i]!, nInv);
      im[i] = fmul(im[i]!, nInv);
    }
  }
}

export type LaurentColumn = {
  /** Length T coefficients for exponents -T/2 .. T/2-1, indexed k + T/2. */
  re: Float64Array;
  im: Float64Array;
  T: number;
};

/**
 * Interpolate a real trace column on h_r = g_{2T}^(2r+1) as
 * f(zeta) = sum_{k=-T/2}^{T/2-1} c_k zeta^k.
 */
export function laurentFromTrace(values: ArrayLike<number>): LaurentColumn {
  const T = values.length;
  if ((T & (T - 1)) !== 0) throw new Error("laurentFromTrace T");
  const re = new Float64Array(T);
  const im = new Float64Array(T);
  for (let i = 0; i < T; i += 1) re[i] = values[i]!;
  const omega = generatorCm(T); // g_T = g_{2T}^2
  // b_m = 1/T sum_r y_r omega^{-rm}
  cmNtt(re, im, omega, true);
  const h0 = generatorCm(2 * T); // g_{2T}
  const half = T / 2;
  // powers h0^j for j=0..half
  const pRe = new Float64Array(half + 1);
  const pIm = new Float64Array(half + 1);
  pRe[0] = 1;
  pIm[0] = 0;
  for (let j = 1; j <= half; j += 1) {
    pRe[j] = fsub(fmul(pRe[j - 1]!, h0[0]), fmul(pIm[j - 1]!, h0[1]));
    pIm[j] = fadd(fmul(pRe[j - 1]!, h0[1]), fmul(pIm[j - 1]!, h0[0]));
  }
  const cRe = new Float64Array(T);
  const cIm = new Float64Array(T);
  for (let k = -half; k < half; k += 1) {
    const m = k < 0 ? k + T : k;
    const idx = k + half;
    // multiply b_m by h0^{-k}
    let fRe: number;
    let fIm: number;
    if (k >= 0) {
      // conj(h0^k)
      fRe = pRe[k]!;
      fIm = fneg(pIm[k]!);
    } else {
      fRe = pRe[-k]!;
      fIm = pIm[-k]!;
    }
    cRe[idx] = fsub(fmul(re[m]!, fRe), fmul(im[m]!, fIm));
    cIm[idx] = fadd(fmul(re[m]!, fIm), fmul(im[m]!, fRe));
  }
  return { re: cRe, im: cIm, T };
}

const INV2 = (F_P + 1) / 2;

/** Evaluate a Laurent column at a unit-circle point p (CM31), returning CM31. */
export function evalLaurentAt(col: LaurentColumn, p: Cm): Cm {
  const T = col.T;
  const half = T / 2;
  // Split the zeta^{-half} basis coefficient a: (a/2)(zeta^{-half} - zeta^{half}
  // on the trace domain) so the support is symmetric [-half, half].
  const aRe = col.re[0]!;
  const aIm = col.im[0]!;
  const halfNegRe = fmul(aRe, INV2);
  const halfNegIm = fmul(aIm, INV2);
  const halfPosRe = fneg(halfNegRe);
  const halfPosIm = fneg(halfNegIm);

  let accRe = 0;
  let accIm = 0;
  // positive powers j = 0..half (j=half uses -a/2)
  let powRe = 1;
  let powIm = 0;
  for (let j = 0; j <= half; j += 1) {
    let cRe: number;
    let cIm: number;
    if (j === half) {
      cRe = halfPosRe;
      cIm = halfPosIm;
    } else {
      const idx = j + half;
      cRe = col.re[idx]!;
      cIm = col.im[idx]!;
    }
    accRe = fadd(accRe, fsub(fmul(cRe, powRe), fmul(cIm, powIm)));
    accIm = fadd(accIm, fadd(fmul(cRe, powIm), fmul(cIm, powRe)));
    if (j < half) {
      const nRe = fsub(fmul(powRe, p[0]), fmul(powIm, p[1]));
      const nIm = fadd(fmul(powRe, p[1]), fmul(powIm, p[0]));
      powRe = nRe;
      powIm = nIm;
    }
  }
  // negative powers -1 .. -half (p^-j = conj(p^j) on unit circle)
  const inv: Cm = [p[0], fneg(p[1])];
  powRe = 1;
  powIm = 0;
  for (let j = 1; j <= half; j += 1) {
    const nRe = fsub(fmul(powRe, inv[0]), fmul(powIm, inv[1]));
    const nIm = fadd(fmul(powRe, inv[1]), fmul(powIm, inv[0]));
    powRe = nRe;
    powIm = nIm;
    let cRe: number;
    let cIm: number;
    if (j === half) {
      cRe = halfNegRe;
      cIm = halfNegIm;
    } else {
      const idx = half - j;
      cRe = col.re[idx]!;
      cIm = col.im[idx]!;
    }
    accRe = fadd(accRe, fsub(fmul(cRe, powRe), fmul(cIm, powIm)));
    accIm = fadd(accIm, fadd(fmul(cRe, powIm), fmul(cIm, powRe)));
  }
  return [accRe, accIm];
}

/**
 * LDE values of a Laurent column at d_i = g_{2N}^(2i+1), i = 0..N-1 (N = 64*T).
 * Decomposition i = r + 64*q gives 64 length-T NTTs with root g_T.
 */
export function ldeColumn(col: LaurentColumn, N: number): Float64Array {
  const T = col.T;
  if (N % T !== 0 || ((N / T) & (N / T - 1)) !== 0) throw new Error("ldeColumn N");
  const ratio = N / T;
  if (ratio < 1) throw new Error("ldeColumn ratio");
  const out = new Float64Array(N);
  const half = T / 2;
  const omega = generatorCm(T);
  const g2N = generatorCm(2 * N);
  const gN = generatorCm(N);
  // alpha_r = g_{2N} * g_N^r, r = 0..63
  let alpha: Cm = g2N;
  for (let r = 0; r < ratio; r += 1) {
    const re = new Float64Array(T);
    const im = new Float64Array(T);
    // powers alpha^j for j=0..half
    const pRe = new Float64Array(half + 1);
    const pIm = new Float64Array(half + 1);
    pRe[0] = 1;
    pIm[0] = 0;
    for (let j = 1; j <= half; j += 1) {
      pRe[j] = fsub(fmul(pRe[j - 1]!, alpha[0]), fmul(pIm[j - 1]!, alpha[1]));
      pIm[j] = fadd(fmul(pRe[j - 1]!, alpha[1]), fmul(pIm[j - 1]!, alpha[0]));
    }
    // Split the -half coefficient: +a/2 at -half and -a/2 at +half.
    const aRe = col.re[0]!;
    const aIm = col.im[0]!;
    const halfNegRe = fmul(aRe, INV2);
    const halfNegIm = fmul(aIm, INV2);
    const halfPosRe = fneg(halfNegRe);
    const halfPosIm = fneg(halfNegIm);
    // m = half receives both endpoint terms: (a/2)*(alpha^-half - alpha^half).
    {
      const phIm = pIm[half]!;
      // alpha^-half - alpha^half = (phRe, -phIm) - (phRe, phIm) = (0, -2 phIm)
      const dRe = 0;
      const dIm = fneg(fadd(phIm, phIm));
      re[half] = fsub(fmul(halfNegRe, dRe), fmul(halfNegIm, dIm));
      im[half] = fadd(fmul(halfNegRe, dIm), fmul(halfNegIm, dRe));
    }
    for (let k = -half + 1; k <= half - 1; k += 1) {
      const m = k < 0 ? k + T : k;
      const idx = k + half;
      let fRe: number;
      let fIm: number;
      if (k >= 0) {
        fRe = pRe[k]!;
        fIm = pIm[k]!;
      } else {
        fRe = pRe[-k]!;
        fIm = fneg(pIm[-k]!);
      }
      const cRe = col.re[idx]!;
      const cIm = col.im[idx]!;
      re[m] = fsub(fmul(cRe, fRe), fmul(cIm, fIm));
      im[m] = fadd(fmul(cRe, fIm), fmul(cIm, fRe));
    }
    // forward DFT: Y[q] = sum_m B[m] omega^{q m}
    cmNtt(re, im, omega, false);
    for (let q = 0; q < T; q += 1) {
      // point index i = r + 64 q
      out[r + ratio * q] = re[q]!;
    }
    // advance alpha by g_N
    alpha = cmMul(alpha, gN);
  }
  return out;
}
