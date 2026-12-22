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

// ---------------------------------------------------------------------------
// K = QM31 in the power basis as four M31 numbers. Internally K is A + B*u
// with A,B in CM31 = M31[i]/(i^2+1), i = u^2 - 2, u^2 = 2 + i.
// ---------------------------------------------------------------------------

export type K4 = readonly [number, number, number, number];

export const K4_ZERO: K4 = [0, 0, 0, 0];
export const K4_ONE: K4 = [1, 0, 0, 0];

export function k4FromLimbs(p0: number, p1: number, p2: number, p3: number): K4 {
  return [p0, p1, p2, p3];
}

export function k4Add(a: K4, b: K4): K4 {
  return [fadd(a[0], b[0]), fadd(a[1], b[1]), fadd(a[2], b[2]), fadd(a[3], b[3])];
}
export function k4Sub(a: K4, b: K4): K4 {
  return [fsub(a[0], b[0]), fsub(a[1], b[1]), fsub(a[2], b[2]), fsub(a[3], b[3])];
}
export function k4Neg(a: K4): K4 {
  return [fneg(a[0]), fneg(a[1]), fneg(a[2]), fneg(a[3])];
}
export function k4Scale(a: K4, s: number): K4 {
  return [fmul(a[0], s), fmul(a[1], s), fmul(a[2], s), fmul(a[3], s)];
}
export function k4Eq(a: K4, b: K4): boolean {
  return a[0] === b[0] && a[1] === b[1] && a[2] === b[2] && a[3] === b[3];
}

/** power basis -> (A,B) CM31 pairs: p0+p1 u+p2 u^2+p3 u^3 = A + B u. */
export function k4ToAb(a: K4): [Cm, Cm] {
  const p0 = a[0];
  const p1 = a[1];
  const p2 = a[2];
  const p3 = a[3];
  return [
    [fadd(p0, fadd(p2, p2)), p2],
    [fadd(p1, fadd(p3, p3)), p3],
  ];
}
export function abToK4(A: Cm, B: Cm): K4 {
  return [fsub(A[0], fadd(A[1], A[1])), fsub(B[0], fadd(B[1], B[1])), A[1], B[1]];
}

/** (2+i)*(x+iy) = (2x-y) + i(x+2y). */
function mulR(a: Cm): Cm {
  return [fsub(fadd(a[0], a[0]), a[1]), fadd(a[0], fadd(a[1], a[1]))];
}

export function k4Mul(a: K4, b: K4): K4 {
  const [A, B] = k4ToAb(a);
  const [C, D] = k4ToAb(b);
  const ac = cmMul(A, C);
  const bd = cmMul(B, D);
  const ad = cmMul(A, D);
  const bc = cmMul(B, C);
  const rbd = mulR(bd);
  return abToK4([fadd(ac[0], rbd[0]), fadd(ac[1], rbd[1])], [fadd(ad[0], bc[0]), fadd(ad[1], bc[1])]);
}

/** Multiply a K element by a CM31 scalar (componentwise in A,B). */
export function k4MulCm(a: K4, c: Cm): K4 {
  const [A, B] = k4ToAb(a);
  return abToK4(cmMul(A, c), cmMul(B, c));
}

export function k4MulM31(a: K4, s: number): K4 {
  return k4Scale(a, s);
}

export function k4Inv(a: K4): K4 {
  const [A, B] = k4ToAb(a);
  if (A[0] === 0 && A[1] === 0 && B[0] === 0 && B[1] === 0) throw new Error("k4Inv(0)");
  const a2 = cmMul(A, A);
  const b2 = cmMul(B, B);
  const rb2 = mulR(b2);
  const norm: Cm = [fsub(a2[0], rb2[0]), fsub(a2[1], rb2[1])];
  const n2 = fadd(fmul(norm[0], norm[0]), fmul(norm[1], norm[1]));
  const nInv = finv(n2);
  const normInv: Cm = [fmul(norm[0], nInv), fneg(fmul(norm[1], nInv))];
  const aOut = cmMul(A, normInv);
  const bOut = cmNeg(cmMul(B, normInv));
  return abToK4(aOut, bOut);
}

export function k4Pow(a: K4, e: bigint): K4 {
  if (e < 0n) return k4Pow(k4Inv(a), -e);
  let acc = K4_ONE;
  let base = a;
  let n = e;
  while (n > 0n) {
    if (n & 1n) acc = k4Mul(acc, base);
    base = k4Mul(base, base);
    n >>= 1n;
  }
  return acc;
}

export function cmPowNum(a: Cm, e: bigint): Cm {
  if (e < 0n) return cmPowNum(cmConj(a), -e);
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

/**
 * Evaluate a K-valued Laurent polynomial with coefficients in power basis for
 * exponents k = -T/2 .. T/2-1 at d_i = g_{2N}^{2i+1}, i=0..N-1.
 * coeffs[limb][k + T/2], 4 limbs.
 */
export function ldeKLaurent(coeffs: readonly Float64Array[], N: number): Float64Array[] {
  const T = coeffs[0]!.length;
  if (coeffs.length !== 4 || (T & (T - 1)) !== 0 || N % T !== 0) throw new Error("ldeKLaurent args");
  const ratio = N / T;
  if (ratio < 1 || (ratio & (ratio - 1)) !== 0) throw new Error("ldeKLaurent ratio");
  const half = T / 2;
  const out = [new Float64Array(N), new Float64Array(N), new Float64Array(N), new Float64Array(N)];
  const omega = generatorCm(T);
  const g2N = generatorCm(2 * N);
  const gN = generatorCm(N);
  let alpha: Cm = g2N;
  const pRe = new Float64Array(half + 1);
  const pIm = new Float64Array(half + 1);
  for (let r = 0; r < ratio; r += 1) {
    pRe[0] = 1;
    pIm[0] = 0;
    for (let j = 1; j <= half; j += 1) {
      pRe[j] = fsub(fmul(pRe[j - 1]!, alpha[0]), fmul(pIm[j - 1]!, alpha[1]));
      pIm[j] = fadd(fmul(pRe[j - 1]!, alpha[1]), fmul(pIm[j - 1]!, alpha[0]));
    }
    const ar = new Float64Array(T);
    const ai = new Float64Array(T);
    const br = new Float64Array(T);
    const bi = new Float64Array(T);
    for (let k = -half; k < half; k += 1) {
      const idx = k + half;
      const m = k < 0 ? k + T : k;
      const p0 = coeffs[0]![idx]!;
      const p1 = coeffs[1]![idx]!;
      const p2 = coeffs[2]![idx]!;
      const p3 = coeffs[3]![idx]!;
      const A: Cm = [fadd(p0, fadd(p2, p2)), p2];
      const B: Cm = [fadd(p1, fadd(p3, p3)), p3];
      let fRe: number;
      let fIm: number;
      if (k >= 0) {
        fRe = pRe[k]!;
        fIm = pIm[k]!;
      } else {
        fRe = pRe[-k]!;
        fIm = fneg(pIm[-k]!);
      }
      ar[m] = fsub(fmul(A[0], fRe), fmul(A[1], fIm));
      ai[m] = fadd(fmul(A[0], fIm), fmul(A[1], fRe));
      br[m] = fsub(fmul(B[0], fRe), fmul(B[1], fIm));
      bi[m] = fadd(fmul(B[0], fIm), fmul(B[1], fRe));
    }
    cmNtt(ar, ai, omega, false);
    cmNtt(br, bi, omega, false);
    for (let q = 0; q < T; q += 1) {
      const i = r + ratio * q;
      const Ar = ar[q]!;
      const Ai = ai[q]!;
      const Br = br[q]!;
      const Bi = bi[q]!;
      out[2]![i] = Ai;
      out[0]![i] = fsub(Ar, fadd(Ai, Ai));
      out[3]![i] = Bi;
      out[1]![i] = fsub(Br, fadd(Bi, Bi));
    }
    alpha = cmMul(alpha, gN);
  }
  return out;
}

/** Powers z^k for k = -half..half as K elements, indexed k+half. */
export function kPowers(z: K4, half: number): K4[] {
  const zInv = k4Inv(z);
  const len = 2 * half + 1;
  const out = new Array<K4>(len);
  let cur = k4Pow(zInv, BigInt(half));
  for (let k = -half; k <= half; k += 1) {
    out[k + half] = cur;
    if (k < half) cur = k4Mul(cur, z);
  }
  return out;
}

/**
 * Evaluate a real trace column (LaurentColumn, symmetric support [-T/2,T/2]
 * with endpoint split) at a K point, given precomputed powers z^k.
 */
export function evalLaurentColumnK(col: LaurentColumn, powers: K4[]): K4 {
  const half = col.T / 2;
  const a: Cm = [col.re[0]!, col.im[0]!];
  const halfNeg: Cm = [fmul(a[0], INV2), fmul(a[1], INV2)];
  const halfPos: Cm = [fneg(halfNeg[0]), fneg(halfNeg[1])];
  let acc = K4_ZERO;
  for (let k = -half + 1; k <= half - 1; k += 1) {
    const idx = k + half;
    const c: Cm = [col.re[idx]!, col.im[idx]!];
    const term = k4MulCm(powers[k + half]!, c);
    acc = k4Add(acc, term);
  }
  acc = k4Add(acc, k4MulCm(powers[0]!, halfNeg));
  acc = k4Add(acc, k4MulCm(powers[2 * half]!, halfPos));
  return acc;
}

/** Evaluate a K-valued Laurent polynomial (coefficients for k=-T/2..T/2-1) at z. */
export function evalKLaurentAt(coeffs: readonly Float64Array[], z: K4): K4 {
  const T = coeffs[0]!.length;
  const half = T / 2;
  let acc = K4_ZERO;
  for (let k = -half; k < half; k += 1) {
    const idx = k + half;
    const c: K4 = [coeffs[0]![idx]!, coeffs[1]![idx]!, coeffs[2]![idx]!, coeffs[3]![idx]!];
    const pw = k4Pow(z, BigInt(k));
    acc = k4Add(acc, k4Mul(c, pw));
  }
  return acc;
}
