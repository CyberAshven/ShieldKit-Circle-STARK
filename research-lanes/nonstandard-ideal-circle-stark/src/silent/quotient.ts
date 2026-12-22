/**
 * Silent-spend quotient evaluation.
 *
 * Evaluates the combined constraint C(zeta) = sum_k alpha^k C_k(zeta) on a
 * circle evaluation domain of size M = 4T, divides by Z_T(zeta) =
 * zeta^{T/2} + zeta^{-T/2}, and recovers the Laurent coefficients of Q.
 * All algebra here uses fast Number M31/CM31 ops; the canonical constraint
 * order is the emit order below (shared with the verifier).
 */
import { M31, type M31El } from "../backends/circle/m31.ts";
import {
  cmNtt,
  cmConj,
  fadd,
  finv,
  fmul,
  fneg,
  fsub,
  generatorCm,
  laurentFromTrace,
  ldeColumn,
  type Cm,
  type LaurentColumn,
} from "./fastfield.ts";
import { kEl, kMul, type KEl } from "./field.ts";
import {
  COL,
  IV,
  JOBS,
  K256,
  K2,
  SILENT_COLUMNS,
  SILENT_T,
  TAG_AD,
  TAG_CM,
  TAG_NF,
  jobBase,
  silentRingLayout,
  type SilentPublic,
  type SilentTrace,
} from "./sha-trace.ts";
import { readU32BE } from "../pool/bytes.ts";

export const QUOTIENT_CONSTRAINTS = 180;

const T = SILENT_T;
const Q16 = 65536;
const Q28 = 1 << 28;
const TEST_ALPHA: KEl = [0x01234567n, 0x02345678n, 0x03456789n, 0x0456789an];

const WEIGHTS = Array.from({ length: 16 }, (_, j) => 1 << j);

function xor3(a: number, b: number, c: number): number {
  const ab = fmul(a, b);
  const ac = fmul(a, c);
  const bc = fmul(b, c);
  const abc = fmul(ab, c);
  const sum = fadd(fadd(a, b), c);
  const pair = fadd(fadd(ab, ac), bc);
  const twicePair = fadd(pair, pair);
  const fourAbc = fadd(fadd(abc, abc), fadd(abc, abc));
  return fsub(fadd(sum, fourAbc), twicePair);
}

function chVal(e: number, f: number, g: number): number {
  return fadd(fmul(e, f), fsub(g, fmul(e, g)));
}

function majVal(a: number, b: number, c: number): number {
  const ab = fmul(a, b);
  const ac = fmul(a, c);
  const bc = fmul(b, c);
  const abc = fmul(ab, c);
  const tri = fadd(fadd(ab, ac), bc);
  return fsub(tri, fadd(abc, abc));
}

function m2(n: number): number {
  return fadd(n, n);
}
function m4(n: number): number {
  return m2(m2(n));
}

function weightMul(w: number, v: number): number {
  return w === 1 ? v : fmul(w, v);
}

export type SilentDomainData = {
  M: number;
  shiftFactor: number;
  /** LDE arrays of the 118 trace columns on the M-point circle domain. */
  L: Float64Array[];
  /** Laurent coefficients of the 118 trace columns. */
  LC: LaurentColumn[];
};

/** Build the M-point LDE arrays for the 118 trace columns. */
export function buildColumnDomain(rows: M31El[][], M: number): SilentDomainData {
  if (M % T !== 0) throw new Error("M must be a multiple of T");
  const shiftFactor = M / T;
  const L: Float64Array[] = [];
  const LC: LaurentColumn[] = [];
  for (let c = 0; c < SILENT_COLUMNS; c += 1) {
    const vals = new Float64Array(T);
    for (let r = 0; r < T; r += 1) vals[r] = Number(rows[r]![c]!);
    const lc: LaurentColumn = laurentFromTrace(vals);
    LC.push(lc);
    L.push(ldeColumn(lc, M));
  }
  return { M, shiftFactor, L, LC };
}

function extendTable(table: ArrayLike<number>, M: number): Float64Array {
  const vals = new Float64Array(T);
  for (let r = 0; r < T; r += 1) vals[r] = table[r]!;
  return ldeColumn(laurentFromTrace(vals), M);
}

function makeIdxMap(M: number, shiftFactor: number): (offset: number) => Int32Array {
  const cache = new Map<number, Int32Array>();
  return (offset: number) => {
    let m = cache.get(offset);
    if (m) return m;
    const arr = new Int32Array(M);
    const shift = shiftFactor * offset;
    for (let i = 0; i < M; i += 1) {
      let j = (i + shift) % M;
      if (j < 0) j += M;
      arr[i] = j;
    }
    cache.set(offset, arr);
    return arr;
  };
}

type FormulaArrays = {
  s1Lo: Float64Array;
  s1Hi: Float64Array;
  s0Lo: Float64Array;
  s0Hi: Float64Array;
  chLo: Float64Array;
  chHi: Float64Array;
  majLo: Float64Array;
  majHi: Float64Array;
  sig1Lo: Float64Array;
  sig1Hi: Float64Array;
  sig0Lo: Float64Array;
  sig0Hi: Float64Array;
};

function buildFormulas(
  L: Float64Array[],
  M: number,
  idx: (offset: number) => Int32Array,
): FormulaArrays {
  const mkXor3Limb = (
    bitBase: number,
    offsets: [number, number, number],
    indexFn: (k: number) => [number, number, number],
    hi: boolean,
  ): Float64Array => {
    const out = new Float64Array(M);
    const start = hi ? 16 : 0;
    const idxs = offsets.map((o) => idx(o));
    for (let j = 0; j < 16; j += 1) {
      const k = start + j;
      const [ia, ib, ic] = indexFn(k);
      const w = WEIGHTS[j]!;
      const colA = L[bitBase + ia]!;
      const colB = L[bitBase + ib]!;
      const colC = L[bitBase + ic]!;
      const offA = idxs[0]!;
      const offB = idxs[1]!;
      const offC = idxs[2]!;
      for (let i = 0; i < M; i += 1) {
        const a = ia < 0 || ia >= 32 ? 0 : colA[offA[i]!]!;
        const b = ib < 0 || ib >= 32 ? 0 : colB[offB[i]!]!;
        const c = ic < 0 || ic >= 32 ? 0 : colC[offC[i]!]!;
        out[i] = fadd(out[i]!, weightMul(w, xor3(a, b, c)));
      }
    }
    return out;
  };

  // For S1/S0 all three rotated bits come from the same shifted row: pass the
  // same offset three times; for shift terms index -1 yields constant 0.
  const s1Lo = mkXor3Limb(
    COL.E_BITS,
    [-1, -1, -1],
    (k) => [(k + 6) % 32, (k + 11) % 32, (k + 25) % 32],
    false,
  );
  const s1Hi = mkXor3Limb(
    COL.E_BITS,
    [-1, -1, -1],
    (k) => [(k + 6) % 32, (k + 11) % 32, (k + 25) % 32],
    true,
  );
  const s0Lo = mkXor3Limb(
    COL.A_BITS,
    [-1, -1, -1],
    (k) => [(k + 2) % 32, (k + 13) % 32, (k + 22) % 32],
    false,
  );
  const s0Hi = mkXor3Limb(
    COL.A_BITS,
    [-1, -1, -1],
    (k) => [(k + 2) % 32, (k + 13) % 32, (k + 22) % 32],
    true,
  );
  const sig1Lo = mkXor3Limb(
    COL.W_BITS,
    [-2, -2, -2],
    (k) => [(k + 17) % 32, (k + 19) % 32, k + 10 < 32 ? k + 10 : -1],
    false,
  );
  const sig1Hi = mkXor3Limb(
    COL.W_BITS,
    [-2, -2, -2],
    (k) => [(k + 17) % 32, (k + 19) % 32, k + 10 < 32 ? k + 10 : -1],
    true,
  );
  const sig0Lo = mkXor3Limb(
    COL.W_BITS,
    [-15, -15, -15],
    (k) => [(k + 7) % 32, (k + 18) % 32, k + 3 < 32 ? k + 3 : -1],
    false,
  );
  const sig0Hi = mkXor3Limb(
    COL.W_BITS,
    [-15, -15, -15],
    (k) => [(k + 7) % 32, (k + 18) % 32, k + 3 < 32 ? k + 3 : -1],
    true,
  );

  const mkBitFnLimb = (
    bitBase: number,
    offsets: [number, number, number],
    fn: (a: number, b: number, c: number) => number,
    hi: boolean,
  ): Float64Array => {
    const out = new Float64Array(M);
    const start = hi ? 16 : 0;
    const idxs = offsets.map((o) => idx(o));
    for (let j = 0; j < 16; j += 1) {
      const k = start + j;
      const w = WEIGHTS[j]!;
      const colA = L[bitBase + k]!;
      const colB = L[bitBase + k]!;
      const colC = L[bitBase + k]!;
      const offA = idxs[0]!;
      const offB = idxs[1]!;
      const offC = idxs[2]!;
      for (let i = 0; i < M; i += 1) {
        const a = colA[offA[i]!]!;
        const b = colB[offB[i]!]!;
        const c = colC[offC[i]!]!;
        out[i] = fadd(out[i]!, weightMul(w, fn(a, b, c)));
      }
    }
    return out;
  };

  const chLo = mkBitFnLimb(COL.E_BITS, [-1, -2, -3], chVal, false);
  const chHi = mkBitFnLimb(COL.E_BITS, [-1, -2, -3], chVal, true);
  const majLo = mkBitFnLimb(COL.A_BITS, [-1, -2, -3], majVal, false);
  const majHi = mkBitFnLimb(COL.A_BITS, [-1, -2, -3], majVal, true);

  return { s1Lo, s1Hi, s0Lo, s0Hi, chLo, chHi, majLo, majHi, sig1Lo, sig1Hi, sig0Lo, sig0Hi };
}

export type SilentRawTables = {
  selTables: Record<string, number[]>;
  constTables: Record<string, number[]>;
  loadTables: number[][];
};

export function buildSilentRawTables(pub: SilentPublic): SilentRawTables {
  const selTables: Record<string, number[]> = {
    nonRandom: new Array(T).fill(0),
    iv: new Array(T).fill(0),
    round1: new Array(T).fill(0),
    round2: new Array(T).fill(0),
    ff: new Array(T).fill(0),
    sched: new Array(T).fill(0),
    flagConst: new Array(T).fill(0),
    u4: new Array(T).fill(0),
    u4_11: new Array(T).fill(0),
    u12_19: new Array(T).fill(0),
    u14_18: new Array(T).fill(0),
    u14_15: new Array(T).fill(0),
    u4_18: new Array(T).fill(0),
    tag: new Array(T).fill(0),
    digest: new Array(T).fill(0),
    hold: new Array(T).fill(0),
    amt13: new Array(T).fill(0),
    amt12: new Array(T).fill(0),
    ...Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`digRow${i}`, new Array(T).fill(0)])),
  };
  const constTables: Record<string, number[]> = {
    ivAlo: new Array(T).fill(0),
    ivAhi: new Array(T).fill(0),
    ivElo: new Array(T).fill(0),
    ivEhi: new Array(T).fill(0),
    k1Lo: new Array(T).fill(0),
    k1Hi: new Array(T).fill(0),
    k2Lo: new Array(T).fill(0),
    k2Hi: new Array(T).fill(0),
    expFree: new Array(T).fill(0),
    expAmt: new Array(T).fill(0),
    expNf: new Array(T).fill(0),
    tagLo: new Array(T).fill(0),
    tagHi: new Array(T).fill(0),
  };
  const loadTables: number[][] = Array.from({ length: 8 }, () => new Array(T).fill(0));
  const set = (tbl: number[], r: number, v: number) => {
    tbl[r % T] = v;
  };
  for (let r = 0; r < T; r += 1) selTables.nonRandom![r] = r % 512 >= 432 ? 0 : 1;
  const hold = silentRingLayout().hold;
  for (const r of hold.keys()) selTables.hold![r] = 1;

  const tagJobs: Record<number, Uint8Array> = { 0: TAG_AD, 1: TAG_CM, 21: TAG_NF, 22: TAG_CM, 23: TAG_CM };
  void pub;

  for (let job = 0; job < JOBS; job += 1) {
    const base = jobBase(job);
    for (let u = 0; u <= 3; u += 1) {
      const r = base + u;
      set(selTables.iv!, r, 1);
      const aw = IV[3 - u]!;
      const ew = IV[7 - u]!;
      set(constTables.ivAlo!, r, aw & 0xffff);
      set(constTables.ivAhi!, r, (aw >>> 16) & 0xffff);
      set(constTables.ivElo!, r, ew & 0xffff);
      set(constTables.ivEhi!, r, (ew >>> 16) & 0xffff);
    }
    for (let u = 4; u <= 67; u += 1) {
      const r = base + u;
      set(selTables.round1!, r, 1);
      const k = K256[u - 4]!;
      set(constTables.k1Lo!, r, k & 0xffff);
      set(constTables.k1Hi!, r, (k >>> 16) & 0xffff);
    }
    for (let u = 72; u <= 135; u += 1) {
      const r = base + u;
      set(selTables.round2!, r, 1);
      const k = K2[u - 72]!;
      set(constTables.k2Lo!, r, k & 0xffff);
      set(constTables.k2Hi!, r, (k >>> 16) & 0xffff);
    }
    for (const u of [68, 69, 70, 71, 136, 137, 138, 139]) set(selTables.ff!, base + u, 1);
    for (let u = 20; u <= 67; u += 1) set(selTables.sched!, base + u, 1);
    for (let u = 4; u <= 18; u += 1) set(selTables.u4_18!, base + u, 1);
    for (let u = 5; u <= 19; u += 1) set(selTables.flagConst!, base + u, 1);
    set(selTables.u4!, base + 4, 1);
    for (let u = 4; u <= 11; u += 1) set(selTables.u4_11!, base + u, 1);
    for (let u = 12; u <= 19; u += 1) set(selTables.u12_19!, base + u, 1);
    for (let u = 14; u <= 18; u += 1) set(selTables.u14_18!, base + u, 1);
    set(selTables.u14_15!, base + 14, 1);
    set(selTables.u14_15!, base + 15, 1);
    const fFree = job === 0 || job === 21 || job === 22 || job === 23 ? 1 : 0;
    const fAmt = job === 1 || job === 22 || job === 23 ? 1 : 0;
    const fNf = job === 21 ? 1 : 0;
    set(constTables.expFree!, base + 4, fFree);
    set(constTables.expAmt!, base + 4, fAmt);
    set(constTables.expNf!, base + 4, fNf);
    if (job in tagJobs) {
      set(selTables.tag!, base + 19, 1);
      const tagWord = readU32BE(tagJobs[job]!, 0);
      set(constTables.tagLo!, base + 19, tagWord & 0xffff);
      set(constTables.tagHi!, base + 19, (tagWord >>> 16) & 0xffff);
    }
    for (let k = 0; k < 8; k += 1) set(loadTables[k]!, (base + 138 + k) % T, 1);
  }
  // Digest rows for J20..J23: fixed one-hot row indicators (public values stay in the AIR formula).
  for (let j = 0; j < 4; j += 1) {
    const job = 20 + j;
    const base = jobBase(job);
    for (let i = 0; i < 4; i += 1) {
      const r = base + 139 - i;
      set(selTables.digest!, r, 1);
      set(selTables[`digRow${j * 4 + i}`]!, r, 1);
    }
  }
  const base22 = jobBase(22);
  set(selTables.amt13!, base22 + 13, 1);
  set(selTables.amt12!, base22 + 12, 1);

  return { selTables, constTables, loadTables };
}

function buildSelectorsAndConstants(M: number, pub: SilentPublic): {
  sel: Record<string, Float64Array>;
  loadSel: Float64Array[];
  consts: Record<string, Float64Array>;
} {
  const { selTables, constTables, loadTables } = buildSilentRawTables(pub);
  const sel: Record<string, Float64Array> = {};
  for (const [k, v] of Object.entries(selTables)) sel[k] = extendTable(v, M);
  const consts: Record<string, Float64Array> = {};
  for (const [k, v] of Object.entries(constTables)) consts[k] = extendTable(v, M);
  const loadSel = loadTables.map((v) => extendTable(v, M));
  return { sel, loadSel, consts };
}

export type QuotientResult = {
  M: number;
  alpha: KEl;
  /** Q Laurent coefficients per K limb; index k + M/2 for k in [-M/2, M/2-1]. */
  coeffs: Float64Array[];
  kMin: number;
  nonzeroRange: [number, number] | null;
  outsideSupportCount: number;
  constraintCount: number;
};

export function evaluateQuotient(
  trace: SilentTrace,
  opts: { alpha?: KEl; M?: number; rawC?: boolean } = {},
): QuotientResult {
  const M = opts.M ?? 4 * T;
  if (M % T !== 0 || T % 1 !== 0) throw new Error("quotient M");
  const alpha = opts.alpha ?? TEST_ALPHA;
  const { rows, public: pub } = trace;
  const { L, shiftFactor } = buildColumnDomain(rows, M);
  const idx = makeIdxMap(M, shiftFactor);
  const F = buildFormulas(L, M, idx);
  const { sel, loadSel, consts } = buildSelectorsAndConstants(M, pub);
  // Public digest limb LDEs = linear combinations of fixed digest-row indicators.
  const pubDigests = [pub.root, pub.nf, pub.cm1, pub.cm2];
  const digWords = pubDigests.map((bytes) => Array.from({ length: 8 }, (_, i) => readU32BE(bytes, i * 4)));
  const digLde: Record<string, Float64Array> = {
    digAlo: new Float64Array(M),
    digAhi: new Float64Array(M),
    digElo: new Float64Array(M),
    digEhi: new Float64Array(M),
  };
  for (let j = 0; j < 4; j += 1) {
    for (let i = 0; i < 4; i += 1) {
      const rowLde = sel[`digRow${j * 4 + i}`]!;
      const aw = digWords[j]![i]!;
      const ew = digWords[j]![i + 4]!;
      const coeffs: [string, number][] = [
        ["digAlo", aw & 0xffff],
        ["digAhi", (aw >>> 16) & 0xffff],
        ["digElo", ew & 0xffff],
        ["digEhi", (ew >>> 16) & 0xffff],
      ];
      for (const [key, c] of coeffs) {
        if (c === 0) continue;
        const dst = digLde[key]!;
        const cc = c;
        for (let x = 0; x < M; x += 1) dst[x] = fadd(dst[x]!, fmul(rowLde[x]!, cc));
      }
    }
  }

  // Alpha powers (K limbs) as Numbers.
  const alphaPows: number[][] = [];
  let ap: KEl = kEl(1n, 0n, 0n, 0n);
  for (let k = 0; k < QUOTIENT_CONSTRAINTS; k += 1) {
    alphaPows.push([Number(ap[0]), Number(ap[1]), Number(ap[2]), Number(ap[3])]);
    ap = kMul(ap, alpha);
  }
  const acc = [
    new Float64Array(M),
    new Float64Array(M),
    new Float64Array(M),
    new Float64Array(M),
  ];
  let constraintIdx = 0;
  const scratch = new Float64Array(M);
  const emit = (vals: Float64Array): void => {
    if (constraintIdx >= QUOTIENT_CONSTRAINTS) throw new Error("too many constraints");
    const pw = alphaPows[constraintIdx]!;
    for (let l = 0; l < 4; l += 1) {
      const pl = pw[l]!;
      if (pl === 0) continue;
      const al = acc[l]!;
      for (let i = 0; i < M; i += 1) al[i] = fadd(al[i]!, fmul(vals[i]!, pl));
    }
    constraintIdx += 1;
  };

  // Helper column access at point i.
  const get = (col: number, i: number): number => L[col]![i]!;
  const getShift = (col: number, offset: number, i: number): number =>
    L[col]![idx(offset)[i]!]!;

  // Pre-compute linear carry arrays (used in C4/C5/C7/C6).
  const cElo = new Float64Array(M);
  const cEhi = new Float64Array(M);
  const cAlo = new Float64Array(M);
  const cAhi = new Float64Array(M);
  const cWlo = new Float64Array(M);
  const cWhi = new Float64Array(M);
  for (let i = 0; i < M; i += 1) {
    cElo[i] = fadd(fadd(get(COL.CELO, i), m2(get(COL.CELO + 1, i))), m4(get(COL.CELO + 2, i)));
    cEhi[i] = fadd(fadd(get(COL.CEHI, i), m2(get(COL.CEHI + 1, i))), m4(get(COL.CEHI + 2, i)));
    cAlo[i] = fadd(get(COL.CALO, i), m2(get(COL.CALO + 1, i)));
    cAhi[i] = fadd(get(COL.CAHI, i), m2(get(COL.CAHI + 1, i)));
    cWlo[i] = fadd(get(COL.CWLO, i), m2(get(COL.CWLO + 1, i)));
    cWhi[i] = fadd(get(COL.CWHI, i), m2(get(COL.CWHI + 1, i)));
  }

  const one = 1;

  // C1: booleanity of 96 bits + 14 carry columns (110).
  const bitCols = [
    ...Array.from({ length: 96 }, (_, i) => i),
    ...Array.from({ length: 14 }, (_, i) => COL.CELO + i),
  ];
  for (const col of bitCols) {
    for (let i = 0; i < M; i += 1) {
      const v = get(col, i);
      scratch[i] = fmul(sel.nonRandom![i]!, fsub(v, fmul(v, v)));
    }
    emit(scratch);
  }

  // C2: limb recomposition (6): order A lo, A hi, E lo, E hi, W lo, W hi.
  const limbSpecs: [number, number, number][] = [
    [COL.A_BITS, COL.ALO, 0],
    [COL.A_BITS + 16, COL.AHI, 0],
    [COL.E_BITS, COL.ELO, 0],
    [COL.E_BITS + 16, COL.EHI, 0],
    [COL.W_BITS, COL.WLO, 0],
    [COL.W_BITS + 16, COL.WHI, 0],
  ];
  for (const [bitBase, limbCol] of limbSpecs) {
    for (let i = 0; i < M; i += 1) {
      let sum = 0;
      for (let j = 0; j < 16; j += 1) sum = fadd(sum, weightMul(WEIGHTS[j]!, get(bitBase + j, i)));
      scratch[i] = fmul(sel.nonRandom![i]!, fsub(get(limbCol, i), sum));
    }
    emit(scratch);
  }

  // C3: IV rows (4): Alo, Ahi, Elo, Ehi.
  const ivSpec: [number, string][] = [
    [COL.ALO, "ivAlo"],
    [COL.AHI, "ivAhi"],
    [COL.ELO, "ivElo"],
    [COL.EHI, "ivEhi"],
  ];
  for (const [col, key] of ivSpec) {
    for (let i = 0; i < M; i += 1) {
      scratch[i] = fsub(fmul(sel.iv![i]!, get(col, i)), consts[key]![i]!);
    }
    emit(scratch);
  }

  // C4: rounds E (4): block1 lo, hi, block2 lo, hi.
  const emitRoundE = (block: 1 | 2, hi: boolean): void => {
    const s = block === 1 ? sel.round1! : sel.round2!;
    const kTable = block === 1 ? (hi ? consts.k1Hi! : consts.k1Lo!) : hi ? consts.k2Hi! : consts.k2Lo!;
    const k = hi ? COL.EHI : COL.ELO;
    const a4 = hi ? COL.AHI : COL.ALO;
    const e4 = hi ? COL.EHI : COL.ELO;
    const w = hi ? COL.WHI : COL.WLO;
    const cE = hi ? cEhi : cElo;
    const s1 = hi ? F.s1Hi : F.s1Lo;
    const ch = hi ? F.chHi : F.chLo;
    for (let i = 0; i < M; i += 1) {
      let expr = fadd(get(k, i), fmul(Q16, cE[i]!));
      expr = fsub(expr, getShift(a4, -4, i));
      expr = fsub(expr, getShift(e4, -4, i));
      expr = fsub(expr, s1[i]!);
      expr = fsub(expr, ch[i]!);
      if (block === 1) expr = fsub(expr, get(w, i));
      if (hi) expr = fsub(expr, cElo[i]!);
      scratch[i] = fsub(fmul(s[i]!, expr), kTable[i]!);
    }
    emit(scratch);
  };
  emitRoundE(1, false);
  emitRoundE(1, true);
  emitRoundE(2, false);
  emitRoundE(2, true);

  // C5: rounds A (4): block1 lo, hi, block2 lo, hi.
  const emitRoundA = (block: 1 | 2, hi: boolean): void => {
    const s = block === 1 ? sel.round1! : sel.round2!;
    const a = hi ? COL.AHI : COL.ALO;
    const e = hi ? COL.EHI : COL.ELO;
    const cA = hi ? cAhi : cAlo;
    const s0 = hi ? F.s0Hi : F.s0Lo;
    const maj = hi ? F.majHi : F.majLo;
    const cAloSigned = (i: number): number => fsub(cAlo[i]!, 1);
    for (let i = 0; i < M; i += 1) {
      const ca = fsub(cA[i]!, 1);
      let expr = fadd(get(a, i), getShift(a, -4, i));
      expr = fadd(expr, fmul(Q16, ca));
      expr = fsub(expr, get(e, i));
      expr = fsub(expr, s0[i]!);
      expr = fsub(expr, maj[i]!);
      if (hi) expr = fsub(expr, cAloSigned(i));
      scratch[i] = fsub(fmul(s[i]!, expr), 0);
    }
    emit(scratch);
  };
  emitRoundA(1, false);
  emitRoundA(1, true);
  emitRoundA(2, false);
  emitRoundA(2, true);

  // C6: feed-forward (4): Alo, Ahi, Elo, Ehi.
  const emitFF = (hi: boolean, col: number, carryCol: number, lowCarryCol: number): void => {
    const s = sel.ff!;
    for (let i = 0; i < M; i += 1) {
      const x = get(col, i);
      const carry = get(carryCol, i);
      const left = fadd(x, fmul(Q16, carry));
      let right = fadd(getShift(col, -4, i), getShift(col, -68, i));
      if (hi) right = fadd(right, get(lowCarryCol, i));
      scratch[i] = fmul(s[i]!, fsub(left, right));
    }
    emit(scratch);
  };
  emitFF(false, COL.ALO, COL.CALO, COL.CALO);
  emitFF(true, COL.AHI, COL.CAHI, COL.CALO);
  emitFF(false, COL.ELO, COL.CELO, COL.CELO);
  emitFF(true, COL.EHI, COL.CEHI, COL.CELO);

  // C7: message schedule (2): lo, hi.
  {
    const s = sel.sched!;
    for (let i = 0; i < M; i += 1) {
      let expr = fadd(get(COL.WLO, i), fmul(Q16, cWlo[i]!));
      expr = fsub(expr, F.sig1Lo[i]!);
      expr = fsub(expr, getShift(COL.WLO, -7, i));
      expr = fsub(expr, F.sig0Lo[i]!);
      expr = fsub(expr, getShift(COL.WLO, -16, i));
      scratch[i] = fmul(s[i]!, expr);
    }
    emit(scratch);
    for (let i = 0; i < M; i += 1) {
      let expr = fadd(get(COL.WHI, i), fmul(Q16, cWhi[i]!));
      expr = fsub(expr, F.sig1Hi[i]!);
      expr = fsub(expr, getShift(COL.WHI, -7, i));
      expr = fsub(expr, F.sig0Hi[i]!);
      expr = fsub(expr, getShift(COL.WHI, -16, i));
      expr = fsub(expr, cWlo[i]!);
      scratch[i] = fmul(s[i]!, expr);
    }
    emit(scratch);
  }

  // C8: flags constant over u=4..19 (4) + flags at u=4 table (3).
  for (let c = COL.CWLO; c <= COL.CWHI + 1; c += 1) {
    for (let i = 0; i < M; i += 1) {
      scratch[i] = fmul(sel.flagConst![i]!, fsub(get(c, i), getShift(c, -1, i)));
    }
    emit(scratch);
  }
  for (const [col, key] of [
    [COL.CWLO + 1, "expFree"],
    [COL.CWHI, "expAmt"],
    [COL.CWHI + 1, "expNf"],
  ] as [number, string][]) {
    for (let i = 0; i < M; i += 1) {
      scratch[i] = fsub(fmul(sel.u4![i]!, get(col, i)), consts[key]![i]!);
    }
    emit(scratch);
  }

  // C9: wiring (5): lo1, hi1, lo2, hi2, u4 amt-b.
  {
    const emitWire = (s: Float64Array, firstHalf: boolean, lo: boolean): void => {
      const wcol = lo ? COL.WLO : COL.WHI;
      const dcol = lo ? COL.DLO : COL.DHI;
      for (let i = 0; i < M; i += 1) {
        const b = get(COL.CWLO, i);
        const ff = get(COL.CWLO + 1, i);
        let f: number;
        if (firstHalf) f = fmul(fsub(one, ff), fsub(one, b));
        else f = fmul(fsub(one, ff), b);
        scratch[i] = fmul(s[i]!, fmul(f, fsub(get(wcol, i), get(dcol, i))));
      }
      emit(scratch);
    };
    emitWire(sel.u4_11!, true, true);
    emitWire(sel.u4_11!, true, false);
    emitWire(sel.u12_19!, false, true);
    emitWire(sel.u12_19!, false, false);
    for (let i = 0; i < M; i += 1) {
      const b = get(COL.CWLO, i);
      const ff = get(COL.CWLO + 1, i);
      const fa = get(COL.CWHI, i);
      scratch[i] = fmul(sel.u4![i]!, fmul(fa, fmul(fsub(one, ff), b)));
    }
    emit(scratch);
  }

  // C10: amount encoding zeros (2), top bits (4), tags (2).
  for (const col of [COL.WLO, COL.WHI]) {
    for (let i = 0; i < M; i += 1) {
      scratch[i] = fmul(sel.u14_18![i]!, fmul(get(COL.CWHI, i), get(col, i)));
    }
    emit(scratch);
  }
  for (let k = 28; k < 32; k += 1) {
    const bitCol = COL.W_BITS + k;
    const off = idx(-2);
    for (let i = 0; i < M; i += 1) {
      const fa = get(COL.CWHI, i);
      const bit = L[bitCol]![off[i]!]!;
      scratch[i] = fmul(sel.u14_15![i]!, fmul(fa, bit));
    }
    emit(scratch);
  }
  for (const [col, key] of [
    [COL.WLO, "tagLo"],
    [COL.WHI, "tagHi"],
  ] as [number, string][]) {
    for (let i = 0; i < M; i += 1) {
      scratch[i] = fsub(fmul(sel.tag![i]!, get(col, i)), consts[key]![i]!);
    }
    emit(scratch);
  }

  // C11: J21 and J0 share first 15 words (2): lo, hi.
  for (const col of [COL.WLO, COL.WHI]) {
    for (let i = 0; i < M; i += 1) {
      const fn = get(COL.CWHI + 1, i);
      const diff = fsub(get(col, i), getShift(col, 512, i));
      scratch[i] = fmul(sel.u4_18![i]!, fmul(fn, diff));
    }
    emit(scratch);
  }

  // C12: amount split (2): row u13 then u12.
  {
    const wordAt = (i: number, offset: number): number =>
      fadd(getShift(COL.WLO, offset, i), fmul(Q16, getShift(COL.WHI, offset, i)));
    const bAt = (i: number, offset: number): number => getShift(COL.CWLO, offset, i);
    const w0 = Number(pub.withdraw & ((1n << 28n) - 1n));
    const w1 = Number(pub.withdraw >> 28n);
    for (let i = 0; i < M; i += 1) {
      const expr = fsub(
        fadd(wordAt(i, 512), fmul(Q28, fadd(bAt(i, 0), bAt(i, 144)))),
        fadd(fadd(wordAt(i, 0), wordAt(i, 144)), w0),
      );
      scratch[i] = fmul(sel.amt13![i]!, expr);
    }
    emit(scratch);
    for (let i = 0; i < M; i += 1) {
      const rhs = fadd(
        fadd(fadd(wordAt(i, 0), wordAt(i, 144)), w1),
        fadd(bAt(i, 0), bAt(i, 144)),
      );
      const expr = fsub(wordAt(i, 512), rhs);
      scratch[i] = fmul(sel.amt12![i]!, expr);
    }
    emit(scratch);
  }

  // C13: ring D load (16) + hold (2).
  const srcKind = ["E", "E", "A", "A", "A", "A", "E", "E"] as const;
  const srcOff = [-1, -3, -1, -3, -5, -7, -5, -7] as const;
  for (let k = 0; k < 8; k += 1) {
    const isE = srcKind[k] === "E";
    const off = srcOff[k]!;
    const s = loadSel[k]!;
    for (const [dcol, scol] of [
      [COL.DLO, isE ? COL.ELO : COL.ALO],
      [COL.DHI, isE ? COL.EHI : COL.AHI],
    ] as [number, number][]) {
      for (let i = 0; i < M; i += 1) {
        scratch[i] = fmul(s[i]!, fsub(get(dcol, i), getShift(scol, off, i)));
      }
      emit(scratch);
    }
  }
  {
    const s = sel.hold!;
    for (const col of [COL.DLO, COL.DHI]) {
      for (let i = 0; i < M; i += 1) {
        scratch[i] = fmul(s[i]!, fsub(get(col, i), getShift(col, -8, i)));
      }
      emit(scratch);
    }
  }

  // C14: public digest rows (4): Alo, Ahi, Elo, Ehi.
  for (const [col, key] of [
    [COL.ALO, "digAlo"],
    [COL.AHI, "digAhi"],
    [COL.ELO, "digElo"],
    [COL.EHI, "digEhi"],
  ] as [number, string][]) {
    for (let i = 0; i < M; i += 1) {
      scratch[i] = fsub(fmul(sel.digest![i]!, get(col, i)), digLde[key]![i]!);
    }
    emit(scratch);
  }

  if (constraintIdx !== QUOTIENT_CONSTRAINTS) {
    throw new Error(`constraint count: emitted ${constraintIdx}, expected ${QUOTIENT_CONSTRAINTS}`);
  }
  if (opts.rawC) {
    return {
      M,
      alpha,
      coeffs: acc,
      kMin: 0,
      nonzeroRange: null,
      outsideSupportCount: 0,
      constraintCount: constraintIdx,
    };
  }

  // Z_T(d_i) = d_i^{T/2} + d_i^{-T/2} = 2 Re(d_i^{T/2}).
  const g2M = generatorCm(2 * M);
  const z0 = (() => {
    // (g_{2M})^{T/2}
    let acc0 = 1;
    let acc1 = 0;
    let base0 = g2M[0];
    let base1 = g2M[1];
    let e = T / 2;
    while (e > 0) {
      if (e & 1) {
        const nr = fsub(fmul(acc0, base0), fmul(acc1, base1));
        const ni = fadd(fmul(acc0, base1), fmul(acc1, base0));
        acc0 = nr;
        acc1 = ni;
      }
      const sr = fsub(fmul(base0, base0), fmul(base1, base1));
      const si = fadd(fmul(base0, base1), fmul(base1, base0));
      base0 = sr;
      base1 = si;
      e >>= 1;
    }
    return [acc0, acc1] as Cm;
  })();
  const zStep = (() => {
    const r = fsub(fmul(z0[0], z0[0]), fmul(z0[1], z0[1]));
    const i = fadd(fmul(z0[0], z0[1]), fmul(z0[1], z0[0]));
    return [r, i] as Cm;
  })();
  let zRe = z0[0];
  let zIm = z0[1];
  const qVals: Float64Array[] = [
    new Float64Array(M),
    new Float64Array(M),
    new Float64Array(M),
    new Float64Array(M),
  ];
  for (let i = 0; i < M; i += 1) {
    const zT = fadd(zRe, zRe); // 2*Re(z_i^{T/2})
    if (zT === 0) throw new Error(`Z_T zero on evaluation point ${i}`);
    const zin = finv(zT);
    for (let l = 0; l < 4; l += 1) qVals[l]![i] = fmul(acc[l]![i]!, zin);
    const nr = fsub(fmul(zRe, zStep[0]), fmul(zIm, zStep[1]));
    const ni = fadd(fmul(zRe, zStep[1]), fmul(zIm, zStep[0]));
    zRe = nr;
    zIm = ni;
  }

  // Recover Q Laurent coefficients over k in [-M/2, M/2-1].
  // Q = A + B*u with A,B in CM31(ζ); convert power-basis limbs to (A,B),
  // DFT each CM31 component in CM31, then multiply by e0^{-k} and convert back.
  const halfM = M / 2;
  const omega = generatorCm(M);
  const e0 = generatorCm(2 * M);
  const maxAbs = halfM; // exponents range [-halfM, halfM-1]
  const pRe = new Float64Array(maxAbs + 1);
  const pIm = new Float64Array(maxAbs + 1);
  pRe[0] = 1;
  for (let j = 1; j <= maxAbs; j += 1) {
    pRe[j] = fsub(fmul(pRe[j - 1]!, e0[0]), fmul(pIm[j - 1]!, e0[1]));
    pIm[j] = fadd(fmul(pRe[j - 1]!, e0[1]), fmul(pIm[j - 1]!, e0[0]));
  }
  const coeffs: Float64Array[] = [
    new Float64Array(M),
    new Float64Array(M),
    new Float64Array(M),
    new Float64Array(M),
  ];
  // A = (p0 + 2 p2) + i p2, B = (p1 + 2 p3) + i p3.
  const aRe = new Float64Array(M);
  const aIm = new Float64Array(M);
  const bRe = new Float64Array(M);
  const bIm = new Float64Array(M);
  for (let i = 0; i < M; i += 1) {
    const p0 = qVals[0]![i]!;
    const p1 = qVals[1]![i]!;
    const p2 = qVals[2]![i]!;
    const p3 = qVals[3]![i]!;
    aRe[i] = fadd(p0, fadd(p2, p2));
    aIm[i] = p2;
    bRe[i] = fadd(p1, fadd(p3, p3));
    bIm[i] = p3;
  }
  cmNtt(aRe, aIm, omega, true);
  cmNtt(bRe, bIm, omega, true);
  for (let k = -halfM; k < halfM; k += 1) {
    const m = k < 0 ? k + M : k;
    let fRe: number;
    let fIm: number;
    if (k >= 0) {
      fRe = pRe[k]!;
      fIm = fneg(pIm[k]!);
    } else {
      fRe = pRe[-k]!;
      fIm = pIm[-k]!;
    }
    // A_k * e0^{-k}, B_k * e0^{-k} (CM31 mul)
    const a0 = fsub(fmul(aRe[m]!, fRe), fmul(aIm[m]!, fIm));
    const a1 = fadd(fmul(aRe[m]!, fIm), fmul(aIm[m]!, fRe));
    const b0 = fsub(fmul(bRe[m]!, fRe), fmul(bIm[m]!, fIm));
    const b1 = fadd(fmul(bRe[m]!, fIm), fmul(bIm[m]!, fRe));
    const idxOut = k + halfM;
    // p2 = Ai, p0 = Ar - 2 Ai, p3 = Bi, p1 = Br - 2 Bi.
    coeffs[2]![idxOut] = a1;
    coeffs[0]![idxOut] = fsub(a0, fadd(a1, a1));
    coeffs[3]![idxOut] = b1;
    coeffs[1]![idxOut] = fsub(b0, fadd(b1, b1));
  }
  // Find support and count outside [-3T/2, 3T/2].
  let minK = Infinity;
  let maxK = -Infinity;
  let outside = 0;
  for (let idxOut = 0; idxOut < M; idxOut += 1) {
    const k = idxOut - halfM;
    let nz = false;
    for (let l = 0; l < 4; l += 1) if (coeffs[l]![idxOut] !== 0) nz = true;
    if (!nz) continue;
    if (k < minK) minK = k;
    if (k > maxK) maxK = k;
    if (k < -(3 * T) / 2 || k > (3 * T) / 2) outside += 1;
  }
  return {
    M,
    alpha,
    coeffs,
    kMin: -halfM,
    nonzeroRange: Number.isFinite(minK) ? [minK, maxK] : null,
    outsideSupportCount: outside,
    constraintCount: constraintIdx,
  };
}


/**
 * Split Q into the four chunks of R = zeta^{3T/2} Q:
 * R = sum_{i<4} zeta^{i*3T/4} q_i. Chunks 0..2 have 3T/4 coefficients
 * (degrees 0..3T/4-1); chunk 3 has 3T/4+1 coefficients (degree <= 3T/4).
 * Returned as chunks[i][limb][j] in K power-basis limbs.
 */
export function splitQuotientChunks(q: QuotientResult): Float64Array[][] {
  const chunkLen = (3 * T) / 4;
  const out: Float64Array[][] = [];
  for (let i = 0; i < 4; i += 1) {
    const len = i === 3 ? chunkLen + 1 : chunkLen;
    out.push([
      new Float64Array(len),
      new Float64Array(len),
      new Float64Array(len),
      new Float64Array(len),
    ]);
  }
  const halfM = q.M / 2;
  const shift = (3 * T) / 2;
  for (let idx = 0; idx < q.M; idx += 1) {
    const k = idx - halfM;
    let any = false;
    for (let l = 0; l < 4; l += 1) if (q.coeffs[l]![idx] !== 0) any = true;
    if (!any) continue;
    if (k < -shift || k > shift) {
      throw new Error(`splitQuotientChunks: coefficient outside [-3T/2,3T/2] at k=${k}`);
    }
    const e = k + shift; // 0..3T
    let ci: number;
    let j: number;
    if (e >= 3 * T) {
      ci = 3;
      j = chunkLen;
    } else {
      ci = Math.floor(e / chunkLen);
      j = e - ci * chunkLen;
    }
    for (let l = 0; l < 4; l += 1) out[ci]![l]![j] = q.coeffs[l]![idx]!;
  }
  return out;
}
