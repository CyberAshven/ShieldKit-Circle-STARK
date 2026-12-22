/**
 * Silent-spend point sampling, AIR constraint evaluation in K, and DEEP combination.
 * Mirrors the canonical 180-constraint order of src/silent/quotient.ts.
 */
import {
  cmMul,
  cmNtt,
  cmPowNum,
  evalLaurentColumnK,
  fadd,
  fsub,
  fmul,
  fneg,
  F_P,
  generatorCm,
  k4Add,
  k4Eq,
  k4Inv,
  k4Mul,
  k4MulCm,
  k4Neg,
  k4Pow,
  k4Scale,
  k4Sub,
  k4ToAb,
  K4_ONE,
  K4_ZERO,
  kPowers,
  type Cm,
  type K4,
  type LaurentColumn,
  laurentFromTrace,
  ldeKLaurent,
  ldeColumn,
} from "./fastfield.ts";
import { kEl, kInv, kMul, type KEl } from "./field.ts";
import {
  COL,
  JOBS,
  K256,
  K2,
  SILENT_T,
  TAG_AD,
  TAG_CM,
  TAG_NF,
  jobBase,
  silentRingLayout,
  type SilentPublic,
  type SilentTrace,
} from "./sha-trace.ts";
import { buildSilentRawTables } from "./quotient.ts";
import { readU32BE } from "../pool/bytes.ts";

const T = SILENT_T;
const Q16 = 65536;
const Q28 = 268435456;
const WEIGHTS = Array.from({ length: 16 }, (_, j) => 1 << j);

export const SILENT_SAMPLE_OFFSETS = [0, -1, -2, -3, -4, -5, -7, -8, -15, -16, -68, 144, 512] as const;
/** Number of (column, offset) claims after committing fixed tables as columns 118..160. */
export const SILENT_CLAIM_COUNT = 468;
export type SilentOffset = (typeof SILENT_SAMPLE_OFFSETS)[number];

function kxor3(a: K4, b: K4, c: K4): K4 {
  const ab = k4Mul(a, b);
  const ac = k4Mul(a, c);
  const bc = k4Mul(b, c);
  const abc = k4Mul(ab, c);
  const sum = k4Add(k4Add(a, b), c);
  const pair = k4Add(k4Add(ab, ac), bc);
  const twicePair = k4Add(pair, pair);
  const fourAbc = k4Add(k4Add(abc, abc), k4Add(abc, abc));
  return k4Sub(k4Add(sum, fourAbc), twicePair);
}

function kch(e: K4, f: K4, g: K4): K4 {
  return k4Add(k4Mul(e, f), k4Sub(g, k4Mul(e, g)));
}

function kmaj(a: K4, b: K4, c: K4): K4 {
  const ab = k4Mul(a, b);
  const ac = k4Mul(a, c);
  const bc = k4Mul(b, c);
  const abc = k4Mul(ab, c);
  const tri = k4Add(k4Add(ab, ac), bc);
  return k4Sub(tri, k4Add(abc, abc));
}

function wscale(w: number, v: K4): K4 {
  return w === 1 ? v : k4Scale(v, w);
}

export type ConstraintTableContext = {
  alphaPows: K4[];
  pub: SilentPublic;
};

const ZERO_PUB: SilentPublic = {
  root: new Uint8Array(32),
  nf: new Uint8Array(32),
  cm1: new Uint8Array(32),
  cm2: new Uint8Array(32),
  withdraw: 0n,
};
const RAW_SHAPE = buildSilentRawTables(ZERO_PUB);
export const SILENT_SEL_KEYS = Object.keys(RAW_SHAPE.selTables);
export const SILENT_CONST_KEYS = Object.keys(RAW_SHAPE.constTables);
export const SILENT_LOAD_COUNT = RAW_SHAPE.loadTables.length;
export const SILENT_FIXED_BASE = 118;
export const SILENT_SEL_BASE = SILENT_FIXED_BASE;
export const SILENT_CONST_BASE = SILENT_SEL_BASE + SILENT_SEL_KEYS.length;
export const SILENT_LOAD_BASE = SILENT_CONST_BASE + SILENT_CONST_KEYS.length;
export const SILENT_FIXED_COUNT = SILENT_SEL_KEYS.length + SILENT_CONST_KEYS.length + SILENT_LOAD_COUNT;
export const SILENT_TRACE_COMMIT_COLUMNS = 118;
export const SILENT_ALL_COLUMNS = SILENT_FIXED_BASE + SILENT_FIXED_COUNT;
const SEL_COL: Record<string, number> = Object.fromEntries(SILENT_SEL_KEYS.map((k, i) => [k, SILENT_SEL_BASE + i]));
const CONST_COL: Record<string, number> = Object.fromEntries(SILENT_CONST_KEYS.map((k, i) => [k, SILENT_CONST_BASE + i]));
if (SILENT_FIXED_COUNT !== 55 || SILENT_ALL_COLUMNS !== 173) {
  throw new Error(`fixed table count mismatch: ${SILENT_FIXED_COUNT}, ${SILENT_ALL_COLUMNS}`);
}

/** Raw M31 fixed tables in commit-1 column order (selectors, constants, load selectors). */
export function silentFixedTableColumns(pub: SilentPublic): number[][] {
  const raw = buildSilentRawTables(pub);
  const out: number[][] = [];
  for (const k of SILENT_SEL_KEYS) out.push(raw.selTables[k]!);
  for (const k of SILENT_CONST_KEYS) out.push(raw.constTables[k]!);
  for (const t of raw.loadTables) out.push(t);
  return out;
}

/** Laurent columns of the fixed tables in commit-1 column order. */
export function silentFixedTableLaurent(pub: SilentPublic): LaurentColumn[] {
  return silentFixedTableColumns(pub).map((t) => tableToLaurent(t));
}

/** Convert a raw M31 table into its LaurentColumn. */
export function tableToLaurent(table: ArrayLike<number>): LaurentColumn {
  const vals = new Float64Array(T);
  for (let r = 0; r < T; r += 1) vals[r] = table[r]!;
  return laurentFromTrace(vals);
}


/** Evaluate the fixed tables (selectors, constants, load selectors) in commit-1 order at z. */
export function silentFixedTableValuesAtZ(z: K4, pub: SilentPublic): K4[] {
  const tables = silentFixedTableColumns(pub);
  const powers = kPowers(z, T / 2);
  return tables.map((t) => evalLaurentColumnK(tableToLaurent(t), powers));
}

export function silentAlphaPowers(alpha: KEl, count: number): K4[] {
  const out: K4[] = [];
  let ap: KEl = kEl(1n, 0n, 0n, 0n);
  for (let k = 0; k < count; k += 1) {
    out.push([Number(ap[0]), Number(ap[1]), Number(ap[2]), Number(ap[3])]);
    ap = kMul(ap, alpha);
  }
  return out;
}

export function k4ToKEl(a: K4): KEl {
  return [BigInt(a[0]), BigInt(a[1]), BigInt(a[2]), BigInt(a[3])];
}
export function kElToK4(a: KEl): K4 {
  return [Number(a[0]), Number(a[1]), Number(a[2]), Number(a[3])];
}

/**
 * Evaluate the combined constraint C(z) = sum_k alpha^k C_k(z) in K from a
 * claim lookup. Records every (column, offset) pair accessed.
 */
export function evaluateConstraintsAtPoint(
  claim: (col: number, offset: number) => K4,
  ctx: ConstraintTableContext,
): { value: K4; used: Set<string> } {
  const used = new Set<string>();
  const cache = new Map<string, K4>();
  const get = (col: number, offset: number): K4 => {
    const key = `${offset}:${col}`;
    used.add(key);
    let v = cache.get(key);
    if (v === undefined) {
      v = claim(col, offset);
      cache.set(key, v);
    }
    return v;
  };
  const g = (col: number, offset = 0): K4 => get(col, offset);
  const alphaPows = ctx.alphaPows;
  const pub = ctx.pub;
  let acc = K4_ZERO;
  let idx = 0;
  const emit = (v: K4): void => {
    if (idx >= alphaPows.length) throw new Error("too many point constraints");
    acc = k4Add(acc, k4Mul(v, alphaPows[idx]!));
    idx += 1;
  };
  const ONE: K4 = K4_ONE;
  const two = (v: K4): K4 => k4Add(v, v);
  const four = (v: K4): K4 => two(two(v));

  // Linear carry combinations at offset 0.
  const cElo = k4Add(k4Add(g(COL.CELO), two(g(COL.CELO + 1))), four(g(COL.CELO + 2)));
  const cEhi = k4Add(k4Add(g(COL.CEHI), two(g(COL.CEHI + 1))), four(g(COL.CEHI + 2)));
  const cAlo = k4Add(g(COL.CALO), two(g(COL.CALO + 1)));
  const cAhi = k4Add(g(COL.CAHI), two(g(COL.CAHI + 1)));
  const cWlo = k4Add(g(COL.CWLO), two(g(COL.CWLO + 1)));
  const cWhi = k4Add(g(COL.CWHI), two(g(COL.CWHI + 1)));

  // Formula limbs.
  const xor3Limb = (
    bitBase: number,
    offsets: [number, number, number],
    indexFn: (k: number) => [number, number, number],
    hi: boolean,
  ): K4 => {
    let out = K4_ZERO;
    const start = hi ? 16 : 0;
    for (let j = 0; j < 16; j += 1) {
      const k = start + j;
      const [ia, ib, ic] = indexFn(k);
      const bit = (off: number, ibit: number): K4 =>
        ibit < 0 || ibit >= 32 ? K4_ZERO : g(bitBase + ibit, off);
      const v = kxor3(bit(offsets[0], ia), bit(offsets[1], ib), bit(offsets[2], ic));
      out = k4Add(out, wscale(WEIGHTS[j]!, v));
    }
    return out;
  };
  const s1Lo = xor3Limb(COL.E_BITS, [-1, -1, -1], (k) => [(k + 6) % 32, (k + 11) % 32, (k + 25) % 32], false);
  const s1Hi = xor3Limb(COL.E_BITS, [-1, -1, -1], (k) => [(k + 6) % 32, (k + 11) % 32, (k + 25) % 32], true);
  const s0Lo = xor3Limb(COL.A_BITS, [-1, -1, -1], (k) => [(k + 2) % 32, (k + 13) % 32, (k + 22) % 32], false);
  const s0Hi = xor3Limb(COL.A_BITS, [-1, -1, -1], (k) => [(k + 2) % 32, (k + 13) % 32, (k + 22) % 32], true);
  const sig1Lo = xor3Limb(
    COL.W_BITS,
    [-2, -2, -2],
    (k) => [(k + 17) % 32, (k + 19) % 32, k + 10 < 32 ? k + 10 : -1],
    false,
  );
  const sig1Hi = xor3Limb(
    COL.W_BITS,
    [-2, -2, -2],
    (k) => [(k + 17) % 32, (k + 19) % 32, k + 10 < 32 ? k + 10 : -1],
    true,
  );
  const sig0Lo = xor3Limb(
    COL.W_BITS,
    [-15, -15, -15],
    (k) => [(k + 7) % 32, (k + 18) % 32, k + 3 < 32 ? k + 3 : -1],
    false,
  );
  const sig0Hi = xor3Limb(
    COL.W_BITS,
    [-15, -15, -15],
    (k) => [(k + 7) % 32, (k + 18) % 32, k + 3 < 32 ? k + 3 : -1],
    true,
  );
  const fnLimb = (
    bitBase: number,
    offsets: [number, number, number],
    fn: (a: K4, b: K4, c: K4) => K4,
    hi: boolean,
  ): K4 => {
    let out = K4_ZERO;
    const start = hi ? 16 : 0;
    for (let j = 0; j < 16; j += 1) {
      const k = start + j;
      const a = g(bitBase + k, offsets[0]);
      const b = g(bitBase + k, offsets[1]);
      const c = g(bitBase + k, offsets[2]);
      out = k4Add(out, wscale(WEIGHTS[j]!, fn(a, b, c)));
    }
    return out;
  };
  const chLo = fnLimb(COL.E_BITS, [-1, -2, -3], kch, false);
  const chHi = fnLimb(COL.E_BITS, [-1, -2, -3], kch, true);
  const majLo = fnLimb(COL.A_BITS, [-1, -2, -3], kmaj, false);
  const majHi = fnLimb(COL.A_BITS, [-1, -2, -3], kmaj, true);

  // C1 booleanity (110).
  const bitCols = [
    ...Array.from({ length: 96 }, (_, i) => i),
    ...Array.from({ length: 14 }, (_, i) => COL.CELO + i),
  ];
  for (const col of bitCols) {
    const v = g(col);
    emit(k4Mul(g(SEL_COL.nonRandom!), k4Sub(v, k4Mul(v, v))));
  }

  // C2 recomposition (6).
  const limbSpecs: [number, number][] = [
    [COL.A_BITS, COL.ALO],
    [COL.A_BITS + 16, COL.AHI],
    [COL.E_BITS, COL.ELO],
    [COL.E_BITS + 16, COL.EHI],
    [COL.W_BITS, COL.WLO],
    [COL.W_BITS + 16, COL.WHI],
  ];
  for (const [bitBase, limbCol] of limbSpecs) {
    let sum = K4_ZERO;
    for (let j = 0; j < 16; j += 1) sum = k4Add(sum, wscale(WEIGHTS[j]!, g(bitBase + j)));
    emit(k4Mul(g(SEL_COL.nonRandom!), k4Sub(g(limbCol), sum)));
  }

  // C3 IV (4).
  const ivSpec: [number, string][] = [
    [COL.ALO, "ivAlo"],
    [COL.AHI, "ivAhi"],
    [COL.ELO, "ivElo"],
    [COL.EHI, "ivEhi"],
  ];
  for (const [col, key] of ivSpec) emit(k4Sub(k4Mul(g(SEL_COL.iv!), g(col)), g(CONST_COL[key]!)));

  // C4 rounds E (4).
  const emitRoundE = (block: 1 | 2, hi: boolean): void => {
    const sel = block === 1 ? g(SEL_COL.round1!) : g(SEL_COL.round2!);
    const kTable = block === 1 ? (hi ? g(CONST_COL.k1Hi!) : g(CONST_COL.k1Lo!)) : hi ? g(CONST_COL.k2Hi!) : g(CONST_COL.k2Lo!);
    const eCol = hi ? COL.EHI : COL.ELO;
    const a4 = hi ? COL.AHI : COL.ALO;
    const e4 = hi ? COL.EHI : COL.ELO;
    const wCol = hi ? COL.WHI : COL.WLO;
    const cE = hi ? cEhi : cElo;
    const s1 = hi ? s1Hi : s1Lo;
    const ch = hi ? chHi : chLo;
    let expr = k4Add(g(eCol), k4Scale(cE, Q16));
    expr = k4Sub(expr, g(a4, -4));
    expr = k4Sub(expr, g(e4, -4));
    expr = k4Sub(expr, s1);
    expr = k4Sub(expr, ch);
    if (block === 1) expr = k4Sub(expr, g(wCol));
    if (hi) expr = k4Sub(expr, cElo);
    emit(k4Sub(k4Mul(sel, expr), kTable));
  };
  emitRoundE(1, false);
  emitRoundE(1, true);
  emitRoundE(2, false);
  emitRoundE(2, true);

  // C5 rounds A (4).
  const emitRoundA = (block: 1 | 2, hi: boolean): void => {
    const sel = block === 1 ? g(SEL_COL.round1!) : g(SEL_COL.round2!);
    const aCol = hi ? COL.AHI : COL.ALO;
    const eCol = hi ? COL.EHI : COL.ELO;
    const cA = hi ? cAhi : cAlo;
    const s0 = hi ? s0Hi : s0Lo;
    const maj = hi ? majHi : majLo;
    const ca = k4Sub(cA, ONE);
    let expr = k4Add(g(aCol), g(aCol, -4));
    expr = k4Add(expr, k4Scale(ca, Q16));
    expr = k4Sub(expr, g(eCol));
    expr = k4Sub(expr, s0);
    expr = k4Sub(expr, maj);
    if (hi) expr = k4Sub(expr, k4Sub(cAlo, ONE));
    emit(k4Mul(sel, expr));
  };
  emitRoundA(1, false);
  emitRoundA(1, true);
  emitRoundA(2, false);
  emitRoundA(2, true);

  // C6 feed-forward (4).
  const emitFF = (hi: boolean, col: number, carryCol: number, lowCarryCol: number): void => {
    const carry = g(carryCol);
    const left = k4Add(g(col), k4Scale(carry, Q16));
    let right = k4Add(g(col, -4), g(col, -68));
    if (hi) right = k4Add(right, g(lowCarryCol));
    emit(k4Mul(g(SEL_COL.ff!), k4Sub(left, right)));
  };
  emitFF(false, COL.ALO, COL.CALO, COL.CALO);
  emitFF(true, COL.AHI, COL.CAHI, COL.CALO);
  emitFF(false, COL.ELO, COL.CELO, COL.CELO);
  emitFF(true, COL.EHI, COL.CEHI, COL.CELO);

  // C7 message schedule (2).
  {
    let expr = k4Add(g(COL.WLO), k4Scale(cWlo, Q16));
    expr = k4Sub(expr, sig1Lo);
    expr = k4Sub(expr, g(COL.WLO, -7));
    expr = k4Sub(expr, sig0Lo);
    expr = k4Sub(expr, g(COL.WLO, -16));
    emit(k4Mul(g(SEL_COL.sched!), expr));
    let exprH = k4Add(g(COL.WHI), k4Scale(cWhi, Q16));
    exprH = k4Sub(exprH, sig1Hi);
    exprH = k4Sub(exprH, g(COL.WHI, -7));
    exprH = k4Sub(exprH, sig0Hi);
    exprH = k4Sub(exprH, g(COL.WHI, -16));
    exprH = k4Sub(exprH, cWlo);
    emit(k4Mul(g(SEL_COL.sched!), exprH));
  }

  // C8 flags constant (4) + flags at u=4 (3).
  for (let c = COL.CWLO; c <= COL.CWHI + 1; c += 1) {
    emit(k4Mul(g(SEL_COL.flagConst!), k4Sub(g(c), g(c, -1))));
  }
  for (const [col, key] of [
    [COL.CWLO + 1, "expFree"],
    [COL.CWHI, "expAmt"],
    [COL.CWHI + 1, "expNf"],
  ] as [number, string][]) {
    emit(k4Sub(k4Mul(g(SEL_COL.u4!), g(col)), g(CONST_COL[key]!)));
  }

  // C9 wiring (5).
  const emitWire = (sel: K4, firstHalf: boolean, lo: boolean): void => {
    const wcol = lo ? COL.WLO : COL.WHI;
    const dcol = lo ? COL.DLO : COL.DHI;
    const b = g(COL.CWLO);
    const ff = g(COL.CWLO + 1);
    const f = firstHalf ? k4Mul(k4Sub(ONE, ff), k4Sub(ONE, b)) : k4Mul(k4Sub(ONE, ff), b);
    emit(k4Mul(sel, k4Mul(f, k4Sub(g(wcol), g(dcol)))));
  };
  emitWire(g(SEL_COL.u4_11!), true, true);
  emitWire(g(SEL_COL.u4_11!), true, false);
  emitWire(g(SEL_COL.u12_19!), false, true);
  emitWire(g(SEL_COL.u12_19!), false, false);
  emit(
    k4Mul(
      g(SEL_COL.u4!),
      k4Mul(g(COL.CWHI), k4Mul(k4Sub(ONE, g(COL.CWLO + 1)), g(COL.CWLO))),
    ),
  );

  // C10 zeros (2), top bits (4), tags (2).
  for (const col of [COL.WLO, COL.WHI]) {
    emit(k4Mul(g(SEL_COL.u14_18!), k4Mul(g(COL.CWHI), g(col))));
  }
  for (let k = 28; k < 32; k += 1) {
    emit(k4Mul(g(SEL_COL.u14_15!), k4Mul(g(COL.CWHI), g(COL.W_BITS + k, -2))));
  }
  for (const [col, key] of [
    [COL.WLO, "tagLo"],
    [COL.WHI, "tagHi"],
  ] as [number, string][]) {
    emit(k4Sub(k4Mul(g(SEL_COL.tag!), g(col)), g(CONST_COL[key]!)));
  }

  // C11 J21/J0 shared words (2).
  for (const col of [COL.WLO, COL.WHI]) {
    emit(
      k4Mul(
        g(SEL_COL.u4_18!),
        k4Mul(g(COL.CWHI + 1), k4Sub(g(col), g(col, 512))),
      ),
    );
  }

  // C12 amount split (2): row u13 then u12.
  {
    const wordAt = (off: number): K4 => k4Add(g(COL.WLO, off), k4Scale(g(COL.WHI, off), Q16));
    const w0 = Number(pub.withdraw & ((1n << 28n) - 1n));
    const w1 = Number(pub.withdraw >> 28n);
    let expr = k4Sub(
      k4Add(wordAt(512), k4Scale(k4Add(g(COL.CWLO), g(COL.CWLO, 144)), Q28)),
      k4Add(k4Add(wordAt(0), wordAt(144)), k4Scale(ONE, w0)),
    );
    emit(k4Mul(g(SEL_COL.amt13!), expr));
    let rhs = k4Add(k4Add(k4Add(wordAt(0), wordAt(144)), k4Scale(ONE, w1)), k4Add(g(COL.CWLO), g(COL.CWLO, 144)));
    expr = k4Sub(wordAt(512), rhs);
    emit(k4Mul(g(SEL_COL.amt12!), expr));
  }

  // C13 ring load (16) + hold (2).
  const srcKind = ["E", "E", "A", "A", "A", "A", "E", "E"] as const;
  const srcOff = [-1, -3, -1, -3, -5, -7, -5, -7] as const;
  for (let k = 0; k < 8; k += 1) {
    const isE = srcKind[k] === "E";
    const off = srcOff[k]!;
    const sel = g(SILENT_LOAD_BASE + k);
    for (const [dcol, scol] of [
      [COL.DLO, isE ? COL.ELO : COL.ALO],
      [COL.DHI, isE ? COL.EHI : COL.AHI],
    ] as [number, number][]) {
      emit(k4Mul(sel, k4Sub(g(dcol), g(scol, off))));
    }
  }
  for (const col of [COL.DLO, COL.DHI]) {
    emit(k4Mul(g(SEL_COL.hold!), k4Sub(g(col), g(col, -8))));
  }

  // C14 digest rows (4): expected limbs from public digests times fixed row indicators.
  {
    const pubDigests = [pub.root, pub.nf, pub.cm1, pub.cm2];
    const digWords = pubDigests.map((bytes) => Array.from({ length: 8 }, (_, i) => readU32BE(bytes, i * 4)));
    const limbOf = (key: string, j: number, i: number): number => {
      const aw = digWords[j]![i]!;
      const ew = digWords[j]![i + 4]!;
      if (key === "digAlo") return aw & 0xffff;
      if (key === "digAhi") return (aw >>> 16) & 0xffff;
      if (key === "digElo") return ew & 0xffff;
      return (ew >>> 16) & 0xffff;
    };
    for (const [col, key] of [
      [COL.ALO, "digAlo"],
      [COL.AHI, "digAhi"],
      [COL.ELO, "digElo"],
      [COL.EHI, "digEhi"],
    ] as [number, string][]) {
      let expected = K4_ZERO;
      for (let j = 0; j < 4; j += 1) {
        for (let i = 0; i < 4; i += 1) {
          const c = limbOf(key, j, i);
          expected = k4Add(expected, k4Scale(g(SEL_COL[`digRow${j * 4 + i}`]!), c));
        }
      }
      emit(k4Sub(k4Mul(g(SEL_COL.digest!), g(col)), expected));
    }
  }

  if (idx !== 180) throw new Error(`point constraint count ${idx}`);
  return { value: acc, used };
}

/** Canonical sorted list of (column, offset) claims needed to evaluate C(z). */
export function silentClaimSpecs(): { column: number; offset: SilentOffset }[] {
  const dummyCtx: ConstraintTableContext = {
    alphaPows: Array.from({ length: 180 }, () => K4_ZERO),
    pub: {
      root: new Uint8Array(32),
      nf: new Uint8Array(32),
      cm1: new Uint8Array(32),
      cm2: new Uint8Array(32),
      withdraw: 0n,
    },
  };
  const { used } = evaluateConstraintsAtPoint(() => K4_ZERO, dummyCtx);
  const offsetIndex = new Map<number, number>(SILENT_SAMPLE_OFFSETS.map((o, i) => [o, i]));
  const specs: { column: number; offset: SilentOffset }[] = [];
  for (const key of used) {
    const [os, cs] = key.split(":");
    const offset = Number(os) as SilentOffset;
    const column = Number(cs);
    if (!offsetIndex.has(offset)) throw new Error(`claim offset ${offset} not in sample offsets`);
    specs.push({ column, offset });
  }
  specs.sort((a, b) => offsetIndex.get(a.offset)! - offsetIndex.get(b.offset)! || a.column - b.column);
  if (specs.length !== SILENT_CLAIM_COUNT) throw new Error(`claim count ${specs.length} != ${SILENT_CLAIM_COUNT}`);
  return specs;
}

/** Evaluate a trace column Laurent polynomial at a K point using powers. */
export function evalTraceColumnAt(col: LaurentColumn, powers: K4[]): K4 {
  return evalLaurentColumnK(col, powers);
}

/** Build Laurent columns for all 118 trace columns. */
export function traceLaurentColumns(trace: SilentTrace): LaurentColumn[] {
  const out: LaurentColumn[] = [];
  for (let c = 0; c < 118; c += 1) {
    const vals = new Float64Array(T);
    for (let r = 0; r < T; r += 1) vals[r] = Number(trace.rows[r]![c]!);
    out.push(laurentFromTrace(vals));
  }
  return out;
}

/** Claim sampler at z: evaluates trace columns at z*g_T^offset lazily. */
export function makeTraceClaimSampler(cols: LaurentColumn[], z: K4): (col: number, offset: number) => K4 {
  const gT = generatorCm(T);
  const powerCache = new Map<number, K4[]>();
  const powersAt = (offset: number): K4[] => {
    let p = powerCache.get(offset);
    if (!p) {
      const gTo = cmPowNum(gT, BigInt(offset));
      const zPt = k4MulCm(z, gTo);
      p = kPowers(zPt, T / 2);
      powerCache.set(offset, p);
    }
    return p;
  };
  const claimCache = new Map<string, K4>();
  return (col: number, offset: number) => {
    const key = `${offset}:${col}`;
    let v = claimCache.get(key);
    if (v === undefined) {
      v = evalLaurentColumnK(cols[col]!, powersAt(offset));
      claimCache.set(key, v);
    }
    return v;
  };
}

/** Q(z) from the four quotient samples qt_i(z). */
export function quotientValueAtZ(z: K4, qtSamples: readonly K4[]): K4 {
  if (qtSamples.length !== 4) throw new Error("quotient samples");
  const step = k4Pow(z, BigInt((3 * T) / 4));
  let sum = K4_ZERO;
  let cur = K4_ONE;
  for (let i = 0; i < 4; i += 1) {
    sum = k4Add(sum, k4Mul(cur, qtSamples[i]!));
    cur = k4Mul(cur, step);
  }
  // sum = sum_i z^{i*3T/4} qt_i(z); Q = z^{-T} sum
  return k4Mul(sum, k4Pow(k4Inv(z), BigInt(T)));
}

/** Z_T(z) = z^{T/2} + z^{-T/2}. */
export function zTAt(z: K4): K4 {
  const half = T / 2;
  return k4Add(k4Pow(z, BigInt(half)), k4Pow(k4Inv(z), BigInt(half)));
}


// ---------------------------------------------------------------------------
// DEEP combination
// ---------------------------------------------------------------------------

export type ClaimRef =
  | { kind: "column"; column: number }
  | { kind: "qt"; index: number };

export type ClaimGroup = {
  offset: SilentOffset;
  claims: ClaimRef[];
};

/** Groups of claims by sample point z * g_T^offset; qt_i share the offset-0 point z. */
export function buildClaimGroups(): ClaimGroup[] {
  const specs = silentClaimSpecs();
  const byOffset = new Map<number, ClaimGroup>();
  for (const o of SILENT_SAMPLE_OFFSETS) byOffset.set(o, { offset: o, claims: [] });
  for (const sp of specs) byOffset.get(sp.offset)!.claims.push({ kind: "column", column: sp.column });
  const zero = byOffset.get(0)!;
  for (let i = 0; i < 4; i += 1) zero.claims.push({ kind: "qt", index: i });
  return SILENT_SAMPLE_OFFSETS.map((o) => byOffset.get(o)!);
}

export type DeepFArgs = {
  columnsLde: Float64Array[];
  mLde: Float64Array[];
  qtLde: Float64Array[][];
  claimSampler: (col: number, offset: number) => K4;
  qtSamples: readonly K4[];
  z: K4;
  gamma: K4;
  delta: K4;
};

/** Evaluate F = M + sum_j delta^j (G_j - V_j)/(zeta - z_j) on an M-point LDE domain. */
export function deepFOnDomain(args: DeepFArgs): Float64Array[] {
  const { columnsLde, mLde, qtLde, claimSampler, qtSamples, z, gamma, delta } = args;
  const N = mLde[0]!.length;
  const F = [
    Float64Array.from(mLde[0]!),
    Float64Array.from(mLde[1]!),
    Float64Array.from(mLde[2]!),
    Float64Array.from(mLde[3]!),
  ];
  // Domain points d_i = g_{2N}^{2i+1} as K4 (power basis [x-2y,0,y,0]).
  const pts: K4[] = new Array(N);
  const g2N = generatorCm(2 * N);
  const step = generatorCm(N);
  let cur: Cm = [g2N[0], g2N[1]];
  for (let i = 0; i < N; i += 1) {
    pts[i] = [fsub(cur[0], fadd(cur[1], cur[1])), 0, cur[1], 0];
    cur = cmMul(cur, step);
  }
  const groups = buildClaimGroups();
  const gT = generatorCm(T);
  let deltaPow: K4 = K4_ONE;
  for (const grp of groups) {
    // Local gamma powers per group.
    const gPows: K4[] = [];
    {
      let gp: K4 = K4_ONE;
      for (let k = 0; k < grp.claims.length; k += 1) {
        gPows.push(gp);
        gp = k4Mul(gp, gamma);
      }
    }
    // V_j and G_j(zeta).
    let V = K4_ZERO;
    const G = [new Float64Array(N), new Float64Array(N), new Float64Array(N), new Float64Array(N)];
    for (let k = 0; k < grp.claims.length; k += 1) {
      const cl = grp.claims[k]!;
      const w = gPows[k]!;
      if (cl.kind === "column") {
        const v = claimSampler(cl.column, grp.offset);
        V = k4Add(V, k4Mul(w, v));
        const col = columnsLde[cl.column]!;
        for (let i = 0; i < N; i += 1) {
          const s = col[i]!;
          G[0]![i] = fadd(G[0]![i]!, fmul(s, w[0]));
          G[1]![i] = fadd(G[1]![i]!, fmul(s, w[1]));
          G[2]![i] = fadd(G[2]![i]!, fmul(s, w[2]));
          G[3]![i] = fadd(G[3]![i]!, fmul(s, w[3]));
        }
      } else {
        const v = qtSamples[cl.index]!;
        V = k4Add(V, k4Mul(w, v));
        const poly = qtLde[cl.index]!;
        for (let i = 0; i < N; i += 1) {
          const fk: K4 = [poly[0]![i]!, poly[1]![i]!, poly[2]![i]!, poly[3]![i]!];
          const prod = k4Mul(w, fk);
          G[0]![i] = fadd(G[0]![i]!, prod[0]);
          G[1]![i] = fadd(G[1]![i]!, prod[1]);
          G[2]![i] = fadd(G[2]![i]!, prod[2]);
          G[3]![i] = fadd(G[3]![i]!, prod[3]);
        }
      }
    }
    const zj = k4MulCm(z, cmPowNum(gT, BigInt(grp.offset)));
    for (let i = 0; i < N; i += 1) {
      const diff = k4Sub(pts[i]!, zj);
      const inv = k4Inv(diff);
      const num: K4 = [
        fsub(G[0]![i]!, V[0]),
        fsub(G[1]![i]!, V[1]),
        fsub(G[2]![i]!, V[2]),
        fsub(G[3]![i]!, V[3]),
      ];
      const term = k4Mul(deltaPow, k4Mul(num, inv));
      F[0]![i] = fadd(F[0]![i]!, term[0]);
      F[1]![i] = fadd(F[1]![i]!, term[1]);
      F[2]![i] = fadd(F[2]![i]!, term[2]);
      F[3]![i] = fadd(F[3]![i]!, term[3]);
    }
    deltaPow = k4Mul(deltaPow, delta);
  }
  return F;
}

/** Extract K-valued Laurent coefficients on an M-point circle domain (window [-M/2, M/2-1]). */
export function extractKLaurentCoeffs(valuesLimbs: readonly Float64Array[], M: number): Float64Array[] {
  const half = M / 2;
  const omega = generatorCm(M);
  const e0 = generatorCm(2 * M);
  const pRe = new Float64Array(half + 1);
  const pIm = new Float64Array(half + 1);
  pRe[0] = 1;
  for (let j = 1; j <= half; j += 1) {
    pRe[j] = fsub(fmul(pRe[j - 1]!, e0[0]), fmul(pIm[j - 1]!, e0[1]));
    pIm[j] = fadd(fmul(pRe[j - 1]!, e0[1]), fmul(pIm[j - 1]!, e0[0]));
  }
  const aRe = new Float64Array(M);
  const aIm = new Float64Array(M);
  const bRe = new Float64Array(M);
  const bIm = new Float64Array(M);
  for (let i = 0; i < M; i += 1) {
    const p0 = valuesLimbs[0]![i]!;
    const p1 = valuesLimbs[1]![i]!;
    const p2 = valuesLimbs[2]![i]!;
    const p3 = valuesLimbs[3]![i]!;
    aRe[i] = fadd(p0, fadd(p2, p2));
    aIm[i] = p2;
    bRe[i] = fadd(p1, fadd(p3, p3));
    bIm[i] = p3;
  }
  cmNtt(aRe, aIm, omega, true);
  cmNtt(bRe, bIm, omega, true);
  const out = [new Float64Array(M), new Float64Array(M), new Float64Array(M), new Float64Array(M)];
  for (let k = -half; k < half; k += 1) {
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
    const a0 = fsub(fmul(aRe[m]!, fRe), fmul(aIm[m]!, fIm));
    const a1 = fadd(fmul(aRe[m]!, fIm), fmul(aIm[m]!, fRe));
    const b0 = fsub(fmul(bRe[m]!, fRe), fmul(bIm[m]!, fIm));
    const b1 = fadd(fmul(bRe[m]!, fIm), fmul(bIm[m]!, fRe));
    const idx = k + half;
    out[2]![idx] = a1;
    out[0]![idx] = fsub(a0, fadd(a1, a1));
    out[3]![idx] = b1;
    out[1]![idx] = fsub(b0, fadd(b1, b1));
  }
  return out;
}
