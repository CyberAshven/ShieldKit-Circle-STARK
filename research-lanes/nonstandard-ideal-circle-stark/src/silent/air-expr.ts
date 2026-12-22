/**
 * Symbolic transcription of the 180 canonical AIR point constraints.
 * Mirrors src/silent/deep.ts evaluateConstraintsAtPoint; used to generate
 * and test the on-chain AIR Script kernels.
 */
import {
  k4Add,
  k4Mul,
  k4Scale,
  k4Sub,
  K4_ONE,
  K4_ZERO,
  type K4,
} from "./fastfield.ts";
import { COL } from "./sha-trace.ts";
import {
  SILENT_CLAIM_COUNT,
  silentClaimSpecs,
  SILENT_CONST_BASE,
  SILENT_CONST_KEYS,
  SILENT_FIXED_BASE,
  SILENT_LOAD_BASE,
  SILENT_SEL_BASE,
  SILENT_SEL_KEYS,
} from "./deep.ts";
import { readU32BE } from "../pool/bytes.ts";
import type { SilentPublic } from "./sha-trace.ts";

export type PubDigestLimb = { digest: number; group: "aw" | "ew"; half: "lo" | "hi"; index: number };

export type AirNode =
  | { t: "zero" }
  | { t: "one" }
  | { t: "claim"; col: number; offset: number; index: number }
  | { t: "pubw"; bit: 0 | 1 }
  | { t: "pubscale"; a: AirNode; limb: PubDigestLimb }
  | { t: "add" | "sub" | "mul"; a: AirNode; b: AirNode }
  | { t: "scale"; a: AirNode; k: number };

const ZERO: AirNode = { t: "zero" };
const ONE: AirNode = { t: "one" };

export const ZERO_PUB: SilentPublic = {
  root: new Uint8Array(32),
  nf: new Uint8Array(32),
  cm1: new Uint8Array(32),
  cm2: new Uint8Array(32),
  withdraw: 0n,
};
void ZERO_PUB;

export function buildAirConstraints(): {
  constraints: AirNode[];
  claims: { col: number; offset: number; index: number }[];
} {
  const specs = silentClaimSpecs();
  const indexOf = new Map<string, number>();
  for (let i = 0; i < specs.length; i += 1) {
    const s = specs[i]!;
    indexOf.set(`${s.offset}:${s.column}`, i);
  }
  if (specs.length !== SILENT_CLAIM_COUNT) throw new Error("claim count");
  const claims: { col: number; offset: number; index: number }[] = [];
  const seenClaim = new Set<string>();
  const g = (col: number, offset = 0): AirNode => {
    const key = `${offset}:${col}`;
    const index = indexOf.get(key);
    if (index === undefined) throw new Error(`air claim missing ${key}`);
    if (!seenClaim.has(key)) {
      seenClaim.add(key);
      claims.push({ col, offset, index });
    }
    return { t: "claim", col, offset, index };
  };
  const SEL_COL: Record<string, number> = Object.fromEntries(
    SILENT_SEL_KEYS.map((k, i) => [k, SILENT_SEL_BASE + i]),
  );
  const CONST_COL: Record<string, number> = Object.fromEntries(
    SILENT_CONST_KEYS.map((k, i) => [k, SILENT_CONST_BASE + i]),
  );
  const add = (a: AirNode, b: AirNode): AirNode => {
    if (a.t === "zero") return b;
    if (b.t === "zero") return a;
    return { t: "add", a, b };
  };
  const sub = (a: AirNode, b: AirNode): AirNode => {
    if (b.t === "zero") return a;
    if (a.t === "zero") return { t: "scale", a: b, k: -1 };
    return { t: "sub", a, b };
  };
  const mul = (a: AirNode, b: AirNode): AirNode => {
    if (a.t === "zero" || b.t === "zero") return ZERO;
    if (a.t === "one") return b;
    if (b.t === "one") return a;
    return { t: "mul", a, b };
  };
  const scale = (a: AirNode, k: number): AirNode => {
    if (k === 0) return ZERO;
    if (k === 1) return a;
    if (a.t === "zero") return ZERO;
    return { t: "scale", a, k };
  };
  const two = (v: AirNode): AirNode => add(v, v);
  const four = (v: AirNode): AirNode => two(two(v));
  const WEIGHTS = Array.from({ length: 16 }, (_, j) => 1 << j);

  const kxor3 = (a: AirNode, b: AirNode, c: AirNode): AirNode => {
    // x = a + b - 2ab; xor3 = x + c - 2xc
    const ab = mul(a, b);
    const x = sub(add(a, b), two(ab));
    const xc = mul(x, c);
    return sub(add(x, c), two(xc));
  };
  const kch = (e: AirNode, f: AirNode, g_: AirNode): AirNode => {
    // e*(f-g) + g
    return add(mul(e, sub(f, g_)), g_);
  };
  const kmaj = (a: AirNode, b: AirNode, c: AirNode): AirNode => {
    // ab + c*(a + b - 2ab)
    const ab = mul(a, b);
    return add(ab, mul(c, sub(add(a, b), two(ab))));
  };

  const cElo = add(add(g(COL.CELO), two(g(COL.CELO + 1))), four(g(COL.CELO + 2)));
  const cEhi = add(add(g(COL.CEHI), two(g(COL.CEHI + 1))), four(g(COL.CEHI + 2)));
  const cAlo = add(g(COL.CALO), two(g(COL.CALO + 1)));
  const cAhi = add(g(COL.CAHI), two(g(COL.CAHI + 1)));
  const cWlo = add(g(COL.CWLO), two(g(COL.CWLO + 1)));
  const cWhi = add(g(COL.CWHI), two(g(COL.CWHI + 1)));

  const xor3Limb = (
    bitBase: number,
    offsets: [number, number, number],
    indexFn: (k: number) => [number, number, number],
    hi: boolean,
  ): AirNode => {
    let out: AirNode = ZERO;
    const start = hi ? 16 : 0;
    for (let j = 0; j < 16; j += 1) {
      const k = start + j;
      const [ia, ib, ic] = indexFn(k);
      const bit = (off: number, ibit: number): AirNode =>
        ibit < 0 || ibit >= 32 ? ZERO : g(bitBase + ibit, off);
      const v = kxor3(bit(offsets[0], ia), bit(offsets[1], ib), bit(offsets[2], ic));
      out = add(out, scale(v, WEIGHTS[j]!));
    }
    return out;
  };
  const s1Lo = xor3Limb(COL.E_BITS, [-1, -1, -1], (k) => [(k + 6) % 32, (k + 11) % 32, (k + 25) % 32], false);
  const s1Hi = xor3Limb(COL.E_BITS, [-1, -1, -1], (k) => [(k + 6) % 32, (k + 11) % 32, (k + 25) % 32], true);
  const s0Lo = xor3Limb(COL.A_BITS, [-1, -1, -1], (k) => [(k + 2) % 32, (k + 13) % 32, (k + 22) % 32], false);
  const s0Hi = xor3Limb(COL.A_BITS, [-1, -1, -1], (k) => [(k + 2) % 32, (k + 13) % 32, (k + 22) % 32], true);
  const sig1Lo = xor3Limb(COL.W_BITS, [-2, -2, -2], (k) => [(k + 17) % 32, (k + 19) % 32, k + 10 < 32 ? k + 10 : -1], false);
  const sig1Hi = xor3Limb(COL.W_BITS, [-2, -2, -2], (k) => [(k + 17) % 32, (k + 19) % 32, k + 10 < 32 ? k + 10 : -1], true);
  const sig0Lo = xor3Limb(COL.W_BITS, [-15, -15, -15], (k) => [(k + 7) % 32, (k + 18) % 32, k + 3 < 32 ? k + 3 : -1], false);
  const sig0Hi = xor3Limb(COL.W_BITS, [-15, -15, -15], (k) => [(k + 7) % 32, (k + 18) % 32, k + 3 < 32 ? k + 3 : -1], true);
  const fnLimb = (
    bitBase: number,
    offsets: [number, number, number],
    fn: (a: AirNode, b: AirNode, c: AirNode) => AirNode,
    hi: boolean,
  ): AirNode => {
    let out: AirNode = ZERO;
    const start = hi ? 16 : 0;
    for (let j = 0; j < 16; j += 1) {
      const k = start + j;
      const a = g(bitBase + k, offsets[0]);
      const b = g(bitBase + k, offsets[1]);
      const c = g(bitBase + k, offsets[2]);
      out = add(out, scale(fn(a, b, c), WEIGHTS[j]!));
    }
    return out;
  };
  const chLo = fnLimb(COL.E_BITS, [-1, -2, -3], kch, false);
  const chHi = fnLimb(COL.E_BITS, [-1, -2, -3], kch, true);
  const majLo = fnLimb(COL.A_BITS, [-1, -2, -3], kmaj, false);
  const majHi = fnLimb(COL.A_BITS, [-1, -2, -3], kmaj, true);

  const constraints: AirNode[] = [];
  const emit = (v: AirNode): void => { constraints.push(v); };

  const bitCols = [
    ...Array.from({ length: 96 }, (_, i) => i),
    ...Array.from({ length: 14 }, (_, i) => COL.CELO + i),
  ];
  for (const col of bitCols) {
    const v = g(col);
    emit(mul(g(SEL_COL.nonRandom!), sub(v, mul(v, v))));
  }
  const limbSpecs: [number, number][] = [
    [COL.A_BITS, COL.ALO],
    [COL.A_BITS + 16, COL.AHI],
    [COL.E_BITS, COL.ELO],
    [COL.E_BITS + 16, COL.EHI],
    [COL.W_BITS, COL.WLO],
    [COL.W_BITS + 16, COL.WHI],
  ];
  for (const [bitBase, limbCol] of limbSpecs) {
    let sum: AirNode = ZERO;
    for (let j = 0; j < 16; j += 1) sum = add(sum, scale(g(bitBase + j), WEIGHTS[j]!));
    emit(mul(g(SEL_COL.nonRandom!), sub(g(limbCol), sum)));
  }
  const ivSpec: [number, string][] = [
    [COL.ALO, "ivAlo"],
    [COL.AHI, "ivAhi"],
    [COL.ELO, "ivElo"],
    [COL.EHI, "ivEhi"],
  ];
  for (const [col, key] of ivSpec) emit(sub(mul(g(SEL_COL.iv!), g(col)), g(CONST_COL[key]!)));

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
    let expr = add(g(eCol), scale(cE, 65536));
    expr = sub(expr, g(a4, -4));
    expr = sub(expr, g(e4, -4));
    expr = sub(expr, s1);
    expr = sub(expr, ch);
    if (block === 1) expr = sub(expr, g(wCol));
    if (hi) expr = sub(expr, cElo);
    emit(sub(mul(sel, expr), kTable));
  };
  emitRoundE(1, false);
  emitRoundE(1, true);
  emitRoundE(2, false);
  emitRoundE(2, true);

  const emitRoundA = (block: 1 | 2, hi: boolean): void => {
    const sel = block === 1 ? g(SEL_COL.round1!) : g(SEL_COL.round2!);
    const aCol = hi ? COL.AHI : COL.ALO;
    const eCol = hi ? COL.EHI : COL.ELO;
    const cA = hi ? cAhi : cAlo;
    const s0 = hi ? s0Hi : s0Lo;
    const maj = hi ? majHi : majLo;
    const ca = sub(cA, ONE);
    let expr = add(g(aCol), g(aCol, -4));
    expr = add(expr, scale(ca, 65536));
    expr = sub(expr, g(eCol));
    expr = sub(expr, s0);
    expr = sub(expr, maj);
    if (hi) expr = sub(expr, sub(cAlo, ONE));
    emit(mul(sel, expr));
  };
  emitRoundA(1, false);
  emitRoundA(1, true);
  emitRoundA(2, false);
  emitRoundA(2, true);

  const emitFF = (hi: boolean, col: number, carryCol: number, lowCarryCol: number): void => {
    const carry = g(carryCol);
    const left = add(g(col), scale(carry, 65536));
    let right = add(g(col, -4), g(col, -68));
    if (hi) right = add(right, g(lowCarryCol));
    emit(mul(g(SEL_COL.ff!), sub(left, right)));
  };
  emitFF(false, COL.ALO, COL.CALO, COL.CALO);
  emitFF(true, COL.AHI, COL.CAHI, COL.CALO);
  emitFF(false, COL.ELO, COL.CELO, COL.CELO);
  emitFF(true, COL.EHI, COL.CEHI, COL.CELO);

  {
    let expr = add(g(COL.WLO), scale(cWlo, 65536));
    expr = sub(expr, sig1Lo);
    expr = sub(expr, g(COL.WLO, -7));
    expr = sub(expr, sig0Lo);
    expr = sub(expr, g(COL.WLO, -16));
    emit(mul(g(SEL_COL.sched!), expr));
    let exprH = add(g(COL.WHI), scale(cWhi, 65536));
    exprH = sub(exprH, sig1Hi);
    exprH = sub(exprH, g(COL.WHI, -7));
    exprH = sub(exprH, sig0Hi);
    exprH = sub(exprH, g(COL.WHI, -16));
    exprH = sub(exprH, cWlo);
    emit(mul(g(SEL_COL.sched!), exprH));
  }

  for (let c = COL.CWLO; c <= COL.CWHI + 1; c += 1) {
    emit(mul(g(SEL_COL.flagConst!), sub(g(c), g(c, -1))));
  }
  for (const [col, key] of [
    [COL.CWLO + 1, "expFree"],
    [COL.CWHI, "expAmt"],
    [COL.CWHI + 1, "expNf"],
  ] as [number, string][]) {
    emit(sub(mul(g(SEL_COL.u4!), g(col)), g(CONST_COL[key]!)));
  }

  const emitWire = (sel: AirNode, firstHalf: boolean, lo: boolean): void => {
    const wcol = lo ? COL.WLO : COL.WHI;
    const dcol = lo ? COL.DLO : COL.DHI;
    const b = g(COL.CWLO);
    const ff = g(COL.CWLO + 1);
    const f = firstHalf ? mul(sub(ONE, ff), sub(ONE, b)) : mul(sub(ONE, ff), b);
    emit(mul(sel, mul(f, sub(g(wcol), g(dcol)))));
  };
  emitWire(g(SEL_COL.u4_11!), true, true);
  emitWire(g(SEL_COL.u4_11!), true, false);
  emitWire(g(SEL_COL.u12_19!), false, true);
  emitWire(g(SEL_COL.u12_19!), false, false);
  emit(mul(g(SEL_COL.u4!), mul(g(COL.CWHI), mul(sub(ONE, g(COL.CWLO + 1)), g(COL.CWLO)))));

  for (const col of [COL.WLO, COL.WHI]) {
    emit(mul(g(SEL_COL.u14_18!), mul(g(COL.CWHI), g(col))));
  }
  for (let k = 28; k < 32; k += 1) {
    emit(mul(g(SEL_COL.u14_15!), mul(g(COL.CWHI), g(COL.W_BITS + k, -2))));
  }
  for (const [col, key] of [
    [COL.WLO, "tagLo"],
    [COL.WHI, "tagHi"],
  ] as [number, string][]) {
    emit(sub(mul(g(SEL_COL.tag!), g(col)), g(CONST_COL[key]!)));
  }

  for (const col of [COL.WLO, COL.WHI]) {
    emit(mul(g(SEL_COL.u4_18!), mul(g(COL.CWHI + 1), sub(g(col), g(col, 512)))));
  }

  {
    const wordAt = (off: number): AirNode => add(g(COL.WLO, off), scale(g(COL.WHI, off), 65536));
    const w0Node: AirNode = { t: "pubw", bit: 0 };
    const w1Node: AirNode = { t: "pubw", bit: 1 };
    let expr = sub(
      add(wordAt(512), scale(add(g(COL.CWLO), g(COL.CWLO, 144)), 268435456)),
      add(add(wordAt(0), wordAt(144)), w0Node),
    );
    emit(mul(g(SEL_COL.amt13!), expr));
    const rhs = add(add(add(wordAt(0), wordAt(144)), w1Node), add(g(COL.CWLO), g(COL.CWLO, 144)));
    expr = sub(wordAt(512), rhs);
    emit(mul(g(SEL_COL.amt12!), expr));
  }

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
      emit(mul(sel, sub(g(dcol), g(scol, off))));
    }
  }
  for (const col of [COL.DLO, COL.DHI]) {
    emit(mul(g(SEL_COL.hold!), sub(g(col), g(col, -8))));
  }

  for (const [colIdx, key] of [
    [COL.ALO, "aw"]
  ] as const) {
    void colIdx;
    void key;
  }
  for (const [col, key] of [
    [COL.ALO, "digAlo"],
    [COL.AHI, "digAhi"],
    [COL.ELO, "digElo"],
    [COL.EHI, "digEhi"],
  ] as [number, string][]) {
    let expected: AirNode = ZERO;
    for (let j = 0; j < 4; j += 1) {
      for (let i = 0; i < 4; i += 1) {
        const ind = g(SEL_COL[`digRow${j * 4 + i}`]!);
        const group = key === "digAlo" || key === "digAhi" ? "aw" : "ew";
        const half = key === "digAlo" || key === "digElo" ? "lo" : "hi";
        const node: AirNode = { t: "pubscale", a: ind, limb: { digest: j, group, half, index: i } };
        expected = add(expected, node);
      }
    }
    emit(sub(mul(g(SEL_COL.digest!), g(col)), expected));
  }

  if (constraints.length !== 180) throw new Error(`air constraints ${constraints.length}`);
  return { constraints, claims };
}

/** Numeric JS evaluation of an AirNode for oracle tests. */
export function evalAirNode(
  node: AirNode,
  claim: (col: number, offset: number) => K4,
  pub: SilentPublic,
): K4 {
  switch (node.t) {
    case "zero": return K4_ZERO;
    case "one": return K4_ONE;
    case "claim": return claim(node.col, node.offset);
    case "pubw": {
      const w = node.bit === 0 ? pub.withdraw & ((1n << 28n) - 1n) : pub.withdraw >> 28n;
      return [Number(w), 0, 0, 0];
    }
    case "pubscale": {
      const a = evalAirNode(node.a, claim, pub);
      return k4Scale(a, airPubScalar(node.limb, pub));
    }
    case "add": return k4Add(evalAirNode(node.a, claim, pub), evalAirNode(node.b, claim, pub));
    case "sub": return k4Sub(evalAirNode(node.a, claim, pub), evalAirNode(node.b, claim, pub));
    case "mul": return k4Mul(evalAirNode(node.a, claim, pub), evalAirNode(node.b, claim, pub));
    case "scale": {
      const v = evalAirNode(node.a, claim, pub);
      return node.k === -1 ? k4Sub(K4_ZERO, v) : k4Scale(v, node.k);
    }
  }
}

export function airPubScalar(limb: PubDigestLimb, pub: SilentPublic): number {
  const bytes = [pub.root, pub.nf, pub.cm1, pub.cm2][limb.digest]!;
  const word = readU32BE(bytes, (limb.group === "aw" ? limb.index : limb.index + 4) * 4);
  return limb.half === "lo" ? word & 0xffff : (word >>> 16) & 0xffff;
}

/** Collect all pub limb descriptors used by constraints (for Script pub loading). */
export function airPubLimbsUsed(constraints: AirNode[]): PubDigestLimb[] {
  const out: PubDigestLimb[] = [];
  const seen = new Set<string>();
  const walk = (n: AirNode): void => {
    if (n.t === "pubscale") {
      const key = JSON.stringify(n.limb);
      if (!seen.has(key)) { seen.add(key); out.push(n.limb); }
      walk(n.a);
    } else if (n.t === "add" || n.t === "sub" || n.t === "mul") { walk(n.a); walk(n.b); }
    else if (n.t === "scale") walk(n.a);
  };
  for (const c of constraints) walk(c);
  return out;
}
