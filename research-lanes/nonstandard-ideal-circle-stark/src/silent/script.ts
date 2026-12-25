/**
 * BCH 2026 CashVM packed QM31 library for the silent-spend verifier.
 *
 * A canonical K element is a big integer with four base-X=2^72 lanes
 * (9 bytes each), lane i = power-basis limb i < p. This leaves 41 headroom
 * bits per lane so additions/products do not carry between lanes.
 */
import { cashAssemblyToBin } from "@bitauth/libauth";
import { hexToBytes } from "../pool/bytes.ts";
import { M31_INV, M31_P } from "../chain/m31-asm.ts";
import { cmPowNum, fneg, fsub, fadd, fmul, finv, F_P, generatorCm } from "./fastfield.ts";

export const SCRIPT_P = 2147483647n;
export const SCRIPT_D = 9;
export const SCRIPT_X = 1n << 72n;
export const SCRIPT_M = SCRIPT_X ** 4n - 4n * SCRIPT_X ** 2n + 5n;
const BETA = SCRIPT_P << 38n;
export const SCRIPT_MUL_BIAS = BETA * (1n + SCRIPT_X + SCRIPT_X * SCRIPT_X + SCRIPT_X ** 3n);
export const SCRIPT_SUB_BIAS = SCRIPT_P * (1n + SCRIPT_X + SCRIPT_X * SCRIPT_X + SCRIPT_X ** 3n);

/** Minimal little-endian script number bytes. */
export function scriptNumberBytes(n: bigint): Uint8Array {
  if (n === 0n) return new Uint8Array();
  const neg = n < 0n;
  let a = neg ? -n : n;
  const out: number[] = [];
  while (a > 0n) {
    out.push(Number(a & 0xffn));
    a >>= 8n;
  }
  if (out[out.length - 1]! & 0x80) out.push(neg ? 0x80 : 0);
  else if (neg) out[out.length - 1]! |= 0x80;
  return Uint8Array.from(out);
}

export function pushBytes(bytes: Uint8Array): string {
  return `<0x${Buffer.from(bytes).toString("hex")}>`;
}

export function pushNum(n: bigint): string {
  if (n === 0n) return "OP_0";
  return pushBytes(scriptNumberBytes(n));
}

export function pushPacked(n: bigint): string {
  return pushNum(n);
}

export function packK(limbs: readonly bigint[]): bigint {
  if (limbs.length !== 4) throw new Error("packK limbs");
  let out = 0n;
  for (let i = 0; i < 4; i += 1) {
    const v = limbs[i]!;
    if (v < 0n || v >= SCRIPT_P) throw new Error("packK limb range");
    out += v * SCRIPT_X ** BigInt(i);
  }
  return out;
}

export function unpackK(packed: bigint): [bigint, bigint, bigint, bigint] {
  const out: bigint[] = [];
  let n = packed;
  for (let i = 0; i < 4; i += 1) {
    out.push(n % SCRIPT_X);
    n /= SCRIPT_X;
  }
  return out as [bigint, bigint, bigint, bigint];
}

export function compileAsm(asm: string): Uint8Array {
  const bin = cashAssemblyToBin(asm);
  if (typeof bin === "string") throw new Error(`silent script: ${bin}`);
  return bin;
}

/** Define an OP_DEFINE function body at an index. */
export function defineFn(bodyAsm: string, index: number): string {
  return `${pushBytes(compileAsm(bodyAsm))}\n<${index}>\nOP_DEFINE`;
}

export function invoke(index: number): string {
  return `<${index}>\nOP_INVOKE`;
}

const PACK16_ONES = 1n + SCRIPT_X + SCRIPT_X ** 2n + SCRIPT_X ** 3n;
const PACK16_MASK32 = (() => {
  const m = new Uint8Array(32);
  for (let i = 0; i < 4; i += 1) {
    m[9 * i + 3] = 0x80;
    m[9 * i + 4] = 0x01;
  }
  return m;
})();
const PACK16_ZERO32 = new Uint8Array(32);

export const PACK16_BODY = `
<4> OP_SPLIT OP_TOALTSTACK <0x0000000000> OP_CAT
OP_FROMALTSTACK <4> OP_SPLIT OP_TOALTSTACK <0x0000000000> OP_CAT
OP_FROMALTSTACK <4> OP_SPLIT OP_TOALTSTACK <0x0000000000> OP_CAT
OP_FROMALTSTACK <0x0000000000> OP_CAT
OP_CAT OP_CAT OP_CAT
OP_BIN2NUM
OP_DUP
${pushNum(PACK16_ONES)} OP_ADD
<32> OP_NUM2BIN
${pushBytes(PACK16_MASK32)} OP_AND
${pushBytes(PACK16_ZERO32)} OP_EQUALVERIFY
`;

/** Loose packed (lanes < 2^72) -> canonical lanes mod p. */
export const KRED_BODY = `
<36> OP_NUM2BIN
<9> OP_SPLIT <9> OP_SPLIT <9> OP_SPLIT
OP_BIN2NUM <${SCRIPT_P}> OP_MOD <9> OP_NUM2BIN OP_TOALTSTACK
OP_BIN2NUM <${SCRIPT_P}> OP_MOD <9> OP_NUM2BIN OP_TOALTSTACK
OP_BIN2NUM <${SCRIPT_P}> OP_MOD <9> OP_NUM2BIN OP_TOALTSTACK
OP_BIN2NUM <${SCRIPT_P}> OP_MOD <9> OP_NUM2BIN
OP_FROMALTSTACK OP_CAT OP_FROMALTSTACK OP_CAT OP_FROMALTSTACK OP_CAT OP_BIN2NUM
`;

export const KMUL_BODY = `
OP_MUL
${pushNum(SCRIPT_MUL_BIAS)} OP_ADD
${pushNum(SCRIPT_M)} OP_MOD
${KRED_BODY}
`;

export const KADD_BODY = `
OP_ADD
${KRED_BODY}
`;

export const KSUB_BODY = `
OP_SUB
${pushNum(SCRIPT_SUB_BIAS)} OP_ADD
${KRED_BODY}
`;

/** packedK scalar -> canonical packed K*scalar. */
export const KSCALE_BODY = `
OP_MUL
${KRED_BODY}
`;

/** packedK scalar -> loose packed (lanes < p^2); caller reduces. */
export const KSCALE_LOOSE_BODY = `OP_MUL`;

/** Standard function indices used by generated kernels. */
export const FN = {
  PACK16: 0,
  KRED: 1,
  KMUL: 2,
  KADD: 3,
  KSUB: 4,
  KSCALE: 5,
  KSCALE_LOOSE: 6,
  KINV: 7,
} as const;


export class StackExprBuilder {
  asm: string[] = [];
  stack: string[] = [];
  private n = 0;

  pushConst(v: bigint): string {
    this.asm.push(pushNum(v));
    const name = `$${this.n++}`;
    this.stack.push(name);
    return name;
  }
  private pickTemp(v: string): void {
    const at = this.stack.lastIndexOf(v);
    if (at < 0) throw new Error(`builder: missing ${v}`);
    const depth = this.stack.length - 1 - at;
    this.asm.push(`<${depth}> OP_PICK`);
  }
  private pick2(a: string, b: string): void {
    const atA = this.stack.lastIndexOf(a);
    const atB = this.stack.lastIndexOf(b);
    if (atA < 0 || atB < 0) throw new Error(`builder: missing ${a}/${b}`);
    this.asm.push(`<${this.stack.length - 1 - atA}> OP_PICK`);
    // One temporary copy is now on the runtime stack.
    this.asm.push(`<${this.stack.length - atB}> OP_PICK`);
  }
  private dup(v: string): string {
    this.pickTemp(v);
    const name = `$p${this.n++}`;
    this.stack.push(name);
    return name;
  }
  madd(a: string, b: string): string {
    this.pick2(a, b);
    this.asm.push(`OP_ADD <${SCRIPT_P}> OP_MOD`);
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  msub(a: string, b: string): string {
    this.pick2(a, b);
    this.asm.push(`OP_SUB <${SCRIPT_P}> OP_ADD <${SCRIPT_P}> OP_MOD`);
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  mmul(a: string, b: string): string {
    this.pick2(a, b);
    this.asm.push(`OP_MUL <${SCRIPT_P}> OP_MOD`);
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  minv(a: string): string {
    this.pickTemp(a);
    this.asm.push(M31_INV);
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  constRef(v: bigint): string {
    return this.pushConst(v);
  }
  private callBin(a: string, b: string, fnIndex: number): string {
    this.pick2(a, b);
    this.asm.push(invoke(fnIndex));
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  callFn(args: readonly string[], fnIndex: number, nret = 1): string[] {
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i]!;
      const at = this.stack.lastIndexOf(a);
      if (at < 0) throw new Error(`builder callFn missing ${a}`);
      const depth = this.stack.length - 1 - at + i;
      this.asm.push(`<${depth}> OP_PICK`);
    }
    this.asm.push(invoke(fnIndex));
    const out: string[] = [];
    for (let i = 0; i < nret; i += 1) {
      const r = `$r${this.n++}`;
      this.stack.push(r);
      out.push(r);
    }
    return out;
  }
  kmulCall(a: string, b: string): string {
    return this.callBin(a, b, FN.KMUL);
  }
  op1(a: string, op: string): string {
    this.pickTemp(a);
    this.asm.push(op);
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  hash2(a: string, b: string): string {
    this.pick2(a, b);
    this.asm.push("OP_CAT\nOP_SHA256");
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  sha256(a: string): string {
    return this.op1(a, "OP_SHA256");
  }
  modConst(a: string, c: number | bigint): string {
    this.pickTemp(a);
    this.asm.push(`${pushNum(BigInt(c))}\nOP_MOD`);
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  rshift(a: string, n: number | bigint): string {
    this.pickTemp(a);
    this.asm.push(`${pushNum(BigInt(n))}\nOP_RSHIFTNUM`);
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  verifyEq(a: string, b: string): void {
    this.pick2(a, b);
    this.asm.push("OP_EQUAL\nOP_VERIFY");
  }
  callVoid(args: readonly string[], fnIndex: number): void {
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i]!;
      const at = this.stack.lastIndexOf(a);
      if (at < 0) throw new Error(`builder callVoid missing ${a}`);
      this.asm.push(`<${this.stack.length - 1 - at + i}> OP_PICK`);
    }
    this.asm.push(invoke(fnIndex));
  }
  dynamicPick(names: readonly string[], indexVar: string): string {
    const k = names.length;
    if (k === 0) throw new Error("dynamicPick empty");
    const idx0 = this.stack.indexOf(names[0]!);
    if (idx0 < 0) throw new Error("dynamicPick missing");
    for (let i = 1; i < k; i += 1) {
      if (this.stack.indexOf(names[i]!) !== idx0 + i) throw new Error("dynamicPick not contiguous");
    }
    const baseDepth = this.stack.length - 1 - idx0;
    this.pickTemp(indexVar);
    this.asm.push(`${pushNum(BigInt(baseDepth))}\nOP_SWAP\nOP_SUB\nOP_PICK`);
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  emit(ops: string, nout = 1): string[] {
    this.asm.push(ops);
    const out: string[] = [];
    for (let i = 0; i < nout; i += 1) {
      const r = `$r${this.n++}`;
      this.stack.push(r);
      out.push(r);
    }
    return out;
  }
  emitOn(a: string, ops: string, nout = 1): string[] {
    this.pickTemp(a);
    this.asm.push(ops);
    const out: string[] = [];
    for (let i = 0; i < nout; i += 1) {
      const r = `$r${this.n++}`;
      this.stack.push(r);
      out.push(r);
    }
    return out;
  }
  emitOn2(a: string, b: string, ops: string, nout = 1): string[] {
    this.pick2(a, b);
    this.asm.push(ops);
    const out: string[] = [];
    for (let i = 0; i < nout; i += 1) {
      const r = `$r${this.n++}`;
      this.stack.push(r);
      out.push(r);
    }
    return out;
  }
  looseAdd(a: string, b: string): string {
    this.pick2(a, b);
    this.asm.push("OP_ADD");
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  looseSub(a: string, b: string, bias: string): string {
    this.pick2(a, b);
    this.asm.push("OP_SUB");
    const at = this.stack.lastIndexOf(bias);
    if (at < 0) throw new Error(`builder looseSub missing bias ${bias}`);
    const depth = this.stack.length - at;
    this.asm.push(`<${depth}> OP_PICK`);
    this.asm.push("OP_ADD");
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  looseScale(a: string, s: number | bigint): string {
    this.pickTemp(a);
    this.asm.push(pushNum(BigInt(s)));
    this.asm.push("OP_MUL");
    const r = `$r${this.n++}`;
    this.stack.push(r);
    return r;
  }
  kred(x: string): string {
    return this.callFn([x], FN.KRED)[0]!;
  }
  kaddCall(a: string, b: string): string {
    return this.callBin(a, b, FN.KADD);
  }
  ksubCall(a: string, b: string): string {
    return this.callBin(a, b, FN.KSUB);
  }
  cmAdd(a: [string, string], b: [string, string]): [string, string] {
    return [this.madd(a[0], b[0]), this.madd(a[1], b[1])];
  }
  cmSub(a: [string, string], b: [string, string]): [string, string] {
    return [this.msub(a[0], b[0]), this.msub(a[1], b[1])];
  }
  cmNeg(a: [string, string]): [string, string] {
    const z = this.constRef(0n);
    return [this.msub(z, a[0]), this.msub(z, a[1])];
  }
  cmMul(a: [string, string], b: [string, string]): [string, string] {
    const ac = this.mmul(a[0], b[0]);
    const bd = this.mmul(a[1], b[1]);
    const ad = this.mmul(a[0], b[1]);
    const bc = this.mmul(a[1], b[0]);
    return [this.msub(ac, bd), this.madd(ad, bc)];
  }
  finish(returns: string[]): string {
    const k = returns.length;
    if (k === 0) {
      for (let i = 0; i < this.stack.length; i += 1) this.asm.push("OP_DROP");
      this.stack = [];
      return this.asm.join("\n");
    }
    const tail = this.stack.slice(-k);
    if (tail.length !== k || tail.some((v, i) => v !== returns[i])) {
      throw new Error(`builder finish shape: ${this.stack.slice(-k)} vs ${returns}`);
    }
    // Move returned values to alt in reverse (top first), drop the rest, restore.
    for (let i = k - 1; i >= 0; i -= 1) this.asm.push("OP_TOALTSTACK");
    const remaining = this.stack.length - k;
    for (let i = 0; i < remaining; i += 1) this.asm.push("OP_DROP");
    for (let i = 0; i < k; i += 1) this.asm.push("OP_FROMALTSTACK");
    this.stack = returns.slice();
    return this.asm.join("\n");
  }
}

function buildKInvBody(doPack: boolean | "stageA" = true): string {
  const unpack = `
<36> OP_NUM2BIN
<9> OP_SPLIT OP_TOALTSTACK <4> OP_SPLIT OP_DROP OP_BIN2NUM
OP_FROMALTSTACK <9> OP_SPLIT OP_TOALTSTACK <4> OP_SPLIT OP_DROP OP_BIN2NUM
OP_FROMALTSTACK <9> OP_SPLIT OP_TOALTSTACK <4> OP_SPLIT OP_DROP OP_BIN2NUM
OP_FROMALTSTACK <4> OP_SPLIT OP_DROP OP_BIN2NUM
`;
  const b = new StackExprBuilder();
  b.asm.push(unpack);
  const [p0, p1, p2, p3] = ["p0", "p1", "p2", "p3"];
  b.stack.push(p0, p1, p2, p3);
  const two = b.constRef(2n);
  const one = b.constRef(1n);
  const A: [string, string] = [b.madd(p0, b.madd(p2, p2)), p2];
  const B: [string, string] = [b.madd(p1, b.madd(p3, p3)), p3];
  if (doPack === "stageA") {
    const o=[b["dup"](A[0]),b["dup"](A[1]),b["dup"](B[0]),b["dup"](B[1])];
    b.finish(o);
    return b.asm.join("\n");
  }
  const A2 = b.cmMul(A, A);
  const B2 = b.cmMul(B, B);
  const RB2 = b.cmMul([two, one], B2);
  const N = b.cmSub(A2, RB2);
  const n2 = b.madd(b.mmul(N[0], N[0]), b.mmul(N[1], N[1]));
  const nInv = b.minv(n2);
  const normInv: [string, string] = [b.mmul(N[0], nInv), b.msub(b.constRef(0n), b.mmul(N[1], nInv))];
  const Aout = b.cmMul(A, normInv);
  const Bout = b.cmNeg(b.cmMul(B, normInv));
  const r0 = b.msub(Aout[0], b.madd(Aout[1], Aout[1]));
  const r2 = Aout[1];
  const r1 = b.msub(Bout[0], b.madd(Bout[1], Bout[1]));
  const r3 = Bout[1];
  const out = [b["dup"](r0), b["dup"](r1), b["dup"](r2), b["dup"](r3)];
  b.finish(out);
  if (doPack === false) return b.asm.join("\n");
  // Stack: r0 r1 r2 r3 (r3 top). Pack to 4x9-byte lanes.
  const pack = `
<4> OP_NUM2BIN <0x0000000000> OP_CAT OP_TOALTSTACK
<4> OP_NUM2BIN <0x0000000000> OP_CAT OP_TOALTSTACK
<4> OP_NUM2BIN <0x0000000000> OP_CAT OP_TOALTSTACK
<4> OP_NUM2BIN <0x0000000000> OP_CAT
OP_FROMALTSTACK OP_CAT OP_FROMALTSTACK OP_CAT OP_FROMALTSTACK OP_CAT
OP_BIN2NUM
`;
  return b.asm.join("\n") + pack;
}

export const KINV_BODY = buildKInvBody(true);
export const KINV_LIMBS_BODY = buildKInvBody(false);
export const KINV_STAGE_A = buildKInvBody("stageA");

// --- Arity-8 FRI fold function body ---------------------------------------
export function packCm31(x: number, y: number): bigint {
  const xx = ((x % F_P) + F_P) % F_P;
  const yy = ((y % F_P) + F_P) % F_P;
  return packK([BigInt(fsub(xx, fadd(yy, yy))), 0n, BigInt(yy), 0n]);
}

function buildFoldBody(): string {
  const b = new StackExprBuilder();
  // Args: zInv lambda y0..y7 (packed K), plus precomputed 8 twiddle constants.
  b.stack.push("zInv", "lambda", "y0", "y1", "y2", "y3", "y4", "y5", "y6", "y7");
  const omega = generatorCm(8);
  const inv8 = finv(8);
  const twNames: string[] = [];
  for (let j = 0; j < 8; j += 1) {
    const w = cmPowNum(omega, BigInt((8 - j) % 8));
    twNames.push(b.constRef(packCm31(fmul(w[0], inv8), fmul(w[1], inv8))));
  }
  const d: string[] = [];
  for (let m = 0; m < 8; m += 1) {
    let acc: string | undefined;
    for (let k = 0; k < 8; k += 1) {
      const tw = twNames[(m * k) % 8]!;
      const term = b.kmulCall(`y${k}`, tw);
      acc = acc === undefined ? term : b.kaddCall(acc, term);
    }
    d.push(acc!);
  }
  const ratio = b.kmulCall("lambda", "zInv");
  let acc = d[7]!;
  for (let m = 6; m >= 0; m -= 1) {
    const prod = b.kmulCall(acc, ratio);
    acc = b.kaddCall(prod, d[m]!);
  }
  const out = [b["dup"](acc)];
  b.finish(out);
  return b.asm.join("\n");
}

export const FOLD_BODY = buildFoldBody();

function buildFoldBlobBody(): string {
  const b = new StackExprBuilder();
  b.stack.push("zInv", "lambda", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7");
  const pv = [0, 1, 2, 3, 4, 5, 6, 7].map((r) => b.callFn([`v${r}`], FN.PACK16)[0]!);
  const omega = generatorCm(8);
  const inv8 = finv(8);
  const twNames: string[] = [];
  for (let j = 0; j < 8; j += 1) {
    const w = cmPowNum(omega, BigInt((8 - j) % 8));
    twNames.push(b.constRef(packCm31(fmul(w[0], inv8), fmul(w[1], inv8))));
  }
  const d: string[] = [];
  for (let m = 0; m < 8; m += 1) {
    let acc: string | undefined;
    for (let k = 0; k < 8; k += 1) {
      const tw = twNames[(m * k) % 8]!;
      const term = b.kmulCall(pv[k]!, tw);
      acc = acc === undefined ? term : b.kaddCall(acc, term);
    }
    d.push(acc!);
  }
  const ratio = b.kmulCall("lambda", "zInv");
  let acc = d[7]!;
  for (let m = 6; m >= 0; m -= 1) {
    const prod = b.kmulCall(acc, ratio);
    acc = b.kaddCall(prod, d[m]!);
  }
  const out = [b["dup"](acc)];
  b.finish(out);
  return b.asm.join("\n");
}
export const FOLD_BLOB_BODY = buildFoldBlobBody();

function buildFold2Body(): string {
  const b = new StackExprBuilder();
  b.stack.push("zInv", "lambda", "y0", "y1", "y2", "y3", "y4", "y5", "y6", "y7");
  const one = 1n + SCRIPT_X + SCRIPT_X ** 2n + SCRIPT_X ** 3n;
  const bias1 = b.constRef(SCRIPT_P * one);
  const bias2 = b.constRef(2n * SCRIPT_P * one);
  const bias8 = b.constRef(8n * SCRIPT_P * one);
  const ci = b.constRef(packK([SCRIPT_P - 2n, 0n, 1n, 0n]));
  const omega = generatorCm(8);
  const wconst = (e: number): string => {
    const w = cmPowNum(omega, BigInt(e % 8));
    return b.constRef(packCm31(w[0], w[1]));
  };
  const wm1 = wconst(7);
  const wm2 = wconst(6);
  const wm3 = wconst(5);
  const dft4 = (z0: string, z1: string, z2: string, z3: string): string[] => {
    const a0 = b.looseAdd(z0, z2);
    const a1 = b.looseSub(z0, z2, bias1);
    const b0 = b.looseAdd(z1, z3);
    const b1 = b.looseSub(z1, z3, bias1);
    const b1c = b.kred(b1);
    const ib1 = b.kmulCall(ci, b1c);
    const o0 = b.looseAdd(a0, b0);
    const o2 = b.looseSub(a0, b0, bias2);
    const o1 = b.looseAdd(a1, ib1);
    const o3 = b.looseSub(a1, ib1, bias2);
    return [o0, o1, o2, o3];
  };
  const E = dft4("y0", "y2", "y4", "y6");
  const O = dft4("y1", "y3", "y5", "y7");
  const T: string[] = [O[0]!];
  T.push(b.kmulCall(wm1, b.kred(O[1]!)));
  T.push(b.kmulCall(wm2, b.kred(O[2]!)));
  T.push(b.kmulCall(wm3, b.kred(O[3]!)));
  const Dsum = E.map((e, i) => b.looseAdd(e, T[i]!));
  const Ddif = E.map((e, i) => b.looseSub(e, T[i]!, bias8));
  // d0..d7 = [Dsum0,Dsum1,Dsum2,Dsum3,Ddif0,Ddif1,Ddif2,Ddif3]
  const d = [...Dsum, ...Ddif];
  const ratio = b.kmulCall("lambda", "zInv");
  let acc = b.kred(d[7]!);
  for (let m = 6; m >= 0; m -= 1) {
    const prod = b.kmulCall(acc, ratio);
    const sum = b.looseAdd(prod, d[m]!);
    acc = m > 0 ? b.kred(sum) : sum;
  }
  const inv8 = b.constRef(BigInt(finv(8)));
  const out = b.callFn([acc, inv8], FN.KSCALE);
  b.finish(out);
  return b.asm.join("\n");
}
export const FOLD2_BODY = buildFold2Body();


function buildCmPowBody(): string {
  // Args bottom->top: acc(base g2L packed), base(gL packed), exp. Returns acc*base^exp.
  return `
OP_BEGIN
  OP_DUP OP_0 OP_GREATERTHAN
  OP_IF
    OP_DUP <2> OP_MOD
    OP_IF
      OP_TOALTSTACK
      OP_2DUP
      <${FN.KMUL}> OP_INVOKE
      OP_ROT OP_DROP
      OP_SWAP
      OP_FROMALTSTACK
    OP_ENDIF
    OP_TOALTSTACK
    OP_DUP
    <${FN.KMUL}> OP_INVOKE
    OP_FROMALTSTACK
    OP_1 OP_RSHIFTNUM
    OP_0
  OP_ELSE
    OP_1
  OP_ENDIF
OP_UNTIL
OP_DROP OP_DROP
`;
}
export const CMPOW_BODY = buildCmPowBody();

export const GET_U32_BODY = `OP_SPLIT OP_NIP <4> OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM`;
export const GET_K16_BODY = `OP_SPLIT OP_NIP <16> OP_SPLIT OP_DROP\n${invoke(FN.PACK16)}`;
export const SLICE_BODY = `OP_TOALTSTACK OP_SPLIT OP_NIP OP_FROMALTSTACK OP_SPLIT OP_DROP`;
export const GETB_BODY = `<2> OP_INPUTBYTECODE <3> OP_SPLIT OP_NIP`;

export const SUM_GROUP_BODY = `
// Entry stack bottom->top: quotRow, fixedRow, traceRow, count, acc0, descRevBlob, weightsPacked36Blob
// Explode packed36 weights to alt stack; top of alt becomes the first chunk.
OP_BEGIN
  OP_SIZE OP_0 OP_GREATERTHAN
  OP_IF
    OP_DUP OP_SIZE <36> OP_SUB OP_NIP
    OP_SPLIT OP_TOALTSTACK
    OP_0
  OP_ELSE
    OP_DROP OP_1
  OP_ENDIF
OP_UNTIL
OP_BEGIN
  OP_DUP OP_SIZE <1> OP_SUB OP_NIP
  OP_SPLIT
  <0x00> OP_CAT OP_BIN2NUM
  OP_DUP <200> OP_GREATERTHANOREQUAL
  OP_IF
    <200> OP_SUB <16> OP_MUL
    <6> OP_PICK OP_SWAP
    <19> OP_INVOKE
    OP_FROMALTSTACK OP_BIN2NUM
    <2> OP_INVOKE
  OP_ELSE
    OP_DUP <118> OP_GREATERTHANOREQUAL
    OP_IF
      <118> OP_SUB <4> OP_MUL
      <5> OP_PICK OP_SWAP
      <18> OP_INVOKE
      OP_FROMALTSTACK OP_BIN2NUM
      OP_MUL
    OP_ELSE
      <4> OP_MUL
      <4> OP_PICK OP_SWAP
      <18> OP_INVOKE
      OP_FROMALTSTACK OP_BIN2NUM
      OP_MUL
    OP_ENDIF
  OP_ENDIF
  OP_SWAP OP_TOALTSTACK
  OP_ADD
  OP_SWAP OP_1SUB OP_SWAP
  OP_FROMALTSTACK
  <2> OP_PICK OP_0 OP_NUMEQUAL
OP_UNTIL
OP_DROP
<1> OP_ROLL OP_DROP
<1> OP_INVOKE
OP_TOALTSTACK
OP_DROP OP_DROP OP_DROP
OP_FROMALTSTACK
`;



export const BITREV15_BODY = `
<0> OP_SWAP <15>
OP_BEGIN
  OP_OVER <2> OP_MOD OP_TOALTSTACK
  <2> OP_ROLL <1> OP_LSHIFTNUM
  OP_FROMALTSTACK OP_ADD
  OP_ROT OP_ROT
  OP_TOALTSTACK
  OP_1 OP_RSHIFTNUM
  OP_FROMALTSTACK
  OP_1SUB
  OP_DUP OP_0 OP_NUMEQUAL
OP_UNTIL
OP_DROP OP_DROP
`;



function buildMerkleCosetBody(): string {
  const b = new StackExprBuilder();
  b.stack.push("v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "path", "root", "block");
  const rev3 = (k: number): number => {
    let r = 0;
    let x = k;
    for (let i = 0; i < 3; i += 1) {
      r = (r << 1) | (x & 1);
      x >>= 1;
    }
    return r;
  };
  const leaves = [0, 1, 2, 3, 4, 5, 6, 7].map((r) => b.sha256(`v${rev3(r)}`));
  const l1 = [0, 2, 4, 6].map((i) => b.hash2(leaves[i]!, leaves[i + 1]!));
  const l2 = [b.hash2(l1[0]!, l1[1]!), b.hash2(l1[2]!, l1[3]!)];
  const acc = b.hash2(l2[0]!, l2[1]!);
  const out = [b["dup"](acc), b["dup"]("block"), b["dup"]("path"), b["dup"]("root")];
  b.finish(out);
  const loop = `
OP_TOALTSTACK
OP_BEGIN
  OP_SIZE OP_0 OP_GREATERTHAN
  OP_IF
    <32> OP_SPLIT
    OP_TOALTSTACK
    OP_OVER <2> OP_MOD
    OP_IF
      OP_SWAP OP_TOALTSTACK
      OP_SWAP
      OP_CAT OP_SHA256
      OP_FROMALTSTACK OP_1 OP_RSHIFTNUM
      OP_FROMALTSTACK
    OP_ELSE
      OP_SWAP OP_TOALTSTACK
      OP_CAT OP_SHA256
      OP_FROMALTSTACK OP_1 OP_RSHIFTNUM
      OP_FROMALTSTACK
    OP_ENDIF
    OP_0
  OP_ELSE
    OP_DROP
    OP_1
  OP_ENDIF
OP_UNTIL
OP_FROMALTSTACK
OP_ROT
OP_EQUAL
OP_NIP
OP_VERIFY
`;
  return b.asm.join("\n") + loop;
}
export const MERKLE_COSET_BODY = buildMerkleCosetBody();

const MERKLE_LOOP = `
OP_TOALTSTACK
OP_BEGIN
  OP_SIZE OP_0 OP_GREATERTHAN
  OP_IF
    <32> OP_SPLIT
    OP_TOALTSTACK
    OP_OVER <2> OP_MOD
    OP_IF
      OP_SWAP OP_TOALTSTACK
      OP_SWAP
      OP_CAT OP_SHA256
      OP_FROMALTSTACK OP_1 OP_RSHIFTNUM
      OP_FROMALTSTACK
    OP_ELSE
      OP_SWAP OP_TOALTSTACK
      OP_CAT OP_SHA256
      OP_FROMALTSTACK OP_1 OP_RSHIFTNUM
      OP_FROMALTSTACK
    OP_ENDIF
    OP_0
  OP_ELSE
    OP_DROP
    OP_1
  OP_ENDIF
OP_UNTIL
OP_FROMALTSTACK
OP_ROT
OP_EQUAL
OP_NIP
OP_VERIFY
`;

function buildMerkleSingleBody(): string {
  const b = new StackExprBuilder();
  b.stack.push("row", "path", "root", "index");
  const leaf = b.sha256("row");
  const out = [b["dup"](leaf), b["dup"]("index"), b["dup"]("path"), b["dup"]("root")];
  b.finish(out);
  return b.asm.join("\n") + MERKLE_LOOP;
}
export const MERKLE_SINGLE_BODY = buildMerkleSingleBody();

function buildPack4Body(): string {
  // Args numbers m0 m1 m2 m3 -> packed K
  return `
<4> OP_NUM2BIN <0x0000000000> OP_CAT OP_TOALTSTACK
<4> OP_NUM2BIN <0x0000000000> OP_CAT OP_TOALTSTACK
<4> OP_NUM2BIN <0x0000000000> OP_CAT OP_TOALTSTACK
<4> OP_NUM2BIN <0x0000000000> OP_CAT
OP_FROMALTSTACK OP_CAT OP_FROMALTSTACK OP_CAT OP_FROMALTSTACK OP_CAT
OP_BIN2NUM
`;
}
export const PACK4_BODY = buildPack4Body();

function buildUnpackWordsBody(count: number): string {
  return `
OP_BEGIN
  OP_SIZE OP_0 OP_GREATERTHAN
  OP_IF
    <4> OP_SPLIT
    OP_SWAP
    OP_BIN2NUM
    OP_TOALTSTACK
    OP_0
  OP_ELSE
    OP_DROP
    OP_1
  OP_ENDIF
OP_UNTIL
${"OP_FROMALTSTACK\n".repeat(count)}
`;
}
export const UNPACK_TRACE_BODY = buildUnpackWordsBody(122);
export const UNPACK_FIXED_BODY = buildUnpackWordsBody(55);

export const UNPACK_QUOTIENT_BODY = `
<16> OP_SPLIT OP_TOALTSTACK
${invoke(FN.PACK16)}
OP_FROMALTSTACK <16> OP_SPLIT OP_TOALTSTACK
${invoke(FN.PACK16)}
OP_FROMALTSTACK <16> OP_SPLIT OP_TOALTSTACK
${invoke(FN.PACK16)}
OP_FROMALTSTACK
${invoke(FN.PACK16)}
`;

function buildSubrootBody(): string {
  const b = new StackExprBuilder();
  b.stack.push("v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7");
  const leaves = [0, 1, 2, 3, 4, 5, 6, 7].map((r) => b.sha256(`v${r}`));
  const l1 = [0, 2, 4, 6].map((i) => b.hash2(leaves[i]!, leaves[i + 1]!));
  const l2 = [b.hash2(l1[0]!, l1[1]!), b.hash2(l1[2]!, l1[3]!)];
  const acc = b.hash2(l2[0]!, l2[1]!);
  const out = [b["dup"](acc)];
  b.finish(out);
  return b.asm.join("\n");
}
export const SUBROOT_BODY = buildSubrootBody();

export const FN_FRI = {
  ...FN,
  FOLD: 8,
  MERKLE: 9,
  CMPOW: 10,
  FOLDB: 11,
  BITREV: 12,
} as const;

export const FN_Q = {
  ...FN,
  FOLD: 8,
  MERKLE_BLOCK: 9,
  CMPOW: 10,
  FOLD_BLOB: 11,
  BITREV: 12,
  MERKLE_SINGLE: 13,
  PACK4: 14,
  UNPACK_TRACE: 15,
  UNPACK_FIXED: 16,
  UNPACK_QUOTIENT: 17,
  GET_U32: 18,
  GET_K16: 19,
  SLICE: 20,
  GETB: 21,
  SUM_GROUP: 22,
  FOLD2: 40,
} as const;

export function silentQ2Defs(): string {
  return [
    defineFn(PACK16_BODY, FN_Q.PACK16),
    defineFn(KRED_BODY, FN_Q.KRED),
    defineFn(KMUL_BODY, FN_Q.KMUL),
    defineFn(KADD_BODY, FN_Q.KADD),
    defineFn(KSUB_BODY, FN_Q.KSUB),
    defineFn(KSCALE_BODY, FN_Q.KSCALE),
    defineFn(CMPOW_BODY, FN_Q.CMPOW),
    defineFn(BITREV15_BODY, FN_Q.BITREV),
    defineFn(MERKLE_COSET_BODY, FN_Q.MERKLE_BLOCK),
    defineFn(FOLD2_BODY, FN_Q.FOLD2),
  ].join("\n");
}

export function silentFold2TestDefs(): string {
  return `${silentMathAndFoldDefs()}\n${defineFn(FOLD2_BODY, FN_Q.FOLD2)}`;
}

export function silentMathAndFoldDefs(): string {
  return `${silentMathDefs()}\n${defineFn(FOLD_BODY, FN_FRI.FOLD)}\n${defineFn(MERKLE_COSET_BODY, FN_FRI.MERKLE)}\n${defineFn(CMPOW_BODY, FN_FRI.CMPOW)}\n${defineFn(FOLD_BLOB_BODY, FN_FRI.FOLDB)}\n${defineFn(BITREV15_BODY, FN_FRI.BITREV)}`;
}

export function silentQ1Defs(): string {
  return [
    defineFn(PACK16_BODY, FN_Q.PACK16),
    defineFn(KRED_BODY, FN_Q.KRED),
    defineFn(KMUL_BODY, FN_Q.KMUL),
    defineFn(KADD_BODY, FN_Q.KADD),
    defineFn(KSUB_BODY, FN_Q.KSUB),
    defineFn(KINV_BODY, FN_Q.KINV),
    defineFn(MERKLE_COSET_BODY, FN_Q.MERKLE_BLOCK),
    defineFn(CMPOW_BODY, FN_Q.CMPOW),
    defineFn(BITREV15_BODY, FN_Q.BITREV),
    defineFn(MERKLE_SINGLE_BODY, FN_Q.MERKLE_SINGLE),
    defineFn(PACK4_BODY, FN_Q.PACK4),
    defineFn(GET_U32_BODY, FN_Q.GET_U32),
    defineFn(GET_K16_BODY, FN_Q.GET_K16),
    defineFn(SLICE_BODY, FN_Q.SLICE),
    defineFn(GETB_BODY, FN_Q.GETB),
    defineFn(SUM_GROUP_BODY, FN_Q.SUM_GROUP),
  ].join("\n");
}

export function silentTranscriptDefs(): string {
  return defineFn(PACK4_BODY, FN_Q.PACK4);
}


/** Standard definitions for indices 0..6. */
export function silentMathDefs(): string {
  return [
    defineFn(PACK16_BODY, FN.PACK16),
    defineFn(KRED_BODY, FN.KRED),
    defineFn(KMUL_BODY, FN.KMUL),
    defineFn(KADD_BODY, FN.KADD),
    defineFn(KSUB_BODY, FN.KSUB),
    defineFn(KSCALE_BODY, FN.KSCALE),
    defineFn(KSCALE_LOOSE_BODY, FN.KSCALE_LOOSE),
    defineFn(KINV_BODY, FN.KINV),
  ].join("\n");
}

/** Encode a Uint8Array as a data-push in an unlocking script. */
export function pushData(data: Uint8Array): Uint8Array {
  if (data.length === 0) return Uint8Array.of(0);
  if (data.length <= 75) return Uint8Array.of(data.length, ...data);
  if (data.length <= 255) return Uint8Array.of(0x4c, data.length, ...data);
  if (data.length <= 0xffff) {
    return Uint8Array.of(0x4d, data.length & 0xff, (data.length >> 8) & 0xff, ...data);
  }
  const out = new Uint8Array(4 + data.length);
  out[0] = 0x4e;
  out[1] = data.length & 0xff;
  out[2] = (data.length >> 8) & 0xff;
  out[3] = (data.length >> 16) & 0xff;
  out.set(data, 4);
  return out;
}

export { hexToBytes };
