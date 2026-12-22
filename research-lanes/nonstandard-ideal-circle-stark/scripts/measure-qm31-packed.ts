import { cashAssemblyToBin, createVirtualMachineBch2026, encodeLockingBytecodeP2sh32, hash256 } from "@bitauth/libauth";
export const P = 2147483647n;
export const vmStd = createVirtualMachineBch2026(true);
export function asm(s: string): Uint8Array { const b = cashAssemblyToBin(s); if (typeof b === "string") throw new Error(b); return b; }
export function push(d: Uint8Array): Uint8Array {
  if (d.length === 0) return Uint8Array.of(0);
  if (d.length <= 75) return Uint8Array.of(d.length, ...d);
  if (d.length <= 255) return Uint8Array.of(0x4c, d.length, ...d);
  const o = new Uint8Array(3 + d.length); o[0] = 0x4d; o[1] = d.length & 255; o[2] = d.length >> 8; o.set(d, 3); return o;
}
export function run(script: string, pad = 6000) {
  const redeem = asm(`${script}`);
  const unlocking = new Uint8Array([...push(new Uint8Array(pad)), ...push(redeem)]);
  const lock = encodeLockingBytecodeP2sh32(hash256(redeem));
  const program = {
    inputIndex: 0,
    sourceOutputs: [{ lockingBytecode: lock, valueSatoshis: 100000n }],
    transaction: { version: 2, locktime: 0, inputs: [{ outpointIndex: 0, outpointTransactionHash: new Uint8Array(32), sequenceNumber: 0, unlockingBytecode: unlocking }], outputs: [{ lockingBytecode: Uint8Array.of(0x6a), valueSatoshis: 0n }] },
  } as any;
  const st: any = vmStd.evaluate(program);
  return { stack: st.stack as Uint8Array[], cost: st.metrics.operationCost as number, err: st.error as string | undefined, len: redeem.length };
}
export function vmNum(n: bigint): Uint8Array { // minimal
  if (n === 0n) return new Uint8Array();
  const neg = n < 0n; let a = neg ? -n : n; const o: number[] = [];
  while (a > 0n) { o.push(Number(a & 255n)); a >>= 8n; }
  if (o[o.length - 1]! & 0x80) o.push(neg ? 0x80 : 0); else if (neg) o[o.length - 1]! |= 0x80;
  return Uint8Array.from(o);
}
export const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
export function le(n: bigint, len: number): Uint8Array { const o = new Uint8Array(len); for (let i = 0; i < len; i++) { o[i] = Number(n & 255n); n >>= 8n; } if (n) throw new Error("le"); return o; }
export function num(b: Uint8Array): bigint { let r = 0n; for (let i = b.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(i === b.length - 1 ? b[i]! & 0x7f : b[i]!); return b.length && b[b.length - 1]! & 0x80 ? -r : r; }

// Packed QM31 multiply benchmark (power basis M31[u]/(u^4-4u^2+5)).
// Kept as the arithmetic measurement behind SILENT-SPEND.md.
import { QM31_MUL_ASM } from "../src/chain/qm31-asm.ts";
const rnd = () => BigInt(Math.floor(Math.random() * 2147483647));
type K = [bigint, bigint, bigint, bigint];
// K = M31[u]/(u^4-4u^2+5)
export function kmul(a: K, b: K): K {
  const c = Array(7).fill(0n) as bigint[];
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) c[i + j] += a[i]! * b[j]!;
  const m = (x: bigint) => ((x % P) + P) % P;
  return [m(c[0]! - 5n * c[4]! - 20n * c[6]!), m(c[1]! - 5n * c[5]!), m(c[2]! + 4n * c[4]! + 11n * c[6]!), m(c[3]! + 4n * c[5]!)];
}
const a: K = [rnd(), rnd(), rnd(), rnd()], b: K = [rnd(), rnd(), rnd(), rnd()];
const want = kmul(a, b);
function bench(name: string, pre: string, body: string, post = "") {
  const base = run(`${pre}`); const full = run(`${pre}\n${body}`);
  console.log(name.padEnd(46), "cost", full.cost - base.cost, "bytes", full.len - base.len, full.err ?? "");
  return full.stack;
}
// existing limb kernel
bench("existing QM31_MUL_ASM (limbs)", [...a, ...b].map((x) => `<${x}>`).join(" "), QM31_MUL_ASM);
for (const D of [9, 10]) {
  const X = 1n << BigInt(8 * D);
  const pack = (k: K) => k[0]! + k[1]! * X + k[2]! * X * X + k[3]! * X * X * X;
  const M = X ** 4n - 4n * X ** 2n + 5n;
  const beta = P << (D === 9 ? 38n : 44n);
  const BIAS = beta * (1n + X + X * X + X ** 3n);
  const n = (x: bigint) => `<0x${hex(vmNum(x))}>`;
  const pre = `${n(pack(a))} ${n(pack(b))}`;
  const s1 = bench(`packed D=${D}: MUL`, pre, "OP_MUL");
  const s2 = bench(`packed D=${D}: MUL + bias + MOD M`, pre, `OP_MUL ${n(BIAS)} OP_ADD ${n(M)} OP_MOD`);
  const r = num(s2[s2.length - 1]!);
  const dig = [0, 1, 2, 3].map((i) => (r >> BigInt(8 * D * i)) & (X - 1n)).map((x) => x % P);
  console.log("  poly reduce correct:", dig.every((d, i) => d === want[i]));
  // digit reduction variant A: split + MOD p per digit, repack
  const splitMod = `
<${4 * D}> OP_NUM2BIN
<${D}> OP_SPLIT <${D}> OP_SPLIT <${D}> OP_SPLIT
OP_BIN2NUM <${P}> OP_MOD <${D}> OP_NUM2BIN OP_TOALTSTACK
OP_BIN2NUM <${P}> OP_MOD <${D}> OP_NUM2BIN OP_TOALTSTACK
OP_BIN2NUM <${P}> OP_MOD <${D}> OP_NUM2BIN OP_TOALTSTACK
OP_BIN2NUM <${P}> OP_MOD <${D}> OP_NUM2BIN
OP_FROMALTSTACK OP_CAT OP_FROMALTSTACK OP_CAT OP_FROMALTSTACK OP_CAT OP_BIN2NUM`;
  const s3 = bench(`packed D=${D}: full, digit MOD`, pre, `OP_MUL ${n(BIAS)} OP_ADD ${n(M)} OP_MOD ${splitMod}`);
  const r3 = num(s3[s3.length - 1]!);
  const d3 = [0, 1, 2, 3].map((i) => (r3 >> BigInt(8 * D * i)) & (X - 1n));
  console.log("  digit MOD correct:", d3.every((d, i) => d === want[i]));
  // variant B: two Mersenne rounds with masks
  const mask = (bits: bigint) => hex(le(((1n << bits) - 1n) * (1n + X + X * X + X ** 3n), 4 * D));
  const hi1 = BigInt(8 * D) - 31n;
  const round = (loBits: bigint, hiBits: bigint) => `
OP_DUP <0x${mask(loBits)}> OP_AND OP_BIN2NUM OP_SWAP <31> OP_RSHIFTBIN
`;
  void round; void hi1;
  const L = 4 * D;
  const merB = `
OP_DUP <31> OP_RSHIFTNUM <${L}> OP_NUM2BIN <0x${mask(hi1)}> OP_AND OP_BIN2NUM OP_SWAP
<${L}> OP_NUM2BIN <0x${mask(31n)}> OP_AND OP_BIN2NUM OP_ADD`;
  const s4 = bench(`packed D=${D}: full, 2 Mersenne rounds`, pre, `OP_MUL ${n(BIAS)} OP_ADD ${n(M)} OP_MOD ${merB} ${merB}`);
  const r4 = num(s4[s4.length - 1]!);
  const d4 = [0, 1, 2, 3].map((i) => ((r4 >> BigInt(8 * D * i)) & (X - 1n)));
  console.log("  Mersenne correct:", d4.every((d, i) => d % P === want[i]), "max bits", Math.max(...d4.map((d) => d.toString(2).length)));
}
