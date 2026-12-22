import test from "node:test";
import assert from "node:assert/strict";
import { addPoints, scalarMul, CIRCLE_GEN, type CirclePoint } from "../src/backends/circle/group.ts";
import {
  cmMul,
  cmPow,
  evalLaurentAt,
  F_P,
  fadd,
  finv,
  fmul,
  fpow,
  fsub,
  generatorCm,
  laurentFromTrace,
  ldeColumn,
} from "../src/silent/fastfield.ts";

test("fastfield: Number M31 ops match BigInt", () => {
  let s = 123456789;
  const rnd = () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return (s % (F_P - 1)) + 1;
  };
  for (let i = 0; i < 5000; i += 1) {
    const a = rnd();
    const b = rnd();
    assert.equal(fmul(a, b), Number((BigInt(a) * BigInt(b)) % BigInt(F_P)));
    assert.equal(fadd(a, b), Number((BigInt(a) + BigInt(b)) % BigInt(F_P)));
    assert.equal(fsub(a, b), Number((BigInt(a) - BigInt(b) + BigInt(F_P)) % BigInt(F_P)));
  }
  const a = 12345;
  assert.equal(fmul(a, finv(a)), 1);
  assert.equal(fmul(a, fpow(a, BigInt(F_P) - 2n)), 1);
});

function genPoint(order: number): CirclePoint {
  return scalarMul(CIRCLE_GEN, (1n << 31n) / BigInt(order));
}

test("fastfield: CM31 mul and circle group match", () => {
  const p = genPoint(1024);
  const q = genPoint(512);
  const mul = addPoints(p, q);
  const cm = cmMul([Number(p.x), Number(p.y)], [Number(q.x), Number(q.y)]);
  assert.equal(cm[0], Number(mul.x));
  assert.equal(cm[1], Number(mul.y));
  const inv = cmPow([Number(p.x), Number(p.y)], BigInt(F_P) * BigInt(F_P) - 2n);
  assert.equal(inv[0], Number(p.x));
  assert.equal(inv[1], F_P - Number(p.y));
});

test("fastfield: Laurent interpolation round-trips on trace domain (T=64)", () => {
  const T = 64;
  const vals = Array.from({ length: T }, (_, r) => (r * 987654321 + 17) % F_P);
  const col = laurentFromTrace(vals);
  const g2T = genPoint(2 * T);
  const step = addPoints(g2T, g2T);
  let h: CirclePoint = g2T;
  for (let r = 0; r < T; r += 1) {
    const z = evalLaurentAt(col, [Number(h.x), Number(h.y)]);
    assert.equal(z[1], 0, `imag at ${r}`);
    assert.equal(z[0], vals[r], `value at ${r}`);
    h = addPoints(h, step);
  }
});

test("fastfield: LDE evaluation matches Laurent evaluation (T=64, N=4096)", () => {
  const T = 64;
  const N = 64 * T;
  const vals = Array.from({ length: T }, (_, r) => (r * 1234567 + 99) % F_P);
  const col = laurentFromTrace(vals);
  const lde = ldeColumn(col, N);
  const g2N = genPoint(2 * N);
  const step = addPoints(g2N, g2N);
  for (const i of [0, 1, 2, 17, 63, 64, 65, 100, 1023, 2048, N - 2, N - 1]) {
    const p = addPoints(g2N, scalarMul(step, BigInt(i)));
    const z = evalLaurentAt(col, [Number(p.x), Number(p.y)]);
    assert.equal(z[1], 0);
    assert.equal(lde[i], z[0], `LDE at ${i}`);
  }
});

test("fastfield: T=4096 Laurent round-trip and LDE shape", () => {
  const T = 4096;
  const vals = Array.from({ length: T }, (_, r) => (r * 715827883 + 31) % F_P);
  const t0 = Date.now();
  const col = laurentFromTrace(vals);
  const t1 = Date.now();
  const g2T = genPoint(2 * T);
  for (const r of [0, 1, 7, 100, 2048, 4095]) {
    const h = scalarMul(g2T, BigInt(2 * r + 1));
    const z = evalLaurentAt(col, [Number(h.x), Number(h.y)]);
    assert.equal(z[1], 0);
    assert.equal(z[0], vals[r]);
  }
  const lde = ldeColumn(col, 64 * T);
  const t2 = Date.now();
  assert.equal(lde.length, 64 * T);
  // real values in [0,p)
  for (const i of [0, 1, 127, 4096, 100000, 64 * T - 1]) {
    assert.ok(lde[i]! >= 0 && lde[i]! < F_P);
  }
  console.log(`timing T=4096: laurent ${t1 - t0} ms, LDE ${t2 - t1} ms`);
});
