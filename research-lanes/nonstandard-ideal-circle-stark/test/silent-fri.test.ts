import test from "node:test";
import assert from "node:assert/strict";
import {
  FRI_FINAL_SIZE,
  buildFriTree,
  circleK4Inverse,
  domainPointK4,
  finalCoeffsFromLayer3,
  finalPolyEval,
  foldCoset,
  foldLayer,
  friCosetPath,
  verifyFriCoset,
} from "../src/silent/fri.ts";
import {
  cmPowNum,
  fadd,
  fsub,
  F_P,
  generatorCm,
  k4Add,
  k4Eq,
  k4Mul,
  k4MulCm,
  k4Pow,
  K4_ZERO,
  type K4,
} from "../src/silent/fastfield.ts";

function rndK(seed: number): K4 {
  let s = seed >>> 0;
  const next = () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s % F_P;
  };
  return [next(), next(), next(), next()];
}

function evalKCoeffs(coeffs: readonly K4[], x: K4): K4 {
  let acc = K4_ZERO;
  for (let i = coeffs.length - 1; i >= 0; i -= 1) acc = k4Add(k4Mul(acc, x), coeffs[i]!);
  return acc;
}

function circleToK4(x: number, y: number): K4 {
  return [fsub(x, fadd(y, y)), 0, y, 0];
}

test("FRI foldCoset matches degree<8 interpolation", () => {
  const L = 64;
  const z = domainPointK4(L, 5);
  const omega = generatorCm(8);
  const coeffs = Array.from({ length: 8 }, (_, i) => rndK(100 + i));
  const y: K4[] = [];
  for (let k = 0; k < 8; k += 1) {
    const w = cmPowNum(omega, BigInt(k));
    const x = k4MulCm(z, w);
    y.push(evalKCoeffs(coeffs, x));
  }
  const lambda = rndK(999);
  const got = foldCoset(y, z, lambda);
  const want = evalKCoeffs(coeffs, lambda);
  assert.equal(k4Eq(got, want), true);
});

test("FRI foldLayer folds degree<L polynomial to expected polynomial", () => {
  const L = 64;
  const NewL = L / 8;
  const c = Array.from({ length: L }, (_, i) => rndK(200 + i));
  // values at domain points of size L
  const values: K4[] = [];
  for (let j = 0; j < L; j += 1) {
    const x = domainPointK4(L, j);
    values.push(evalKCoeffs(c, x));
  }
  const lambda = rndK(4242);
  const folded = foldLayer(values, L, lambda);
  // Build P(w) = sum_{r<8} lambda^r F_r(w), F_r(w) = sum_q c[r+8q] w^q.
  const lambdaPows: K4[] = [k4Eq(lambda, [1, 0, 0, 0]) ? lambda : [1, 0, 0, 0]];
  for (let r = 1; r < 8; r += 1) lambdaPows.push(k4Mul(lambdaPows[r - 1]!, lambda));
  for (let i = 0; i < NewL; i += 1) {
    const w = domainPointK4(NewL, i);
    const wPows: K4[] = [[1, 0, 0, 0] as K4];
    for (let q = 1; q < L / 8; q += 1) wPows.push(k4Mul(wPows[q - 1]!, w));
    let want = K4_ZERO;
    for (let r = 0; r < 8; r += 1) {
      let fr = K4_ZERO;
      for (let q = 0; r + 8 * q < L; q += 1) {
        fr = k4Add(fr, k4Mul(c[r + 8 * q]!, wPows[q]!));
      }
      want = k4Add(want, k4Mul(lambdaPows[r]!, fr));
    }
    assert.equal(k4Eq(folded[i]!, want), true, `folded ${i}`);
  }
});

test("FRI bit-reversed Merkle coset proofs", () => {
  const L = 64;
  const values = Array.from({ length: L }, (_, i) => rndK(300 + i));
  const tree = buildFriTree(values);
  assert.equal(tree.depth, Math.log2(L));
  for (let base = 0; base < L / 8; base += 1) {
    const path = friCosetPath(tree, L, base);
    assert.equal(path.length, Math.log2(L) - 3);
    const coset = Array.from({ length: 8 }, (_, k) => values[base + k * (L / 8)]!);
    assert.equal(verifyFriCoset(coset, L, base, path, tree.root), true, `base ${base}`);
    const bad = coset.slice();
    bad[3] = [0, 0, 0, 0];
    assert.equal(verifyFriCoset(bad, L, base, path, tree.root), false);
    assert.equal(verifyFriCoset(coset, L, base ^ 1, path, tree.root), false);
  }
});

test("FRI final Laurent polynomial extraction", () => {
  const coeffs = Array.from({ length: 8 }, (_, i) => rndK(500 + i));
  const values: K4[] = [];
  for (let i = 0; i < FRI_FINAL_SIZE; i += 1) {
    const w = domainPointK4(FRI_FINAL_SIZE, i);
    values.push(finalPolyEval(coeffs, w));
  }
  const res = finalCoeffsFromLayer3(values);
  assert.equal(res.outside, 0);
  for (let i = 0; i < 8; i += 1) assert.equal(k4Eq(res.coeffs[i]!, coeffs[i]!), true, `coeff ${i}`);
  // circle inverse sanity
  assert.equal(k4Eq(k4Mul(domainPointK4(64, 3), circleK4Inverse(domainPointK4(64, 3))), [1, 0, 0, 0]), true);
});
