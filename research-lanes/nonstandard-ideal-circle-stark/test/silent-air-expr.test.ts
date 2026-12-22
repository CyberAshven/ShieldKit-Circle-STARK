import test from "node:test";
import assert from "node:assert/strict";
import { buildAirConstraints, evalAirNode } from "../src/silent/air-expr.ts";
import {
  evaluateConstraintsAtPoint,
  silentAlphaPowers,
  silentClaimSpecs,
  k4ToKEl,
} from "../src/silent/deep.ts";
import { k4Add, k4Mul, type K4 } from "../src/silent/fastfield.ts";

function randK(seed: number): K4 {
  let s = seed >>> 0;
  const a: number[] = [];
  for (let i = 0; i < 4; i += 1) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    a.push(s % 2147483647);
  }
  return [a[0]!, a[1]!, a[2]!, a[3]!];
}

test("silent AIR symbolic constraints mirror evaluateConstraintsAtPoint", () => {
  const { constraints } = buildAirConstraints();
  assert.equal(constraints.length, 180);
  const specs = silentClaimSpecs();
  const map = new Map<string, K4>();
  specs.forEach((sp, i) => map.set(`${sp.offset}:${sp.column}`, randK(i + 1)));
  const pub = {
    root: new Uint8Array(32).fill(1),
    nf: new Uint8Array(32).fill(2),
    cm1: new Uint8Array(32).fill(3),
    cm2: new Uint8Array(32).fill(4),
    withdraw: 123456789n,
  };
  const alpha = randK(0xabcdef);
  const alphaPows = silentAlphaPowers(k4ToKEl(alpha), 180);
  const claim = (c: number, o: number): K4 => map.get(`${o}:${c}`)!;
  const orig = evaluateConstraintsAtPoint(claim, { alphaPows, pub });
  let acc: K4 = [0, 0, 0, 0];
  constraints.forEach((nd, i) => {
    acc = k4Add(acc, k4Mul(evalAirNode(nd, claim, pub), alphaPows[i]!));
  });
  assert.deepEqual(acc, orig.value);
});
