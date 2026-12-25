import test from "node:test";
import assert from "node:assert/strict";
import { createVirtualMachineBch2026, encodeLockingBytecodeP2sh32, hash256 } from "@bitauth/libauth";
import {
  compileAsm,
  defineFn,
  FN,
  invoke,
  packK,
  PACK16_BODY,
  pushBytes,
  pushPacked,
  pushData,
  silentMathDefs,
} from "../src/silent/script.ts";
import {
  fadd,
  fmul,
  fsub,
  k4Add,
  k4Inv,
  k4Mul,
  k4Scale,
  k4Sub,
  F_P,
} from "../src/silent/fastfield.ts";

function runP2sh(redeemAsm: string) {
  const redeem = compileAsm(redeemAsm);
  const lock = encodeLockingBytecodeP2sh32(hash256(redeem));
  const unlock = pushData(redeem);
  const program: any = {
    inputIndex: 0,
    sourceOutputs: [{ lockingBytecode: lock, valueSatoshis: 1000n }],
    transaction: {
      version: 2,
      locktime: 0,
      inputs: [
        {
          outpointIndex: 0,
          outpointTransactionHash: new Uint8Array(32),
          sequenceNumber: 0,
          unlockingBytecode: unlock,
        },
      ],
      outputs: [{ lockingBytecode: Uint8Array.of(0x6a), valueSatoshis: 0n }],
    },
  };
  return createVirtualMachineBch2026(false).evaluate(program) as any;
}

function limbsOfK(a: readonly number[]): bigint[] {
  return a.map((x) => BigInt(x));
}

test("silent script math: pack16 and K mul/add/sub/scale via OP_DEFINE", () => {
  const a = [123456789, 987654321, 555555555, 111111111] as const;
  const b = [999999937, 12345, 777777777, 222222222] as const;
  const blob = new Uint8Array(16);
  const dv = new DataView(blob.buffer);
  a.forEach((v, i) => dv.setUint32(i * 4, v, true));
  const pa = packK(limbsOfK(a));
  const pb = packK(limbsOfK(b));
  // pack16 as a defined function, compare packed value via equality to expected.
  const packRes = runP2sh(`${defineFn(PACK16_BODY, 0)}\n${pushBytes(blob)}\n${invoke(0)}\n${pushPacked(pa)}\nOP_EQUAL`);
  assert.equal(packRes.error, undefined);
  assert.deepEqual(packRes.stack, [Uint8Array.of(1)]);

  // kmul via standard defs.
  const am = k4Mul(a as any, b as any);
  const mulRes = runP2sh(
    `${silentMathDefs()}\n${pushPacked(pa)}\n${pushPacked(pb)}\n${invoke(FN.KMUL)}\n${pushPacked(packK(limbsOfK(am)))}\nOP_EQUAL`,
  );
  assert.equal(mulRes.error, undefined, String(mulRes.error));
  assert.deepEqual(mulRes.stack, [Uint8Array.of(1)]);

  const as = k4Add(a as any, b as any);
  const addRes = runP2sh(
    `${silentMathDefs()}\n${pushPacked(pa)}\n${pushPacked(pb)}\n${invoke(FN.KADD)}\n${pushPacked(packK(limbsOfK(as)))}\nOP_EQUAL`,
  );
  assert.equal(addRes.error, undefined, String(addRes.error));
  assert.deepEqual(addRes.stack, [Uint8Array.of(1)]);

  const ab = k4Sub(a as any, b as any);
  const subRes = runP2sh(
    `${silentMathDefs()}\n${pushPacked(pa)}\n${pushPacked(pb)}\n${invoke(FN.KSUB)}\n${pushPacked(packK(limbsOfK(ab)))}\nOP_EQUAL`,
  );
  assert.equal(subRes.error, undefined, String(subRes.error));
  assert.deepEqual(subRes.stack, [Uint8Array.of(1)]);

  const s = 123456789;
  const sc = k4Scale(a as any, s);
  const scaleRes = runP2sh(
    `${silentMathDefs()}\n${pushPacked(pa)}\n${pushPacked(BigInt(s))}\n${invoke(FN.KSCALE)}\n${pushPacked(packK(limbsOfK(sc)))}\nOP_EQUAL`,
  );
  assert.equal(scaleRes.error, undefined, String(scaleRes.error));
  assert.deepEqual(scaleRes.stack, [Uint8Array.of(1)]);
  void fadd;
  void fsub;
  void fmul;
  void F_P;
});

test("silent script math: KINV matches fastfield inverse", () => {
  for (const a of [
    [123456789, 987654321, 555555555, 111111111] as const,
    [0, 1, 0, 0] as const,
    [1, 0, 0, 0] as const,
    [2147483646, 2147483646, 1, 2147483646] as const,
  ]) {
    const pa = packK(limbsOfK(a));
    const inv = k4Inv(a as any);
    const res = runP2sh(
      `${silentMathDefs()}\n${pushPacked(pa)}\n${invoke(FN.KINV)}\n${pushPacked(packK(limbsOfK(inv)))}\nOP_EQUAL`,
    );
    assert.equal(res.error, undefined, String(res.error));
    assert.deepEqual(res.stack, [Uint8Array.of(1)]);
  }
});

test("silent script math: PACK16 rejects non-canonical uint32 limbs >= p", () => {
  const cases: Array<[string, readonly [number, number, number, number], boolean]> = [
    ["[0,0,0,0]", [0, 0, 0, 0], true],
    ["[p-1,p-1,p-1,p-1]", [2147483646, 2147483646, 2147483646, 2147483646], true],
    ["[p,0,0,0]", [2147483647, 0, 0, 0], false],
    ["[0,p,0,0]", [0, 2147483647, 0, 0], false],
    ["[0,0,p,0]", [0, 0, 2147483647, 0], false],
    ["[0,0,0,p]", [0, 0, 0, 2147483647], false],
    ["[p+1,0,0,0]", [2147483648, 0, 0, 0], false],
    ["[0x80000000,0,0,0]", [0x80000000, 0, 0, 0], false],
    ["[0xffffffff,0,0,0]", [0xffffffff, 0, 0, 0], false],
    ["[0,0,0,0xffffffff]", [0, 0, 0, 0xffffffff], false],
  ];
  for (const [label, limbs, expectOk] of cases) {
    const blob = new Uint8Array(16);
    const dv = new DataView(blob.buffer);
    limbs.forEach((v, i) => dv.setUint32(i * 4, v, true));
    const res = runP2sh(`${defineFn(PACK16_BODY, 0)}\n${pushBytes(blob)}\n${invoke(0)}\nOP_DROP\nOP_1`);
    const ok = res.error === undefined && res.stack?.length === 1 && res.stack[0]?.[0] === 1;
    assert.equal(ok, expectOk, `PACK16 ${label}: got ok=${ok} err=${String(res.error)}`);
  }
});

test("silent script math: loose scalar accumulation + reduce matches lane sums", () => {
  const a = [2000000000, 1000000000, 2147483646, 123456789] as const;
  const scalar = 1500000000;
  const pa = packK(limbsOfK(a));
  const acc = k4Scale(a as any, scalar);
  const res = runP2sh(
    `${silentMathDefs()}\n${pushPacked(pa)}\n${pushPacked(BigInt(scalar))}\n${invoke(FN.KSCALE_LOOSE)}\n${invoke(FN.KRED)}\n${pushPacked(packK(limbsOfK(acc)))}\nOP_EQUAL`,
  );
  assert.equal(res.error, undefined, String(res.error));
  assert.deepEqual(res.stack, [Uint8Array.of(1)]);
});
