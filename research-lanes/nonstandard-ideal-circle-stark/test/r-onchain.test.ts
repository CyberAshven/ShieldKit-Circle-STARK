import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cashAssemblyToBin } from "@bitauth/libauth";
import { encodeLe } from "../src/backends/circle/m31.ts";
import {
  evalMaskPoly,
  openingMaskAt,
  openingMaskCoeffs,
  OPEN_MASK_DEGREE,
  OPEN_MASK_OFF_DEGREE,
} from "../src/backends/circle/witness-mask.ts";
import { applyDeposit } from "../src/pool/transition.ts";
import { IncrementalMerkle, NullifierSet, type Note } from "../src/pool/notes.ts";
import { emptyState } from "../src/pool/state.ts";
import { encodeFriProof, proveFri, wDeposit } from "../src/backends/circle/fri.ts";
import { evaluateBch2026 } from "../src/chain/vm-verifier.ts";
import { pushData } from "../src/chain/covenant-p2s.ts";
import {
  AIR_NEWTON_BYTES,
  AIR_OFF_EVEN,
  AIR_OFF_NTABLE,
  AIR_OFF_ODD,
  AIR_OFF_OPEN_MASK,
  AIR_OFF_QTABLE,
  AIR_OFF_IDX,
  SCALAR_MUL_FAST,
  SLOT_KERNEL_COUNT,
  VANISH_XS,
  compileSlotsKernel,
  encodeAirPacked,
  fiatShamirQueryIndices,
  nqzAt,
  vanishingUnrolledAsm,
} from "../src/chain/air-cqz.ts";
import {
  compileNFromTSlot0Lock,
  compileRAtSlot0Lock,
  compileSlotRCqzLock,
  evalMaskPolyFromBlobAsm,
  fusedRPrepAsm,
  openingMaskAtBlobAsm,
  slotRCqzAsm,
  slotRCqzBodyBlobAsm,
} from "../src/chain/r-kernel.ts";
import { encodeFeltBlob } from "../src/chain/m31-asm.ts";
import { encodeStatement } from "../src/pool/statement.ts";
import { sha256 } from "../src/pool/bytes.ts";
import { UNLOCKING_MAX_BYTES } from "../src/chain/envelope.ts";
import { defaultInternalHash } from "../src/backends/circle/internal-hash.ts";


function padUnlock(inner: Uint8Array, pad = 8_000): Uint8Array {
  const dummy = new Uint8Array(pad);
  dummy.fill(0x11);
  const suffix = pushData(dummy);
  const out = new Uint8Array(inner.length + suffix.length);
  out.set(inner, 0);
  out.set(suffix, inner.length);
  return out;
}

function evalPadded(lock: Uint8Array, inner: Uint8Array) {
  const drop = cashAssemblyToBin("OP_DROP");
  if (typeof drop === "string") throw new Error(drop);
  const locking = new Uint8Array(drop.length + lock.length);
  locking.set(drop, 0);
  locking.set(lock, drop.length);
  return evaluateBch2026(locking, padUnlock(inner));
}

function mix() {
  const note: Note = {
    amountSats: 8_000n,
    rho: crypto.getRandomValues(new Uint8Array(32)),
    ownerSecret: crypto.getRandomValues(new Uint8Array(32)),
  };
  const d = applyDeposit(
    { state: emptyState(crypto.getRandomValues(new Uint8Array(32))), notes: new IncrementalMerkle(), nullifiers: new NullifierSet() },
    note,
  );
  const proof = proveFri(d.statement, wDeposit(note, d.index, d.path));
  const packed = encodeAirPacked(d.statement, encodeFriProof(proof));
  const digest = sha256(encodeStatement(d.statement));
  const i0 = fiatShamirQueryIndices(
    digest,
    proof,
    defaultInternalHash(),
    packed.subarray(AIR_OFF_EVEN, AIR_OFF_EVEN + AIR_NEWTON_BYTES),
    packed.subarray(AIR_OFF_ODD, AIR_OFF_ODD + AIR_NEWTON_BYTES),
  )[0]!;
  const nqz = nqzAt(d.statement, i0);
  const r = openingMaskAt(proof.viewingCommit!, i0, undefined, nqz.z);
  return { d, proof, packed, i0, nqz, r };
}

function pushNum(n: bigint): Uint8Array {
  if (n === 0n) return Uint8Array.of(0x00);
  const bytes: number[] = [];
  let v = n;
  while (v > 0n) {
    bytes.push(Number(v & 0xffn));
    v >>= 8n;
  }
  if ((bytes[bytes.length - 1]! & 0x80) !== 0) bytes.push(0);
  return pushData(Uint8Array.from(bytes));
}

describe("on-chain R_on + Z·R_off (plan 4)", () => {
  it("sequential mask Horner matches evalMaskPoly on and off stream", () => {
    const commit = crypto.getRandomValues(new Uint8Array(32));
    const on = openingMaskCoeffs(commit, defaultInternalHash(), "on");
    const off = openingMaskCoeffs(commit, defaultInternalHash(), "off");
    const blob = new Uint8Array(32 + 124);
    blob.set(encodeFeltBlob(on), 0);
    blob.set(encodeFeltBlob(off), 32);
    const index = 17;
    const x = BigInt(index + 1);
    for (const [offset, degree, coeffs] of [
      [0, OPEN_MASK_DEGREE, on],
      [32, OPEN_MASK_OFF_DEGREE, off],
    ] as const) {
      const expected = evalMaskPoly(coeffs, x);
      const lock = cashAssemblyToBin(`
${evalMaskPolyFromBlobAsm(offset, degree)}
<${expected.toString()}>
OP_NUMEQUAL
`);
      if (typeof lock === "string") throw new Error(lock);
      const ev = evalPadded(lock, Uint8Array.of(...pushData(blob), ...pushNum(x)));
      assert.equal(ev.accepted, true, ev.error ?? `horner off=${offset} R=${expected}`);
    }
  });

  it("consume-blob openingMask matches R_on + Z·R_off", () => {
    const commit = crypto.getRandomValues(new Uint8Array(32));
    const on = openingMaskCoeffs(commit, defaultInternalHash(), "on");
    const off = openingMaskCoeffs(commit, defaultInternalHash(), "off");
    const blob = new Uint8Array(32 + 124);
    blob.set(encodeFeltBlob(on), 0);
    blob.set(encodeFeltBlob(off), 32);
    const index = 17;
    const z = 100n;
    const expected = openingMaskAt(commit, index, defaultInternalHash(), z);
    const body = cashAssemblyToBin(SCALAR_MUL_FAST);
    if (typeof body === "string") throw new Error(body);
    const defineSmul = `<0x${Buffer.from(body).toString("hex")}> <2> OP_DEFINE`;
    const lock = cashAssemblyToBin(`
${defineSmul}
${openingMaskAtBlobAsm()}
<${expected.toString()}>
OP_NUMEQUAL
`);
    if (typeof lock === "string") throw new Error(lock);
    const ev = evalPadded(
      lock,
      Uint8Array.of(...pushData(blob), ...pushNum(BigInt(index)), ...pushNum(z)),
    );
    assert.equal(ev.accepted, true, ev.error ?? `blob R=${expected}`);
  });

  it("slot R redeem stays under 10 KB", () => {
    const asm = slotRCqzAsm(0);
    const bin = cashAssemblyToBin(asm);
    if (typeof bin === "string") throw new Error(bin);
    assert.ok(bin.length <= UNLOCKING_MAX_BYTES, `slotR redeem ${bin.length}`);
    assert.ok(compileSlotsKernel(0).length <= UNLOCKING_MAX_BYTES, `slots kernel ${compileSlotsKernel(0).length}`);
    assert.ok(compileSlotsKernel(SLOT_KERNEL_COUNT - 1).length <= UNLOCKING_MAX_BYTES);
    console.log(`slotR redeem ${bin.length} slots0 ${compileSlotsKernel(0).length}`);
  });

  it("isolated R at FS slot 0 matches JS openingMaskAt", () => {
    const { packed, r } = mix();
    const ok = evalPadded(compileRAtSlot0Lock(r), pushData(packed));
    assert.equal(ok.accepted, true, ok.error ?? `R=${r}`);
    const bad = evalPadded(compileRAtSlot0Lock((r + 1n) % 2147483647n), pushData(packed));
    assert.equal(bad.accepted, false, "wrong R must fail");
  });

  it("isolated N = C(z) at FS slot 0 matches residual interpolant", () => {
    const { packed } = mix();
    const n0 =
      BigInt(packed[AIR_OFF_NTABLE]!) |
      (BigInt(packed[AIR_OFF_NTABLE + 1]!) << 8n) |
      (BigInt(packed[AIR_OFF_NTABLE + 2]!) << 16n) |
      (BigInt(packed[AIR_OFF_NTABLE + 3]!) << 24n);
    const ok = evalPadded(compileNFromTSlot0Lock(n0), pushData(packed));
    assert.equal(ok.accepted, true, ok.error ?? `N=${n0}`);
    const bad = evalPadded(compileNFromTSlot0Lock((n0 + 1n) % 2147483647n), pushData(packed));
    assert.equal(bad.accepted, false, "wrong N must fail");
  });

  it("fused slot 0 on peeled commit/qn/idx accepts and rejects mutated q, n, or commit", () => {
    const { d, packed } = mix();
    const commit = packed.subarray(AIR_OFF_OPEN_MASK, AIR_OFF_OPEN_MASK + 32);
    const q24 = packed.subarray(AIR_OFF_QTABLE, AIR_OFF_QTABLE + 24);
    const n24 = packed.subarray(AIR_OFF_NTABLE, AIR_OFF_NTABLE + 24);
    const qn48 = new Uint8Array(48);
    qn48.set(q24, 0);
    qn48.set(n24, 24);
    const idx = packed.subarray(AIR_OFF_IDX, AIR_OFF_IDX + 12);
    const hexPush = (data: Uint8Array) => `<0x${Buffer.from(data).toString("hex")}>`;
    const defineFn = (asm: string, index: number, name: string): string => {
      const body = cashAssemblyToBin(asm);
      if (typeof body === "string") throw new Error(`${name}: ${body}`);
      return `${hexPush(body)}\n<${index}>\nOP_DEFINE`;
    };
    const buildLock = (slot: number) => {
      const bin = cashAssemblyToBin(`
${defineFn(SCALAR_MUL_FAST, 2, "fast")}
${defineFn(vanishingUnrolledAsm(VANISH_XS), 3, "vanish")}
${fusedRPrepAsm()}
<${slot}>
${slotRCqzBodyBlobAsm(2, 3, 0, 6)}
OP_2DROP
OP_DROP
OP_1
`);
      if (typeof bin === "string") throw new Error(bin);
      return bin;
    };
    const inner = Uint8Array.of(...pushData(commit), ...pushData(qn48), ...pushData(idx));
    const lock0 = buildLock(0);
    const ev = evalPadded(lock0, inner);
    assert.equal(ev.accepted, true, ev.error ?? "fused slot 0");
    for (let slot = 1; slot < 6; slot += 1) {
      const got = evalPadded(buildLock(slot), inner);
      assert.equal(got.accepted, true, got.error ?? `fused slot ${slot}`);
    }
    // Negative checks on an off-trace slot (Z != 0); on-trace (q - R) * 0 == n drops q and R.
    let offSlot = -1;
    for (let s = 0; s < 6; s += 1) {
      const qIdx = (idx[s * 2]! << 8) | idx[s * 2 + 1]!;
      if (nqzAt(d.statement, qIdx).z !== 0n) {
        offSlot = s;
        break;
      }
    }
    assert.ok(offSlot >= 0, "expected at least one off-trace slot in 0..5");
    const offLock = buildLock(offSlot);
    const badQ = new Uint8Array(qn48);
    badQ[offSlot * 4]! ^= 1;
    assert.equal(
      evalPadded(offLock, Uint8Array.of(...pushData(commit), ...pushData(badQ), ...pushData(idx))).accepted,
      false,
      `mutated qTable[${offSlot}] must fail fused slot ${offSlot}`,
    );
    const badN = new Uint8Array(qn48);
    badN[24 + offSlot * 4]! ^= 1;
    assert.equal(
      evalPadded(offLock, Uint8Array.of(...pushData(commit), ...pushData(badN), ...pushData(idx))).accepted,
      false,
      `mutated nTable[${offSlot}] must fail fused slot ${offSlot}`,
    );
    const badCommit = new Uint8Array(commit);
    badCommit[0]! ^= 1;
    assert.equal(
      evalPadded(offLock, Uint8Array.of(...pushData(badCommit), ...pushData(qn48), ...pushData(idx))).accepted,
      false,
      `mutated viewingCommit must fail fused slot ${offSlot}`,
    );
  });

  it("honest (q−R)·Z equals packed booleanity C", () => {
    const { packed } = mix();
    const ok = evalPadded(compileSlotRCqzLock(0), pushData(packed));
    assert.equal(ok.accepted, true, ok.error ?? "honest slot R");
  });

  it("cooked viewing-commit rejects (R mismatch)", () => {
    const { packed } = mix();
    const cooked = new Uint8Array(packed);
    cooked[AIR_OFF_OPEN_MASK] ^= 0xff;
    const ev = evalPadded(compileSlotRCqzLock(0), pushData(cooked));
    assert.equal(ev.accepted, false, "commit flip must fail R check");
  });

  it("cooked qTable rejects even if nTable is recooked to match masked C=QZ", () => {
    const { packed, nqz, r } = mix();
    if (nqz.z === 0n) return;
    const cooked = new Uint8Array(packed);
    const qPrime = (nqz.q + r + 1n) % 2147483647n;
    const nPrime = (qPrime * nqz.z) % 2147483647n;
    cooked.set(encodeLe(qPrime), AIR_OFF_QTABLE);
    cooked.set(encodeLe(nPrime), AIR_OFF_NTABLE);
    const ev = evalPadded(compileSlotRCqzLock(0), pushData(cooked));
    assert.equal(ev.accepted, false, "masked-consistent recook of Q/N must still fail independent N");
  });
});
