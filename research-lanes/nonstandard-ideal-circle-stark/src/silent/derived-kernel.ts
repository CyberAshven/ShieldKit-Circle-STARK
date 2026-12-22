/**
 * Derived header-B binding kernel:
 * - counts||descriptors hash equals the canonical descriptor hash;
 * - deltaPows[j] = delta^j (j=0..12);
 * - zj[j] = z * g_T^{offset_j} (j=0..12).
 */
import {
  DATA_B_HEADER_INPUT,
  GROUP_LENGTHS,
  HEADER_B_LEN,
  HEADER_B_OFF_DELTA,
  HEADER_B_OFF_DELTA_POWS,
  HEADER_B_OFF_Z,
  HEADER_B_OFF_ZJ,
  pushDataRaw,
} from "./layout.ts";
import { carrierDataOps } from "./script-io.ts";
import { StackVm } from "./stack-vm.ts";
import { buildClaimGroups } from "./deep.ts";
import { SILENT_T } from "./sha-trace.ts";
import { cmPowNum, generatorCm } from "./fastfield.ts";
import { sha256 } from "../pool/bytes.ts";
import {
  CMPOW_BODY,
  FN_Q,
  KADD_BODY,
  KSCALE_BODY,
  KMUL_BODY,
  KRED_BODY,
  KSUB_BODY,
  PACK16_BODY,
  compileAsm,
  defineFn,
  packCm31,
  pushNum,
} from "./script.ts";

export function canonicalDescriptorHash(): Uint8Array {
  const groups = buildClaimGroups();
  const counts = new Uint8Array(26);
  for (let i = 0; i < 13; i += 1) {
    counts[2 * i] = GROUP_LENGTHS[i]! & 0xff;
    counts[2 * i + 1] = GROUP_LENGTHS[i]! >> 8;
  }
  const desc: number[] = [];
  for (const g of groups) for (const c of g.claims) desc.push(c.kind === "column" ? c.column : 200 + c.index);
  const tail = new Uint8Array(26 + desc.length);
  tail.set(counts, 0);
  tail.set(desc, 26);
  return sha256(tail);
}

function sliceBlob(vm: StackVm, blob: string, off: number, len: number): string {
  const copy = vm.pick(blob);
  void copy;
  return vm.op(`<${off}> OP_SPLIT OP_NIP <${len}> OP_SPLIT OP_DROP`, 1, 1)[0]!;
}

function packedFrom(vm: StackVm, bytes: string): string {
  vm.moveToTop(bytes);
  return vm.op("OP_BIN2NUM", 1, 1)[0]!;
}

export function buildDerivedKernelAsm(): { asm: string; compiled: Uint8Array } {
  const vm = new StackVm();
  const hdr = vm.pushRaw(`<${DATA_B_HEADER_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(HEADER_B_LEN)}`)[0]!;
  const deltaBytes = sliceBlob(vm, hdr, HEADER_B_OFF_DELTA, 36);
  const delta = packedFrom(vm, deltaBytes);
  const zBytes = sliceBlob(vm, hdr, HEADER_B_OFF_Z, 36);
  const z = packedFrom(vm, zBytes);
  const tail = sliceBlob(vm, hdr, 1656, 498);
  const tailHash = vm.op("OP_SHA256", 1, 1)[0]!;
  const wantHash = vm.pushRaw(`<0x${Buffer.from(canonicalDescriptorHash()).toString("hex")}>`)[0]!;
  vm.opArgs([tailHash, wantHash], "OP_EQUALVERIFY", 0);

  // deltaPows.
  const dpBlob = sliceBlob(vm, hdr, HEADER_B_OFF_DELTA_POWS, 13 * 36);
  let restDp = dpBlob;
  let dp = vm.pushRaw(pushNum(1n))[0]!;
  for (let j = 0; j < 13; j += 1) {
    const rp = vm.pick(restDp);
    void rp;
    const parts = vm.op("<36> OP_SPLIT", 1, 2);
    const prefix = parts[0]!;
    const suffix = parts[1]!;
    restDp = suffix;
    const got = packedFrom(vm, prefix);
    const a = vm.pick(got);
    const b = vm.pick(dp);
    vm.opArgs([a, b], "OP_NUMEQUALVERIFY", 0);
    if (j < 12) {
      const d = vm.pick(delta);
      dp = vm.callArgs([d, dp], FN_Q.KMUL);
    }
  }

  // zj = z * g_T^offset.
  const gT = generatorCm(SILENT_T);
  const offsets = [0, -1, -2, -3, -4, -5, -7, -8, -15, -16, -68, 144, 512];
  const zjBlob = sliceBlob(vm, hdr, HEADER_B_OFF_ZJ, 13 * 36);
  let restZj = zjBlob;
  for (let j = 0; j < 13; j += 1) {
    const rp = vm.pick(restZj);
    void rp;
    const parts = vm.op("<36> OP_SPLIT", 1, 2);
    const prefix = parts[0]!;
    const suffix = parts[1]!;
    restZj = suffix;
    const got = packedFrom(vm, prefix);
    const w = cmPowNum(gT, BigInt(offsets[j]!));
    const c = vm.pushRaw(pushNum(packCm31(w[0], w[1])))[0]!;
    const zp = vm.pick(z);
    const prod = vm.callArgs([zp, c], FN_Q.KMUL);
    const a = vm.pick(got);
    vm.opArgs([a, prod], "OP_NUMEQUALVERIFY", 0);
  }

  const defs = [
    defineFn(PACK16_BODY, FN_Q.PACK16),
    defineFn(KRED_BODY, FN_Q.KRED),
    defineFn(KMUL_BODY, FN_Q.KMUL),
  ].join("\n");
  const body = vm.finishWithTrue(true);
  const asm = `${defs}\n${body}`;
  return { asm, compiled: compileAsm(asm) };
}

export function derivedKernelUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildDerivedKernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}
