/**
 * Final AIR kernel: checks sum(shard partials) = Z_T(z) Q(z), with
 * Z_T(z) = z^{T/2} + z^{-T/2} and Q(z) = z^{-T} sum_i z^{i*3T/4} qt_i(z).
 */
import {
  AIR_PARTIALS_BYTES,
  AIR_PARTIALS_INPUT,
  DATA_A_QT_INPUT,
  DATA_B_HEADER_INPUT,
  HEADER_B_LEN,
  pushDataRaw,
} from "./layout.ts";
import { AIR_SHARD_CONSTRAINTS } from "./air-shards.ts";
import { carrierDataOps } from "./script-io.ts";
import { StackVm } from "./stack-vm.ts";
import { FN_Q, compileAsm } from "./script.ts";

export function buildAirFinalAsm(): { asm: string; compiled: Uint8Array } {
  const vm = new StackVm();
  const mul = (a: string, b: string): string => vm.callArgs([a, b], FN_Q.KMUL);
  const add = (a: string, b: string): string => vm.callArgs([a, b], FN_Q.KADD);
  const pmul = (a: string, b: string): string => vm.callArgs([vm.pick(a), vm.pick(b)], FN_Q.KMUL);
  const padd = (a: string, b: string): string => vm.callArgs([vm.pick(a), vm.pick(b)], FN_Q.KADD);

  // z from headerB offset 36.
  const hdr = vm.pushRaw(`<${DATA_B_HEADER_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(HEADER_B_LEN)}`)[0]!;
  const hp = vm.pick(hdr);
  const zBytes = vm.op("<36> OP_SPLIT OP_NIP <36> OP_SPLIT OP_DROP", 1, 1)[0]!;
  const z = vm.op("OP_BIN2NUM", 1, 1)[0]!;
  void hp; void zBytes;

  // qt samples from Data A qt carrier.
  const qtData = vm.pushRaw(`<${DATA_A_QT_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(64)}`)[0]!;
  const qt: string[] = [];
  {
    let rest = qtData;
    for (let i = 0; i < 3; i += 1) {
      const r = vm.pick(rest);
      const p = vm.op("<16> OP_SPLIT", 1, 2);
      const first = p[0]!;
      rest = p[1]!;
      void r;
      qt.push(vm.callArgs([first], FN_Q.PACK16));
    }
    const last = vm.pick(rest);
    qt.push(vm.callArgs([last], FN_Q.PACK16));
  }

  // Partials sum.
  const pdata = vm.pushRaw(`<${AIR_PARTIALS_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(AIR_PARTIALS_BYTES)}`)[0]!;
  const nShards = AIR_SHARD_CONSTRAINTS.length;
  let sumP: string | null = null;
  {
    let rest = pdata;
    for (let i = 0; i < nShards; i += 1) {
      const rp = vm.pick(rest);
      const parts = vm.op("<36> OP_SPLIT", 1, 2);
      const prefix = parts[0]!;
      const suffix = parts[1]!;
      void rp;
      rest = suffix;
      vm.moveToTop(prefix);
      const raw = vm.op("OP_BIN2NUM", 1, 1)[0]!;
      if (sumP === null) sumP = raw;
      else {
        const s: string = vm.opArgs([sumP, raw], "OP_ADD")[0]!;
        sumP = s;
      }
    }
  }
  const C = vm.callArgs([sumP!], FN_Q.KRED);

  // Q(z) and Z_T(z).
  const zInv = vm.callArgs([vm.pick(z)], FN_Q.KINV);
  const zPows: string[] = [z];
  for (let i = 1; i <= 12; i += 1) {
    const prev = zPows[i - 1]!;
    zPows.push(pmul(prev, prev));
  }
  const ziPows: string[] = [zInv];
  for (let i = 1; i <= 12; i += 1) {
    const prev = ziPows[i - 1]!;
    ziPows.push(pmul(prev, prev));
  }
  // z^4096 = zPows[12]; z^2048 = zPows[11]; z^1024 = zPows[10]
  const z2048 = zPows[11]!;
  const z1024 = zPows[10]!;
  const zi2048 = ziPows[11]!;
  const zi4096 = ziPows[12]!;
  const step = pmul(z2048, z1024); // z^3072
  let sPow = qt[3]!;
  for (let i = 2; i >= 0; i -= 1) {
    const prod = pmul(step, sPow);
    sPow = padd(prod, qt[i]!);
  }
  const Q = pmul(sPow, zi4096);
  const ZT = padd(z2048, zi2048);
  const rhs = pmul(ZT, Q);
  const c1 = vm.pick(C);
  const r1 = vm.pick(rhs);
  vm.op("OP_NUMEQUALVERIFY", 2, 0);
  const body = vm.finishWithTrue(true);
  const asm = `${finalDefs()}\n${body}`;
  return { asm, compiled: compileAsm(asm) };
}

export function finalDefs(): string {
  return airFinalDefs();
}

import { defineFn, KADD_BODY, KINV_BODY, KMUL_BODY, KRED_BODY, PACK16_BODY } from "./script.ts";
function airFinalDefs(): string {
  return [
    defineFn(PACK16_BODY, FN_Q.PACK16),
    defineFn(KRED_BODY, FN_Q.KRED),
    defineFn(KMUL_BODY, FN_Q.KMUL),
    defineFn(KADD_BODY, FN_Q.KADD),
    defineFn(KINV_BODY, FN_Q.KINV),
  ].join("\n");
}

export function airFinalUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildAirFinalAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

