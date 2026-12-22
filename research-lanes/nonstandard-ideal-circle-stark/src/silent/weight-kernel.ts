/**
 * Weight-carrier kernels (one per claim group, inputs WEIGHT_BASE+0..12).
 * Each input's unlocking carries that group's packed36 weight blob and the
 * group's redeem script. The script verifies:
 *   - weight_k = gamma^k for every claim in the group;
 *   - V_g = sum_k weight_k * claim_k equals header-B V_j[g].
 */
import {
  DATA_A_CLAIM_BASE,
  DATA_A_CLAIM_CNT_PER_CHUNK,
  DATA_A_CLAIM_CHUNKS,
  DATA_A_LAST_CLAIM_CHUNK_COUNT,
  DATA_A_QT_INPUT,
  DATA_B_HEADER_INPUT,
  GROUP_LENGTHS,
  GROUP_OFFSETS,
  HEADER_B_LEN,
  HEADER_B_OFF_GAMMA,
  HEADER_B_OFF_VJ,
  pushDataRaw,
} from "./layout.ts";
import { carrierDataOps } from "./script-io.ts";
import { StackVm } from "./stack-vm.ts";
import { concatBytes } from "../pool/bytes.ts";
import { encodeK4List } from "./fri.ts";
import type { SilentProof } from "./proof.ts";
import {
  FN_Q,
  KADD_BODY,
  KINV_BODY,
  KMUL_BODY,
  KRED_BODY,
  KSCALE_BODY,
  KSUB_BODY,
  PACK16_BODY,
  compileAsm,
  defineFn,
  pushNum,
  pushBytes,
} from "./script.ts";

function chunkLen(c: number): number {
  const count = c === DATA_A_CLAIM_CHUNKS - 1 ? DATA_A_LAST_CLAIM_CHUNK_COUNT : DATA_A_CLAIM_CNT_PER_CHUNK;
  return count * 16;
}

function loadChunkAsm(c: number): string {
  return `<${DATA_A_CLAIM_BASE + c}> OP_INPUTBYTECODE\n${carrierDataOps(chunkLen(c))}`;
}

function claimBlobAsm(group: number): string {
  const len = GROUP_LENGTHS[group]!;
  if (group === 0) {
    // Claims 0..172 (chunks 0..5) followed by 4 qt samples.
    const parts: string[] = [];
    for (let c = 0; c <= 5; c += 1) {
      if (c > 0) parts.push(`${loadChunkAsm(c)}\nOP_CAT`);
      else parts.push(loadChunkAsm(c));
    }
    // Drop trailing part of chunk 5 beyond 173*16 = 2768 bytes.
    parts.push("<2768> OP_SPLIT OP_DROP");
    parts.push(`${loadChunkAsm16Qt()}\nOP_CAT`);
    return parts.join("\n");
  }
  const start = GROUP_OFFSETS[group]! - 4;
  const end = start + len;
  const c0 = Math.floor(start / 32);
  const c1 = Math.floor((end - 1) / 32);
  const base = c0 * 32;
  const parts: string[] = [];
  for (let c = c0; c <= c1; c += 1) {
    if (c > c0) parts.push(`${loadChunkAsm(c)}\nOP_CAT`);
    else parts.push(loadChunkAsm(c));
  }
  parts.push(`<${(start - base) * 16}> OP_SPLIT OP_NIP`);
  parts.push(`<${len * 16}> OP_SPLIT OP_DROP`);
  return parts.join("\n");
}

function loadChunkAsm16Qt(): string {
  return `<${DATA_A_QT_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(64)}`;
}

function headerSlicePackedAsm(off: number): string {
  return `<${DATA_B_HEADER_INPUT}> OP_INPUTBYTECODE
${carrierDataOps(HEADER_B_LEN)}
<${off}> OP_SPLIT OP_NIP <36> OP_SPLIT OP_DROP
OP_BIN2NUM`;
}

function defs(): string {
  return [
    defineFn(PACK16_BODY, FN_Q.PACK16),
    defineFn(KRED_BODY, FN_Q.KRED),
    defineFn(KMUL_BODY, FN_Q.KMUL),
  ].join("\n");
}

const weightCache = new Map<number, { asm: string; compiled: Uint8Array }>();
export function buildWeightKernelAsm(group: number): { asm: string; compiled: Uint8Array } {
  const cached = weightCache.get(group);
  if (cached) return cached;
  const L = GROUP_LENGTHS[group]!;
  const setup = new StackVm();
  // Unlocking has push(weights) || push(claims) || push(redeem): stack [weights, claims].
  setup.stack = ["$initW", "$initC"];
  // Check exact claims blob size.
  {
    const sz = setup.op("OP_SIZE", 1, 2);
    const cKeep = sz[0]!;
    const cSize = sz[1]!;
    const wantC = setup.pushRaw(pushNum(BigInt(L * 16)))[0]!;
    setup.opArgs([cSize, wantC], "OP_NUMEQUALVERIFY", 0);
  }
  // Check exact weights blob size (on a copy so stack order stays [weights, claims]).
  {
    const wc = setup.pick(setup.stack[0]!);
    void wc;
    const sz = setup.op("OP_SIZE", 1, 2);
    const wKeep = sz[0]!;
    const wSize = sz[1]!;
    const wantW = setup.pushRaw(pushNum(BigInt(L * 36)))[0]!;
    setup.opArgs([wSize, wantW], "OP_NUMEQUALVERIFY", 0);
    // Consume the copied weights entry and keep the original at bottom.
    setup.opArgs([wKeep], "OP_DROP", 0);
  }
  const wName = setup.stack[0]!;
  const cOwn = setup.stack[1]!;
  // Bind claims blob to the canonical Data A claim carriers.
  const canon = setup.pushRaw(claimBlobAsm(group))[0]!;
  const cCopy = setup.pick(cOwn);
  setup.opArgs([canon, cCopy], "OP_EQUALVERIFY", 0);
  void wName;
  setup.pushRaw(headerSlicePackedAsm(HEADER_B_OFF_VJ + group * 36)); // expected Vj
  setup.pushRaw(headerSlicePackedAsm(HEADER_B_OFF_GAMMA)); // gamma
  setup.pushRaw("OP_1"); // gammaPow
  setup.pushRaw("OP_0"); // Vsum
  setup.pushRaw(pushNum(BigInt(L))); // counter
  const setupAsm = setup.asm.join("\n");
  const frame0 = [...setup.stack];
  if (frame0.length !== 7) throw new Error("weight frame");

  // Loop body over the same fixed 7-entry frame:
  // [weightsRest, claimsRest, expected, gamma, gammaPow, Vsum, counter].
  const b = new StackVm();
  b.stack = [...frame0];
  const [W, C, E, G, GP, VS, K] = frame0 as [string, string, string, string, string, string, string];
  void E; void G;
  // Split weight 36B consuming the old W entry.
  b.moveToTop(W);
  const wp = b.op("<36> OP_SPLIT", 1, 2); // prefix weight36, suffix W_rest
  const w36 = wp[0]!;
  const wRest = wp[1]!;
  b.moveToTop(w36);
  const wNum = b.op("OP_BIN2NUM", 1, 1)[0]!;
  // Verify wNum == gammaPow.
  const wCmp = b.pick(wNum);
  const gpCmp = b.pick(GP);
  b.opArgs([wCmp, gpCmp], "OP_NUMEQUALVERIFY", 0);
  // newGP = gamma * gammaPow.
  const gPick = b.pick(G);
  const gpPick = b.pick(GP);
  const newGP = b.callArgs([gPick, gpPick], FN_Q.KMUL);
  // Split claim 16B consuming the old C entry.
  b.moveToTop(C);
  const cp = b.op("<16> OP_SPLIT", 1, 2);
  const c16 = cp[0]!;
  const cRest = cp[1]!;
  const cPack = b.callArgs([c16], FN_Q.PACK16);
  const term = b.callArgs([wNum, cPack], FN_Q.KMUL);
  const vsPick = b.pick(VS);
  const newVS = b.opArgs([vsPick, term], "OP_ADD")[0]!;
  // new counter = K - 1.
  const kPick = b.pick(K);
  const one = b.pushRaw("OP_1")[0]!;
  const newK = b.opArgs([kPick, one], "OP_SUB")[0]!;
  // Unchanged expected and gamma copies.
  const newE = b.pick(E);
  const newG = b.pick(G);
  // Rebuild frame on top in order [W,C,E,G,GP,VS,K].
  for (const e of [wRest, cRest, newE, newG, newGP, newVS, newK]) b.moveToTop(e);
  const newFrame = [wRest, cRest, newE, newG, newGP, newVS, newK];
  b.dropAllExcept(new Set(newFrame));
  // Reorder check: moveToTop in sequence guarantees top order matches newFrame,
  // but dropAllExcept preserves relative order; ensure exact order.
  const finalOrder = b.stack.slice(-7);
  for (let i = 0; i < 7; i += 1) if (finalOrder[i] !== newFrame[i]) throw new Error(`weight frame order ${i}`);
  // Exit flag: counter == 0.
  const flag = b.pushRaw("<0> OP_PICK <0> OP_NUMEQUAL")[0]!;
  const bodyAsm = b.asm.join("\n");
  // OP_UNTIL consumes flag; remove from tracked stack.
  b.stack.pop();
  if (b.stack.length !== 7) throw new Error("weight body stack "+b.stack.length+" frame0="+JSON.stringify(frame0)+" new="+JSON.stringify(newFrame)+" stack="+JSON.stringify(b.stack));
  const [W2, C2, E2, G2, GP2, VS2, K2] = b.stack as [string, string, string, string, string, string, string];
  void W2; void C2; void G2; void K2;
  // Post-loop: canonicalize Vsum and compare with expected Vj.
  b.asm = [];
  const vsCanon = b.callArgs([b.pick(VS2)], FN_Q.KRED);
  const eCmp = b.pick(E2);
  const vCmp = b.pick(vsCanon);
  void GP2;
  b.opArgs([eCmp, vCmp], "OP_NUMEQUALVERIFY", 0);
  const finishedBody = b.finishWithTrue(true);
  const full = `${setupAsm}
OP_BEGIN
${bodyAsm}
OP_UNTIL
${finishedBody}`;
  const asm = `${defs()}\n${full}`;
  const out = { asm, compiled: compileAsm(asm) };
  weightCache.set(group, out);
  return out;
}

export function groupClaimsBytes(proof: SilentProof, group: number): Uint8Array {
  const claims = encodeK4List(proof.claims);
  const L = GROUP_LENGTHS[group]!;
  if (group === 0) {
    return concatBytes(claims.slice(0, 173 * 16), encodeK4List(proof.qtSamples));
  }
  const start = GROUP_OFFSETS[group]! - 4;
  return new Uint8Array(claims.slice(start * 16, (start + L) * 16));
}

export function weightKernelUnlocking(
  group: number,
  weightData: Uint8Array,
  claimsData: Uint8Array,
): { unlock: Uint8Array; redeem: Uint8Array; compiled: Uint8Array } {
  const { compiled } = buildWeightKernelAsm(group);
  // Unlocking: push(weightsData) || push(claimsData) || push(redeem).
  const unlock = new Uint8Array([...pushDataRaw(weightData), ...pushDataRaw(claimsData), ...pushDataRaw(compiled)]);
  return { unlock, redeem: compiled, compiled };
}
