/**
 * Silent-spend query kernels:
 * - Q1 verifies Merkle openings of the query record.
 * - QDA/QDB recompute DEEP partial sums and bind them to the deep carrier.
 * - Q2 (separate file) checks FRI folds; it also adds the two partials and
 *   checks the layer-0 opening.
 */
import { SILENT_FIXED_ROOT } from "./fixedRoot.ts";
import { generatorCm } from "./fastfield.ts";
import { FRI_LAYER_SIZES } from "./fri.ts";
import {
  DATA_A_HEADER_INPUT,
  DATA_B_HEADER_INPUT,
  DEEP_SPLIT_A,
  DEEP_SPLIT_B,
  DEEP_SPLIT_D,
  DEEP_SPLIT_E,
  GROUP0_SPLIT,
  GROUP_LENGTHS,
  QUERY_DEEP_BYTES,
  GROUP_OFFSETS,
  HEADER_B_LEN,
  HEADER_B_OFF_DELTA_POWS,
  HEADER_B_OFF_DESC,
  HEADER_B_OFF_VJ,
  HEADER_B_OFF_ZJ,
  QUERY_DEEP_BASE,
  QUERY_INDEX_INPUT,
  QUERY_PAIR_STRIDE,
  QUERY_Q1_BASE,
  QUERY_QG0_BASE,
  QUERY_QDA_BASE,
  QUERY_QDB_BASE,
  QUERY_QDD_BASE,
  QUERY_QDE_BASE,
  QUERY_QDC_BASE,
  QUERY_RECORD_BASE,
  WEIGHT_CHUNKS,
  pushDataRaw,
} from "./layout.ts";
import {
  QUERY_FIXED_PATH_LEN,
  QUERY_FIXED_ROW_LEN,
  QUERY_QUOT_PATH_LEN,
  QUERY_QUOT_ROW_LEN,
  QUERY_RECORD_BYTES,
  QUERY_TRACE_PATH_LEN,
  QUERY_TRACE_ROW_LEN,
  QUERY_TRACE_ROW_OFF,
  carrierDataOps,
} from "./script-io.ts";
import { FN_Q, compileAsm, packK, packCm31, pushBytes, silentQ1Defs, StackExprBuilder } from "./script.ts";

const N = FRI_LAYER_SIZES[0];

function packedZero(): bigint {
  return packK([0n, 0n, 0n, 0n]);
}

function domainBasePacked(): { acc: bigint; base: bigint } {
  const g2N = generatorCm(2 * N);
  const gN = generatorCm(N);
  return { acc: packCm31(g2N[0], g2N[1]), base: packCm31(gN[0], gN[1]) };
}

export type KernelBuildResult = { asm: string; compiled: Uint8Array };

function bindQueryIndex(b: StackExprBuilder, base: number): { qi: string; rec: string; idxNum: string } {
  const inputIdx = b.emit("OP_INPUTINDEX")[0]!;
  const qi = b.emitOn(inputIdx, `<${base}> OP_SUB <${QUERY_PAIR_STRIDE}> OP_DIV`, 1)[0]!;
  const recUnlock = b.emitOn(qi, `<${QUERY_RECORD_BASE}> OP_ADD OP_INPUTBYTECODE`, 1)[0]!;
  const rec = b.emitOn(recUnlock, carrierDataOps(QUERY_RECORD_BYTES), 1)[0]!;
  const idxBytes = b.emitOn(rec, `<${QUERY_TRACE_ROW_OFF}> OP_SPLIT OP_DROP`, 1)[0]!;
  const idxNum = b.emitOn(idxBytes, "OP_REVERSEBYTES OP_BIN2NUM", 1)[0]!;
  const qidxUnlock = b.emit(`<${QUERY_INDEX_INPUT}> OP_INPUTBYTECODE`)[0]!;
  const qidxBody = b.emitOn(qidxUnlock, carrierDataOps(108), 1)[0]!;
  const qoff = b.emitOn(qi, "<4> OP_MUL", 1)[0]!;
  const expectIdxBytes = b.emitOn2(qidxBody, qoff, "OP_SPLIT OP_NIP <4> OP_SPLIT OP_DROP", 1)[0]!;
  const expectIdx = b.emitOn(expectIdxBytes, "OP_REVERSEBYTES OP_BIN2NUM", 1)[0]!;
  b.verifyEq(idxNum, expectIdx);
  return { qi, rec, idxNum };
}

function splitRecord(b: StackExprBuilder, rec: string) {
  const afterIdx = b.emitOn(rec, `<${QUERY_TRACE_ROW_OFF}> OP_SPLIT OP_NIP`, 1)[0]!;
  const [traceRow, afterTrace] = b.emitOn(afterIdx, `<${QUERY_TRACE_ROW_LEN}> OP_SPLIT`, 2);
  const [tracePath, afterTracePath] = b.emitOn(afterTrace!, `<${QUERY_TRACE_PATH_LEN}> OP_SPLIT`, 2);
  const [fixedRow, afterFixed] = b.emitOn(afterTracePath!, `<${QUERY_FIXED_ROW_LEN}> OP_SPLIT`, 2);
  const [fixedPath, afterFixedPath] = b.emitOn(afterFixed!, `<${QUERY_FIXED_PATH_LEN}> OP_SPLIT`, 2);
  const [quotRow, afterQuot] = b.emitOn(afterFixedPath!, `<${QUERY_QUOT_ROW_LEN}> OP_SPLIT`, 2);
  const [quotPath, friPart] = b.emitOn(afterQuot!, `<${QUERY_QUOT_PATH_LEN}> OP_SPLIT`, 2);
  return {
    traceRow: traceRow!,
    tracePath: tracePath!,
    fixedRow: fixedRow!,
    fixedPath: fixedPath!,
    quotRow: quotRow!,
    quotPath: quotPath!,
    friPart: friPart!,
  };
}

export function buildQ1KernelAsm(): KernelBuildResult {
  const b = new StackExprBuilder();
  b.stack = [];
  const { rec, idxNum } = bindQueryIndex(b, QUERY_Q1_BASE);
  const rows = splitRecord(b, rec);

  const dataAUnlock = b.emit(`<${DATA_A_HEADER_INPUT}> OP_INPUTBYTECODE`)[0]!;
  const dataA = b.emitOn(dataAUnlock, carrierDataOps(292), 1)[0]!;
  const [traceRoot, afterTraceRoot] = b.emitOn(dataA, "<32> OP_SPLIT", 2);
  const quotRoot = b.emitOn(afterTraceRoot!, "<32> OP_SPLIT OP_DROP", 1)[0]!;
  b.asm.push(pushBytes(SILENT_FIXED_ROOT));
  b.stack.push("$fixedRoot");

  b.callVoid([rows.traceRow, rows.tracePath, traceRoot!, idxNum], FN_Q.MERKLE_SINGLE);
  b.callVoid([rows.fixedRow, rows.fixedPath, "$fixedRoot", idxNum], FN_Q.MERKLE_SINGLE);
  b.callVoid([rows.quotRow, rows.quotPath, quotRoot, idxNum], FN_Q.MERKLE_SINGLE);

  b.finish([]);
  const asm = `${silentQ1Defs()}\n${b.asm.join("\n")}\nOP_1`;
  return { asm, compiled: compileAsm(asm) };
}

function buildDeepPartialAsm(base: number, groupStart: number, groupEnd: number, includeM: boolean, partialOff: number): KernelBuildResult {
  const b = new StackExprBuilder();
  b.stack = [];
  const { qi, rec, idxNum } = bindQueryIndex(b, base);
  const rows = splitRecord(b, rec);

  const { acc: g2N, base: gN } = domainBasePacked();
  const dq = b.callFn([b.constRef(g2N), b.constRef(gN), idxNum], FN_Q.CMPOW)[0]!;

  const hdrUnlock = b.emit(`<${DATA_B_HEADER_INPUT}> OP_INPUTBYTECODE`)[0]!;
  const hdr = b.emitOn(hdrUnlock, carrierDataOps(HEADER_B_LEN), 1)[0]!;
  const descBlob = b.emitOn(hdr, `<${HEADER_B_OFF_DESC}> OP_SPLIT OP_NIP`, 1)[0]!;
  const dpBlob = b.emitOn(hdr, `<${HEADER_B_OFF_DELTA_POWS}> OP_SPLIT OP_NIP <${13 * 36}> OP_SPLIT OP_DROP`, 1)[0]!;
  const zjBlob = b.emitOn(hdr, `<${HEADER_B_OFF_ZJ}> OP_SPLIT OP_NIP <${13 * 36}> OP_SPLIT OP_DROP`, 1)[0]!;
  const vjBlob = b.emitOn(hdr, `<${HEADER_B_OFF_VJ}> OP_SPLIT OP_NIP <${13 * 36}> OP_SPLIT OP_DROP`, 1)[0]!;

  let F: string;
  if (includeM) {
    const mBytes = b.emitOn(rows.traceRow, `<${QUERY_TRACE_ROW_LEN - 16}> OP_SPLIT OP_NIP`, 1)[0]!;
    F = b.callFn([mBytes], FN_Q.PACK16)[0]!;
  } else {
    F = b.constRef(packedZero());
  }

  for (let g = groupStart; g < groupEnd; g += 1) {
    const fullCount = GROUP_LENGTHS[g]!;
    const groupStartOff = GROUP_OFFSETS[g]!;
    const half = includeM && g === 0;
    const start = half ? groupStartOff + GROUP0_SPLIT : groupStartOff;
    const count = half ? fullCount - GROUP0_SPLIT : fullCount;
    const descSlice = b.emitOn(descBlob, `<${start}> OP_SPLIT OP_NIP <${count}> OP_SPLIT OP_DROP OP_REVERSEBYTES`, 1)[0]!;
    const chunks = WEIGHT_CHUNKS.filter((c) => c.group === g);
    let weights = "";
    for (let i = 0; i < chunks.length; i += 1) {
      const ch = chunks[i]!;
      const unlock = b.emit(`<${ch.input}> OP_INPUTBYTECODE`)[0]!;
      const data = b.emitOn(unlock, carrierDataOps(ch.dataLen), 1)[0]!;
      weights = i === 0 ? data : b.emitOn2(weights, data, "OP_CAT", 1)[0]!;
    }
    if (half) weights = b.emitOn(weights, `<${GROUP0_SPLIT * 36}> OP_SPLIT OP_NIP`, 1)[0]!;
    const zj = packedSlice(b, zjBlob, g);
    const Vj = packedSlice(b, vjBlob, g);
    const dp = packedSlice(b, dpBlob, g);
    let acc0: string;
    if (half) {
      const deepUnlock0 = b.emitOn(qi, `<${QUERY_DEEP_BASE}> OP_ADD OP_INPUTBYTECODE`, 1)[0]!;
      const deep0 = b.emitOn(deepUnlock0, carrierDataOps(QUERY_DEEP_BYTES), 1)[0]!;
      const g0Raw = b.emitOn(deep0, "<36> OP_SPLIT OP_DROP", 1)[0]!;
      acc0 = b.emitOn(g0Raw, "OP_BIN2NUM", 1)[0]!;
    } else {
      acc0 = b.constRef(packedZero());
    }
    const countName = b.constRef(BigInt(count));
    const Gj = b.callFn(
      [rows.quotRow, rows.fixedRow, rows.traceRow, countName, acc0, descSlice, weights],
      FN_Q.SUM_GROUP,
    )[0]!;
    const denom = b.ksubCall(dq, zj);
    const inv = b.callFn([denom], FN_Q.KINV)[0]!;
    const diff = b.ksubCall(Gj, Vj);
    const term = b.kmulCall(dp, b.kmulCall(diff, inv));
    F = b.kaddCall(F, term);
  }

  const deepUnlock = b.emitOn(qi, `<${QUERY_DEEP_BASE}> OP_ADD OP_INPUTBYTECODE`, 1)[0]!;
  const deep = b.emitOn(deepUnlock, carrierDataOps(QUERY_DEEP_BYTES), 1)[0]!;
  const expectRaw = b.emitOn(deep, `<${partialOff}> OP_SPLIT OP_NIP <36> OP_SPLIT OP_DROP`, 1)[0]!;
  const expect = b.emitOn(expectRaw, "OP_BIN2NUM", 1)[0]!;
  b.verifyEq(F, expect);

  b.finish([]);
  const asm = `${silentQ1Defs()}\n${b.asm.join("\n")}\nOP_1`;
  return { asm, compiled: compileAsm(asm) };
}

export function buildQg0KernelAsm(): KernelBuildResult {
  const b = new StackExprBuilder();
  b.stack = [];
  const { qi, rec } = bindQueryIndex(b, QUERY_QG0_BASE);
  const rows = splitRecord(b, rec);
  const hdrUnlock = b.emit(`<${DATA_B_HEADER_INPUT}> OP_INPUTBYTECODE`)[0]!;
  const hdr = b.emitOn(hdrUnlock, carrierDataOps(HEADER_B_LEN), 1)[0]!;
  const descBlob = b.emitOn(hdr, `<${HEADER_B_OFF_DESC}> OP_SPLIT OP_NIP`, 1)[0]!;
  const descSlice = b.emitOn(descBlob, `<${GROUP0_SPLIT}> OP_SPLIT OP_DROP OP_REVERSEBYTES`, 1)[0]!;
  const ch = WEIGHT_CHUNKS.find((c) => c.group === 0)!;
  const unlock = b.emit(`<${ch.input}> OP_INPUTBYTECODE`)[0]!;
  const weightsFull = b.emitOn(unlock, carrierDataOps(ch.dataLen), 1)[0]!;
  const weights = b.emitOn(weightsFull, `<${GROUP0_SPLIT * 36}> OP_SPLIT OP_DROP`, 1)[0]!;
  const acc0 = b.constRef(packedZero());
  const countName = b.constRef(BigInt(GROUP0_SPLIT));
  const G = b.callFn(
    [rows.quotRow, rows.fixedRow, rows.traceRow, countName, acc0, descSlice, weights],
    FN_Q.SUM_GROUP,
  )[0]!;
  const deepUnlock = b.emitOn(qi, `<${QUERY_DEEP_BASE}> OP_ADD OP_INPUTBYTECODE`, 1)[0]!;
  const deep = b.emitOn(deepUnlock, carrierDataOps(QUERY_DEEP_BYTES), 1)[0]!;
  const expectRaw = b.emitOn(deep, "<36> OP_SPLIT OP_DROP", 1)[0]!;
  const expect = b.emitOn(expectRaw, "OP_BIN2NUM", 1)[0]!;
  b.verifyEq(G, expect);
  b.finish([]);
  const asm = `${silentQ1Defs()}\n${b.asm.join("\n")}\nOP_1`;
  return { asm, compiled: compileAsm(asm) };
}

export function buildQdaKernelAsm(): KernelBuildResult {
  return buildDeepPartialAsm(QUERY_QDA_BASE, 0, DEEP_SPLIT_A, true, 36);
}

export function buildQdbKernelAsm(): KernelBuildResult {
  return buildDeepPartialAsm(QUERY_QDB_BASE, DEEP_SPLIT_A, DEEP_SPLIT_B, false, 72);
}

export function buildQddKernelAsm(): KernelBuildResult {
  return buildDeepPartialAsm(QUERY_QDD_BASE, DEEP_SPLIT_B, DEEP_SPLIT_D, false, 108);
}

export function buildQdeKernelAsm(): KernelBuildResult {
  return buildDeepPartialAsm(QUERY_QDE_BASE, DEEP_SPLIT_D, DEEP_SPLIT_E, false, 144);
}

export function buildQdcKernelAsm(): KernelBuildResult {
  return buildDeepPartialAsm(QUERY_QDC_BASE, DEEP_SPLIT_E, GROUP_LENGTHS.length, false, 180);
}

function packedSlice(b: StackExprBuilder, blob: string, index: number): string {
  const raw = b.emitOn(blob, `<${index * 36}> OP_SPLIT OP_NIP <36> OP_SPLIT OP_DROP`, 1)[0]!;
  return b.emitOn(raw, "OP_BIN2NUM", 1)[0]!;
}

export function q1Unlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQ1KernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

export function qg0Unlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQg0KernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

export function qdaUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQdaKernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

export function qdbUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQdbKernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

export function qddUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQddKernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

export function qdeUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQdeKernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

export function qdcUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQdcKernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}
