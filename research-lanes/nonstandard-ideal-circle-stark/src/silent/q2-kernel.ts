/**
 * Silent-spend FRI query kernel Q2 (one per query slot).
 *
 * Unlocking: push(redeem) only. Reads the query record from the paired Q1 input
 * (Q1 unlocking = push(record4040) || push(Q1 redeem)), the FRI roots and final
 * coefficients from the Data A header carrier, and lambdas from the Data B
 * header carrier. Verifies the three FRI coset Merkle openings, the three
 * arity-8 folds, and the final Laurent polynomial.
 */
import { defineFn, compileAsm, FN_Q, invoke, packK, packCm31, pushNum, silentQ2Defs, StackExprBuilder } from "./script.ts";
import { fneg, generatorCm, cmPowNum, fadd } from "./fastfield.ts";
import { FRI_LAYER_SIZES, encodeK4 } from "./fri.ts";
import {
  DATA_A_HEADER_INPUT,
  DATA_B_HEADER_INPUT,
  HEADER_B_OFF_LAMBDA,
  QUERY_INDEX_INPUT,
  QUERY_DEEP_BASE,
  QUERY_DEEP_BYTES,
  QUERY_PAIR_STRIDE,
  QUERY_Q2_BASE,
  QUERY_RECORD_BASE,
  pushDataRaw,
} from "./layout.ts";
import { QUERY_FRI_OFF, QUERY_RECORD_BYTES, carrierDataOps } from "./script-io.ts";

const N = FRI_LAYER_SIZES[0];
const N1 = FRI_LAYER_SIZES[1];
const N2 = FRI_LAYER_SIZES[2];
const N3 = FRI_LAYER_SIZES[3];
const FRI_PART_LEN = 1536;

function conjPacked(order: number, conjugate: boolean): bigint {
  const p = generatorCm(order);
  const y = conjugate ? fneg(p[1]) : p[1];
  return packCm31(p[0], y);
}

export type Q2BuildResult = { asm: string; compiled: Uint8Array };

export function buildQ2KernelAsm(debug = false): Q2BuildResult {
  let markN = 0;
  const b = new StackExprBuilder();
  b.stack = [];
  const mark = (): void => { if (debug) b.emit(`<${++markN}>`); };

  // Slot index from own physical input position.
  const inputIdx = b.emit("OP_INPUTINDEX")[0]!;
  const qi = b.emitOn(inputIdx, `<${QUERY_Q2_BASE}> OP_SUB <${QUERY_PAIR_STRIDE}> OP_DIV`, 1)[0]!;
  const recUnlock = b.emitOn(qi, `<${QUERY_RECORD_BASE}> OP_ADD OP_INPUTBYTECODE`, 1)[0]!;
  const rec = b.emitOn(recUnlock, carrierDataOps(QUERY_RECORD_BYTES), 1)[0]!;
  const friPart = b.emitOn(rec, `<${QUERY_FRI_OFF}> OP_SPLIT OP_NIP`, 1)[0]!;
  const friLen = b.emitOn(friPart, "OP_SIZE OP_NIP", 1)[0]!;
  b.verifyEq(friLen, b.constRef(BigInt(FRI_PART_LEN)));

  const deepUnlock = b.emitOn(qi, `<${QUERY_DEEP_BASE}> OP_ADD OP_INPUTBYTECODE`, 1)[0]!;
  const deep = b.emitOn(deepUnlock, carrierDataOps(QUERY_DEEP_BYTES), 1)[0]!;
  const afterG0 = b.emitOn(deep, "<36> OP_SPLIT OP_NIP", 1)[0]!;
  const [faRaw, restA] = b.emitOn(afterG0, "<36> OP_SPLIT", 2);
  const [fbRaw, restB] = b.emitOn(restA!, "<36> OP_SPLIT", 2);
  const [fdRaw, restD] = b.emitOn(restB!, "<36> OP_SPLIT", 2);
  const [feRaw, fDeepCRaw] = b.emitOn(restD!, "<36> OP_SPLIT", 2);
  const fa = b.emitOn(faRaw!, "OP_BIN2NUM", 1)[0]!;
  const fb = b.emitOn(fbRaw!, "OP_BIN2NUM", 1)[0]!;
  const fd = b.emitOn(fdRaw!, "OP_BIN2NUM", 1)[0]!;
  const fe = b.emitOn(feRaw!, "OP_BIN2NUM", 1)[0]!;
  const fDeepC = b.emitOn(fDeepCRaw!, "OP_BIN2NUM", 1)[0]!;
  const F = b.kaddCall(b.kaddCall(b.kaddCall(b.kaddCall(fa, fb), fd), fe), fDeepC);

  // Index bytes from the verified query-index carrier (shared with Q1).
  const qidxUnlock = b.emit(`<${QUERY_INDEX_INPUT}> OP_INPUTBYTECODE`)[0]!;
  const qidxBody = b.emitOn(qidxUnlock, carrierDataOps(108), 1)[0]!;
  const off = b.emitOn(qi, "<4> OP_MUL", 1)[0]!;
  const idxBytes = b.emitOn2(qidxBody, off, "OP_SPLIT OP_NIP <4> OP_SPLIT OP_DROP", 1)[0]!;
  const idxNum = b.emitOn(idxBytes, "OP_REVERSEBYTES OP_BIN2NUM", 1)[0]!;

  // Data A header carrier: friRoots [64..160), finalCoeffs [160..288).
  const dataAHeader = b.emit(`<${DATA_A_HEADER_INPUT}> OP_INPUTBYTECODE`)[0]!;
  const dataA = b.emitOn(dataAHeader, carrierDataOps(292), 1)[0]!;
  const afterPrefix = b.emitOn(dataA, "<64> OP_SPLIT OP_NIP", 1)[0]!; // starts at friRoots
  const [friRootsBlob, afterRoots] = b.emitOn(afterPrefix, "<96> OP_SPLIT", 2);
  const [root0, rootsRest] = b.emitOn(friRootsBlob!, "<32> OP_SPLIT", 2);
  const [root1, root2] = b.emitOn(rootsRest!, "<32> OP_SPLIT", 2);
  void afterRoots;

  // Final coefficients packed.
  const fcRaw: string[] = [];
  {
    let rest = afterRoots!;
    // afterRoots starts at finalCoeffs (128) + nonce(4)
    for (let i = 0; i < 7; i += 1) {
      const [c, r] = b.emitOn(rest, "<16> OP_SPLIT", 2);
      fcRaw.push(c!);
      rest = r!;
    }
    const c7 = b.emitOn(rest, "<16> OP_SPLIT OP_DROP", 1)[0]!;
    fcRaw.push(c7);
  }
  const fc = fcRaw.map((r) => b.callFn([r], FN_Q.PACK16)[0]!);

  // Lambdas from Data B header carrier at offset 144.
  const hdrUnlock = b.emit(`<${DATA_B_HEADER_INPUT}> OP_INPUTBYTECODE`)[0]!;
  const hdr = b.emitOn(hdrUnlock, carrierDataOps(2154), 1)[0]!;
  const hdrAfterPre = b.emitOn(hdr, `<${HEADER_B_OFF_LAMBDA}> OP_SPLIT OP_NIP`, 1)[0]!;
  const [lamBlob, hdrRest] = b.emitOn(hdrAfterPre, "<108> OP_SPLIT", 2);
  void hdrRest;
  const [lam1Raw, lamRest] = b.emitOn(lamBlob!, "<36> OP_SPLIT", 2);
  const [lam2Raw, lam3Raw] = b.emitOn(lamRest!, "<36> OP_SPLIT", 2);
  const lam1 = b.emitOn(lam1Raw!, "OP_BIN2NUM", 1)[0]!;
  const lam2 = b.emitOn(lam2Raw!, "OP_BIN2NUM", 1)[0]!;
  const lam3 = b.emitOn(lam3Raw!, "OP_BIN2NUM", 1)[0]!;

  // Split FRI part into 3 layers of (values128, path).
  const [vals0Blob, afterV0] = b.emitOn(friPart, "<128> OP_SPLIT", 2);
  const [path0, afterP0] = b.emitOn(afterV0!, "<480> OP_SPLIT", 2);
  const [vals1Blob, afterV1] = b.emitOn(afterP0!, "<128> OP_SPLIT", 2);
  const [path1, afterP1] = b.emitOn(afterV1!, "<384> OP_SPLIT", 2);
  const [vals2Blob, path2] = b.emitOn(afterP1!, "<128> OP_SPLIT", 2);

  const split8 = (blob: string): string[] => {
    const out: string[] = [];
    let rest = blob;
    for (let i = 0; i < 7; i += 1) {
      const [c, r] = b.emitOn(rest, "<16> OP_SPLIT", 2);
      out.push(c!);
      rest = r!;
    }
    out.push(rest);
    return out;
  };
  const raw0 = split8(vals0Blob!);
  const p0 = raw0.map((r) => b.callFn([r], FN_Q.PACK16)[0]!);
  const k0 = b.emitOn(idxNum, `<${N1}> OP_DIV`, 1)[0]!;
  const opened0 = b.dynamicPick(p0, k0);
  b.verifyEq(F, opened0);
  const raw1 = split8(vals1Blob!);
  const p1 = raw1.map((r) => b.callFn([r], FN_Q.PACK16)[0]!);
  const raw2 = split8(vals2Blob!);
  const p2 = raw2.map((r) => b.callFn([r], FN_Q.PACK16)[0]!);

  // Indices and blocks.
  const i0 = b.emitOn(idxNum, `<${N1}> OP_MOD`, 1)[0]!;
  const i1 = b.emitOn(i0, `<${N2}> OP_MOD`, 1)[0]!;
  const i2 = b.emitOn(i1, `<${N3}> OP_MOD`, 1)[0]!;
  const k1 = b.emitOn(i0, "<12> OP_RSHIFTNUM", 1)[0]!;
  const k2 = b.emitOn(i1, "<9> OP_RSHIFTNUM", 1)[0]!;

  const block0 = b.callFn([i0], FN_Q.BITREV)[0]!;
  const rev1 = b.callFn([i1], FN_Q.BITREV)[0]!;
  const block1 = b.emitOn(rev1, "<3> OP_RSHIFTNUM", 1)[0]!;
  const rev2 = b.callFn([i2], FN_Q.BITREV)[0]!;
  const block2 = b.emitOn(rev2, "<6> OP_RSHIFTNUM", 1)[0]!;

  const layerFold = (i: string, accOrder: number, baseOrder: number, lam: string, vals: string[]): string => {
    const accC = b.constRef(conjPacked(accOrder, true));
    const baseC = b.constRef(conjPacked(baseOrder, true));
    const zInv = b.callFn([accC, baseC, i], FN_Q.CMPOW)[0]!;
    return b.callFn([zInv, lam, ...vals], FN_Q.FOLD2)[0]!;
  };

  // Layer 0.
  mark();
  b.callVoid([...raw0, path0!, root0!, block0], FN_Q.MERKLE_BLOCK);
  mark();
  const folded1 = layerFold(i0, 2 * N, N, lam1, p0);
  const pick1 = b.dynamicPick(p1, k1);
  b.verifyEq(folded1, pick1);

  // Layer 1.
  b.callVoid([...raw1, path1!, root1!, block1], FN_Q.MERKLE_BLOCK);
  mark();
  const folded2 = layerFold(i1, 2 * N1, N1, lam2, p1);
  const pick2 = b.dynamicPick(p2, k2);
  b.verifyEq(folded2, pick2);

  // Layer 2.
  b.callVoid([...raw2, path2!, root2!, block2], FN_Q.MERKLE_BLOCK);
  mark();
  const folded3 = layerFold(i2, 2 * N2, N2, lam3, p2);

  // Final Laurent polynomial at w = g_{2*N3}^{2*i2+1}, exponents -4..3.
  const wAcc = b.constRef(conjPacked(2 * N3, false));
  const wBase = b.constRef(conjPacked(N3, false));
  const w = b.callFn([wAcc, wBase, i2], FN_Q.CMPOW)[0]!;
  const wiAcc = b.constRef(conjPacked(2 * N3, true));
  const wiBase = b.constRef(conjPacked(N3, true));
  const wInv = b.callFn([wiAcc, wiBase, i2], FN_Q.CMPOW)[0]!;
  const wInv2 = b.kmulCall(wInv, wInv);
  let pw = b.kmulCall(wInv2, wInv2);
  let acc = b.kmulCall(fc[0]!, pw);
  for (let i = 1; i < 8; i += 1) {
    pw = b.kmulCall(pw, w);
    const term = b.kmulCall(fc[i]!, pw);
    acc = b.looseAdd(acc, term);
  }
  mark();
  const accRed = b.kred(acc);
  mark();
  b.verifyEq(accRed, folded3);

  b.finish([]);
  const asm = `${silentQ2Defs()}\n${b.asm.join("\n")}\nOP_1`;
  return { asm, compiled: compileAsm(asm) };
}

export function q2Unlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQ2KernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

void encodeK4;
void fadd;
void invoke;
void defineFn;
void packK;
void pushNum;
