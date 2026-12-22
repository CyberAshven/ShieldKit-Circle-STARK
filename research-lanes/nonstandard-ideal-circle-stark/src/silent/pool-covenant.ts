/**
 * Silent-spend pool covenant (input 0).
 *
 * Unlocking: push(cm1) push(cm2) push(nf) push(notePath1) push(notePath2) push(redeem).
 * The nullifier-tree path (depth 128) lives in the pinned NF_PATH_INPUT carrier.
 * Output 0 carries the updated PAA1 commitment; output 1 pays withdraw to the
 * pinned payout lock. Inputs 1..TOTAL_INPUTS-1 are pinned by chunked hashes of
 * their UTXOBYTECODE.
 */
import {
  DATA_A_CLAIM_BASE,
  NF_PATH_INPUT,
  PUB_BYTES,
  PUB_INPUT,
  TOTAL_INPUTS,
  carrierUnlocking,
  pushDataRaw,
} from "./layout.ts";
import { carrierDataOps } from "./script-io.ts";
import { StackVm } from "./stack-vm.ts";
import { compileAsm, defineFn, pushBytes, pushNum } from "./script.ts";
import { concatBytes, sha256, ZERO32 } from "../pool/bytes.ts";
function hash256(data: Uint8Array): Uint8Array {
  return sha256(sha256(data));
}

const WALK_FN_INDEX = 30;

export const MERKLE_WALK_KEY_BODY = `
OP_BEGIN
  OP_SIZE OP_0 OP_GREATERTHAN
  OP_IF
    <32> OP_SPLIT OP_TOALTSTACK
    OP_OVER <2> OP_MOD
    OP_IF
      OP_SWAP OP_TOALTSTACK OP_SWAP OP_CAT OP_SHA256 OP_FROMALTSTACK OP_1 OP_RSHIFTNUM OP_FROMALTSTACK
    OP_ELSE
      OP_SWAP OP_TOALTSTACK OP_CAT OP_SHA256 OP_FROMALTSTACK OP_1 OP_RSHIFTNUM OP_FROMALTSTACK
    OP_ENDIF
    OP_0
  OP_ELSE
    OP_DROP OP_1
  OP_ENDIF
OP_UNTIL
OP_DROP
`;

export function zeroSubtreeRoots(depth: number): Uint8Array[] {
  const z: Uint8Array[] = [new Uint8Array(ZERO32)];
  for (let i = 0; i < depth; i += 1) z.push(sha256(concatBytes(z[i]!, z[i]!)));
  return z;
}

export function emptySparseRoot(): Uint8Array {
  return zeroSubtreeRoots(128)[128]!;
}

export function buildPoolCovenantAsm(args: {
  kernelLocks: readonly Uint8Array[];
  payoutLock: Uint8Array;
  totalInputs?: number;
  nfPathInput?: number;
}): { asm: string; compiled: Uint8Array } {
  const totalInputs = args.totalInputs ?? TOTAL_INPUTS;
  if (args.kernelLocks.length !== totalInputs - 1) throw new Error("pool lock list length");
  const vm = new StackVm();
  const names = ["cm1", "cm2", "nf", "p1", "p2"];
  vm.stack = [...names];
  const [cm1, cm2, nf, p1, p2] = names as [string, string, string, string, string];

  const checkSize = (entry: string, n: number): void => {
    const copy = vm.pick(entry);
    const parts = vm.op("OP_SIZE", 1, 2);
    const want = vm.pushRaw(pushNum(BigInt(n)))[0]!;
    vm.opArgs([parts[1]!, want], "OP_NUMEQUALVERIFY", 0);
    vm.opArgs([parts[0]!], "OP_DROP", 0);
    void copy;
  };
  const sliceEntry = (entry: string, off: number, len: number): string => {
    vm.pick(entry);
    return vm.op(`<${off}> OP_SPLIT OP_NIP <${len}> OP_SPLIT OP_DROP`, 1, 1)[0]!;
  };
  const toBeNum = (bytesEntry: string): string => {
    vm.moveToTop(bytesEntry);
    return vm.op("OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM", 1, 1)[0]!;
  };
  const convert = (entry: string, ops: string): string => {
    vm.pick(entry);
    return vm.op(ops, 1, 1)[0]!;
  };
  const cat = (a: string, b: string): string => vm.opArgs([a, b], "OP_CAT", 1)[0]!;
  const catCopy = (a: string, b: string): string => vm.opArgs([vm.pick(a), vm.pick(b)], "OP_CAT", 1)[0]!;
  const eqVerify = (a: string, b: string): void => {
    vm.opArgs([vm.pick(a), vm.pick(b)], "OP_EQUALVERIFY", 0);
  };
  const numEqVerify = (a: string, b: string): void => {
    vm.opArgs([vm.pick(a), vm.pick(b)], "OP_NUMEQUALVERIFY", 0);
  };

  // Sizes of witness fields.
  checkSize(cm1, 32);
  checkSize(cm2, 32);
  checkSize(nf, 32);
  checkSize(p1, 19 * 32);
  checkSize(p2, 19 * 32);

  // Basic tx / token shape.
  vm.emit(`OP_INPUTINDEX OP_0 OP_NUMEQUALVERIFY
OP_TXINPUTCOUNT <${totalInputs}> OP_NUMEQUALVERIFY
OP_TXOUTPUTCOUNT <2> OP_NUMEQUALVERIFY
OP_0 OP_OUTPUTBYTECODE OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY
OP_0 OP_OUTPUTTOKENCATEGORY OP_INPUTINDEX OP_UTXOTOKENCATEGORY OP_EQUALVERIFY
OP_0 OP_OUTPUTTOKENAMOUNT OP_INPUTINDEX OP_UTXOTOKENAMOUNT OP_NUMEQUALVERIFY
OP_0 OP_OUTPUTTOKENCOMMITMENT OP_SIZE OP_NIP <128> OP_NUMEQUALVERIFY
OP_INPUTINDEX OP_UTXOTOKENCOMMITMENT OP_SIZE OP_NIP <128> OP_NUMEQUALVERIFY`);

  const oldCommit = vm.pushRaw("OP_0 OP_UTXOTOKENCOMMITMENT")[0]!;
  const newCommit = vm.pushRaw("OP_0 OP_OUTPUTTOKENCOMMITMENT")[0]!;
  // Old commitment framing.
  const oldMagic = sliceEntry(oldCommit, 0, 4);
  eqVerify(oldMagic, vm.pushRaw(pushBytes(new TextEncoder().encode("PAA1")))[0]!);
  const oldVer = sliceEntry(oldCommit, 4, 4);
  eqVerify(oldVer, vm.pushRaw(pushBytes(Uint8Array.of(1, 0, 0, 0)))[0]!);
  const oldReserve = sliceEntry(oldCommit, 16, 8);
  eqVerify(oldReserve, vm.pushRaw(pushBytes(new Uint8Array(8)))[0]!);

  const oldPrefix = sliceEntry(oldCommit, 0, 8);
  const oldSeqBytes = sliceEntry(oldCommit, 8, 8);
  const oldDepBytes = sliceEntry(oldCommit, 24, 4);
  const oldWdBytes = sliceEntry(oldCommit, 28, 4);
  const oldInstance = sliceEntry(oldCommit, 32, 32);
  const oldNoteRoot = sliceEntry(oldCommit, 64, 32);
  const oldNfRoot = sliceEntry(oldCommit, 96, 32);
  const oldSeq = toBeNum(oldSeqBytes);
  const depNum = toBeNum(oldDepBytes);
  const wdOld = toBeNum(oldWdBytes);

  // Note-tree append verification (depth 19).
  const zero32 = vm.pushRaw(pushBytes(new Uint8Array(32)))[0]!;
  const walk = (leaf: string, key: string, path: string): string => {
    const l = vm.pick(leaf);
    const k = vm.pick(key);
    const p = vm.pick(path);
    return vm.callArgs([l, k, p], WALK_FN_INDEX);
  };
  const r1 = walk(zero32, depNum, p1);
  eqVerify(r1, oldNoteRoot);
  const mid = walk(cm1, depNum, p1);
  const one = vm.pushRaw("OP_1")[0]!;
  const depNext = vm.opArgs([vm.pick(depNum), vm.pick(one)], "OP_ADD", 1)[0]!;
  const r2 = walk(zero32, depNext, p2);
  eqVerify(r2, mid);
  const newNoteRoot = walk(cm2, depNext, p2);

  // Nullifier-tree insert is verified by the NF kernel input; read the new
  // nfRoot from output-0's commitment and bind it through the expected commit.
  const newNfRoot = sliceEntry(newCommit, 96, 32);
  void oldNfRoot;

  // Build expected new commitment.
  const seqNew = vm.opArgs([vm.pick(oldSeq), vm.pick(one)], "OP_ADD", 1)[0]!;
  const seqNewBytes = convert(seqNew, "<8> OP_NUM2BIN OP_REVERSEBYTES");
  const two = vm.pushRaw("<2>")[0]!;
  const depNew = vm.opArgs([vm.pick(depNum), two], "OP_ADD", 1)[0]!;
  const depNewBytes = convert(depNew, "<4> OP_NUM2BIN OP_REVERSEBYTES");
  const wdNew = vm.opArgs([vm.pick(wdOld), vm.pick(one)], "OP_ADD", 1)[0]!;
  const wdNewBytes = convert(wdNew, "<4> OP_NUM2BIN OP_REVERSEBYTES");
  const zero8 = vm.pushRaw(pushBytes(new Uint8Array(8)))[0]!;

  // Payout / pub carrier binding (needed for valueChange in seed).
  const pubData = vm.pushRaw(`<${PUB_INPUT}> OP_INPUTBYTECODE\n${carrierDataOps(PUB_BYTES)}`)[0]!;
  const pubSeed = sliceEntry(pubData, 0, 32);
  const pubRoot = sliceEntry(pubData, 32, 32);
  const pubNf = sliceEntry(pubData, 64, 32);
  const pubCm1 = sliceEntry(pubData, 96, 32);
  const pubCm2 = sliceEntry(pubData, 128, 32);
  const pubWBytes = sliceEntry(pubData, 160, 8);
  eqVerify(pubRoot, oldNoteRoot);
  eqVerify(pubNf, nf);
  eqVerify(pubCm1, cm1);
  eqVerify(pubCm2, cm2);
  const wNum = toBeNum(pubWBytes);
  const wBE = convert(wNum, "<8> OP_NUM2BIN OP_REVERSEBYTES");

  // Seed preimage: tag || outpoint txid||vout4LE || oldCommit || newCommit ||
  // valueChange8LE || output0 || output1.
  const tag = vm.pushRaw(pushBytes(new TextEncoder().encode("silent/seed")))[0]!;
  const outTxid = vm.pushRaw("<0> OP_OUTPOINTTXHASH")[0]!;
  const outIndex = vm.pushRaw("<0> OP_OUTPOINTINDEX <4> OP_NUM2BIN")[0]!;
  const wLE8 = convert(wNum, "<8> OP_NUM2BIN");
  const outputPreimage = (i: number): string => {
    const asm = `<${i}> OP_OUTPUTVALUE <8> OP_NUM2BIN
<${i}> OP_OUTPUTBYTECODE OP_CAT
<${i}> OP_OUTPUTTOKENCATEGORY OP_CAT
<${i}> OP_OUTPUTTOKENAMOUNT <8> OP_NUM2BIN OP_CAT
<${i}> OP_OUTPUTTOKENCOMMITMENT OP_CAT`;
    return vm.pushRaw(asm)[0]!;
  };
  const o0 = outputPreimage(0);
  const o1 = outputPreimage(1);
  const pre = [tag, outTxid, outIndex, oldCommit, vm.pick(newCommit), wLE8, o0, o1];
  let seedPre = catCopy(pre[0]!, pre[1]!);
  for (let i = 2; i < pre.length; i += 1) seedPre = cat(seedPre, pre[i]!);
  const seedComputed = vm.op("OP_SHA256", 1, 1)[0]!;
  eqVerify(seedComputed, pubSeed);

  // Build and verify expected new commitment.
  const parts = [oldPrefix, seqNewBytes, zero8, depNewBytes, wdNewBytes, oldInstance, newNoteRoot, newNfRoot];
  let expectedCommit = catCopy(parts[0]!, parts[1]!);
  for (let i = 2; i < parts.length; i += 1) expectedCommit = cat(expectedCommit, parts[i]!);
  eqVerify(expectedCommit, newCommit);

  // Payout and value rule.
  const out1Val = vm.pushRaw("OP_1 OP_OUTPUTVALUE")[0]!;
  const out1Lock = vm.pushRaw("OP_1 OP_OUTPUTBYTECODE")[0]!;
  const inVal = vm.pushRaw("OP_INPUTINDEX OP_UTXOVALUE")[0]!;
  const out0Val = vm.pushRaw("OP_0 OP_OUTPUTVALUE")[0]!;
  const diff = vm.opArgs([inVal, out0Val], "OP_SUB", 1)[0]!;
  numEqVerify(diff, wNum);
  numEqVerify(out1Val, wNum);
  eqVerify(out1Lock, vm.pushRaw(pushBytes(args.payoutLock))[0]!);

  // Pin every kernel/carrier input lock by chunked hash of UTXOBYTECODE.
  const CHUNK = 64;
  const locks = args.kernelLocks;
  for (let s = 0; s < locks.length; s += CHUNK) {
    const chunk = locks.slice(s, s + CHUNK);
    const lines: string[] = [];
    for (let j = 0; j < chunk.length; j += 1) {
      lines.push(`<${s + j + 1}> OP_UTXOBYTECODE`);
      if (j > 0) lines.push("OP_CAT");
    }
    lines.push("OP_HASH256");
    const h = hash256(concatBytes(...chunk));
    lines.push(pushBytes(h));
    lines.push("OP_EQUALVERIFY");
    vm.emit(lines.join("\n"));
  }

  void pubWBytes;
  void wBE;
  const body = vm.finishWithTrue(true);
  const defs = defineFn(MERKLE_WALK_KEY_BODY, WALK_FN_INDEX);
  const asm = `${defs}\n${body}`;
  return { asm, compiled: compileAsm(asm) };
}

export function poolCovenantUnlock(args: {
  cm1: Uint8Array;
  cm2: Uint8Array;
  nf: Uint8Array;
  notePath1: Uint8Array;
  notePath2: Uint8Array;
  redeem: Uint8Array;
}): Uint8Array {
  return concatBytes(
    pushDataRaw(args.cm1),
    pushDataRaw(args.cm2),
    pushDataRaw(args.nf),
    pushDataRaw(args.notePath1),
    pushDataRaw(args.notePath2),
    pushDataRaw(args.redeem),
  );
}

export function nfPathCarrierUnlocking(nfPath: Uint8Array): Uint8Array {
  return carrierUnlocking(nfPath);
}

void DATA_A_CLAIM_BASE;


export type SeedOutputInfo = {
  value: bigint;
  lockingBytecode: Uint8Array;
  tokenCategory: Uint8Array; // empty or 33 bytes (category || capability)
  tokenAmount: bigint;
  tokenCommitment: Uint8Array;
};

/** JS mirror of the pool covenant seed preimage. */
export function silentSeedPreimage(args: {
  outpointTxHash: Uint8Array;
  outpointIndex: number;
  oldCommitment: Uint8Array;
  newCommitment: Uint8Array;
  withdraw: bigint;
  outputs: SeedOutputInfo[];
}): Uint8Array {
  const parts: Uint8Array[] = [];
  parts.push(new TextEncoder().encode("silent/seed"));
  parts.push(args.outpointTxHash);
  parts.push(writeU32LE(args.outpointIndex));
  parts.push(args.oldCommitment);
  parts.push(args.newCommitment);
  parts.push(writeU64LE(args.withdraw));
  for (const o of args.outputs) {
    parts.push(writeU64LE(o.value));
    parts.push(o.lockingBytecode);
    parts.push(o.tokenCategory);
    parts.push(writeU64LE(o.tokenAmount));
    parts.push(o.tokenCommitment);
  }
  return concatBytes(...parts);
}

export function silentSeedDigest(args: Parameters<typeof silentSeedPreimage>[0]): Uint8Array {
  return sha256(silentSeedPreimage(args));
}

function writeU32LE(v: number): Uint8Array {
  return Uint8Array.of(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
}
function writeU64LE(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  let n = v;
  for (let i = 0; i < 8; i += 1) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  if (n !== 0n) throw new Error("u64 overflow");
  return out;
}
