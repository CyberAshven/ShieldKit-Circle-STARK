/**
 * On-chain note opening + owner signature + Merkle update + nullifier-root chain.
 * Unlocking opens amount8, rho and the owner PUBLIC key; the owner secret never
 * goes on chain. The leaf is public either way, so the opening adds the amount
 * and rho, not a new link to the deposit.
 * Fold leftover stays pair-bind. AmountCommit bit-LDE compact-walks run here
 * (own density): leaf = A[0:4]‖L[0:4]‖N[0:4]‖T, T from the six fold shards.
 * Miner EQUALVERIFYs those walks against hashBitRoot, matching verifyFri.
 */
import { cashAssemblyToBin, encodeLockingBytecodeP2sh32, hash256 } from "@bitauth/libauth";
import { concatBytes, writeI64LE, ZERO32 } from "../pool/bytes.ts";
import { ownerPublicKey, ownerTag, type Note } from "../pool/notes.ts";
import { noteSigPlaceholder } from "./note-sign.ts";
import { cachedKernel } from "./asm-opt.ts";
import {
  extractCellAsm,
  extractRaw32Asm,
  HASH_CELL_COMMIT,
  AIR_OFF_NET,
  AIR_OFF_HASHBIT,
} from "./air-cqz.ts";
import { COMPACT_PATH_STRIDE, FIRST_PUSH_BODY } from "./fri-kernel.ts";
import {
  encodeShaLdeBlob,
  SHA_LDE_COMPACT,
  SHA_LDE_PATH_DEPTH,
  SHA_LDE_PREFIX,
  SHA_LDE_VALUE_BYTES,
} from "./sha-lde.ts";
import {
  SHA_BIT_COMPACT,
  SHA_BIT_FELT_BYTES,
  SHA_BIT_FOLDS,
  SHA_BIT_PATH_DEPTH,
  SHA_BIT_QUERIES,
  SHA_BIT_SHARD_BYTES,
} from "./sha-bit-air.ts";
import { FRI_QUERIES } from "../backends/circle/params.ts";
import { noteAuthPublicOpens, type NoteAuthOpens } from "./note-auth-bind.ts";
export { noteAuthBindHash, noteAuthPublicOpens, noteAuthBindFromStatement } from "./note-auth-bind.ts";
import {
  AMOUNT_COMMIT_ASM,
  EXTRACT_INSTANCE,
  EXTRACT_NF_ROOT,
  EXTRACT_NOTE_ROOT,
  NOTE_MERKLE_WALK_FULL,
  encodeWalkSteps,
} from "./note-merkle.ts";
import { decodeFriProof } from "../backends/circle/fri.ts";
import type { PoolStatement } from "../pool/statement.ts";

function hexPush(data: Uint8Array): string {
  return `<0x${Buffer.from(data).toString("hex")}>`;
}

function pushData(data: Uint8Array): Uint8Array {
  if (data.length <= 75) return Uint8Array.of(data.length, ...data);
  if (data.length <= 255) return Uint8Array.of(0x4c, data.length, ...data);
  return Uint8Array.of(0x4d, data.length & 0xff, (data.length >> 8) & 0xff, ...data);
}

const ZERO32_PUSH = hexPush(ZERO32);

const SHA_LDE_VALUES_LEN = FRI_QUERIES * SHA_LDE_VALUE_BYTES;
const SHA_LDE_COMPACT_LEN = FRI_QUERIES * SHA_LDE_COMPACT;

/** IN: table compact value root. OUT: empty (EQUALVERIFY root). */
function merkleWalkFnAsm(depth: number): string {
  const step = `
<${COMPACT_PATH_STRIDE}> OP_SPLIT
OP_TOALTSTACK
<1> OP_SPLIT
OP_SWAP
<0x00> OP_CAT OP_BIN2NUM
OP_TOALTSTACK
<0x00> OP_CAT OP_BIN2NUM
OP_2 OP_PICK
OP_SWAP
<32> OP_MUL
OP_SPLIT OP_NIP
<32> OP_SPLIT OP_DROP
OP_SWAP
OP_FROMALTSTACK
OP_NOTIF
  OP_SWAP
OP_ENDIF
OP_CAT
OP_SHA256
OP_FROMALTSTACK
`;
  const body = cashAssemblyToBin(`
OP_TOALTSTACK
OP_SHA256
OP_SWAP
${Array.from({ length: depth }, () => step).join("\n")}
OP_DROP
OP_SWAP
OP_DROP
OP_FROMALTSTACK
OP_EQUALVERIFY
`);
  if (typeof body === "string") throw new Error(`sha-walk: ${body}`);
  return `${hexPush(body)}\n<1>\nOP_DEFINE`;
}

function shaWalkFnAsm(): string {
  return merkleWalkFnAsm(SHA_LDE_PATH_DEPTH);
}

/** IN: path value root. Path is (bit‖sib32)×depth. */
function merkleWalkPathFnAsm(depth: number): string {
  const step = `
<1> OP_SPLIT
OP_SWAP
<0x00> OP_CAT OP_BIN2NUM
OP_TOALTSTACK
<32> OP_SPLIT
OP_SWAP
OP_ROT
OP_FROMALTSTACK
OP_NOTIF
  OP_SWAP
OP_ENDIF
OP_CAT
OP_SHA256
OP_SWAP
`;
  const body = cashAssemblyToBin(`
OP_TOALTSTACK
OP_SHA256
OP_SWAP
${Array.from({ length: depth }, () => step).join("\n")}
OP_DROP
OP_FROMALTSTACK
OP_EQUALVERIFY
`);
  if (typeof body === "string") throw new Error(`sha-bit-path-walk: ${body}`);
  return `${hexPush(body)}\n<1>\nOP_DEFINE`;
}

function shaBitWalkFnAsm(): string {
  return merkleWalkPathFnAsm(SHA_BIT_PATH_DEPTH);
}

const FOLD_SHA_INPUT0 = 12;

function foldShaShardAsm(inputIndex: number): string {
  return `
<${inputIndex}> OP_INPUTBYTECODE
${FIRST_PUSH_BODY}
OP_SIZE
<${SHA_BIT_SHARD_BYTES}>
OP_SUB
OP_SPLIT
OP_NIP
`;
}

/** Stack: values compact table. Alt: root. Walk consumes nothing of those three. */
function shaWalkOneAsm(k: number): string {
  const cOff = k === 0 ? "" : `<${k * SHA_LDE_COMPACT}> OP_SPLIT OP_NIP\n`;
  const vOff = k === 0 ? "" : `<${k * SHA_LDE_VALUE_BYTES}> OP_SPLIT OP_NIP\n`;
  return `
OP_DUP
OP_2 OP_PICK
${cOff}<${SHA_LDE_COMPACT}> OP_SPLIT OP_DROP
OP_4 OP_PICK
${vOff}<${SHA_LDE_VALUE_BYTES}> OP_SPLIT OP_DROP
OP_FROMALTSTACK
OP_DUP
OP_TOALTSTACK
<1> OP_INVOKE
`;
}

/**
 * Stack after parse: S C L N A Cr values compact table.
 * Push A[0:4]||L[0:4]||N[0:4] (matches JS shaPublicPrefix).
 */
function shaPrefixWantAsm(): string {
  return `
OP_4 OP_PICK
<4> OP_SPLIT OP_DROP
OP_7 OP_PICK
<4> OP_SPLIT OP_DROP
OP_CAT
OP_6 OP_PICK
<4> OP_SPLIT OP_DROP
OP_CAT
`;
}

/** Stack: S C L N A Cr. Push A[0:4]||L[0:4]||N[0:4]. */
function shaBitPrefixWantAsm(): string {
  return `
OP_1 OP_PICK
<4> OP_SPLIT OP_DROP
OP_4 OP_PICK
<4> OP_SPLIT OP_DROP
OP_CAT
OP_3 OP_PICK
<4> OP_SPLIT OP_DROP
OP_CAT
`;
}

/**
 * Stack: want paths s0..s5 (s5 top). Alt: root.
 * T is s0[k]‖…‖s5[k]. After T, extra=1: pick 8 is want, pick 7 is paths.
 * INVOKE is path leaf root.
 */
function shaBitWalkOneAsm(k: number): string {
  const sliceBytes = SHA_BIT_FELT_BYTES / SHA_BIT_FOLDS;
  const slice = (pick: number) => `
<${pick}> OP_PICK
${k === 0 ? "" : `<${k * sliceBytes}> OP_SPLIT OP_NIP\n`}
<${sliceBytes}> OP_SPLIT OP_DROP
`;
  const cOff = k === 0 ? "" : `<${k * SHA_BIT_COMPACT}> OP_SPLIT OP_NIP\n`;
  return `
${slice(5)}
${slice(5)}
OP_CAT
${slice(4)}
OP_CAT
${slice(3)}
OP_CAT
${slice(2)}
OP_CAT
${slice(1)}
OP_CAT
OP_8 OP_PICK
OP_SWAP
OP_CAT
OP_7 OP_PICK
${cOff}<${SHA_BIT_COMPACT}> OP_SPLIT OP_DROP
OP_SWAP
OP_FROMALTSTACK
OP_DUP
OP_TOALTSTACK
<1> OP_INVOKE
`;
}

/** EQUALVERIFY opening k's 12-byte prefix against want (top). Values stay. */
function shaPrefixOneAsm(k: number): string {
  const vOff = k === 0 ? "" : `<${k * SHA_LDE_VALUE_BYTES}> OP_SPLIT OP_NIP\n`;
  return `
OP_3 OP_PICK
${vOff}<${SHA_LDE_PREFIX}> OP_SPLIT OP_DROP
OP_OVER
OP_EQUALVERIFY
`;
}

/**
 * Occupancy B (21 inputs): grind first push is SHA bit-AIR full merkle paths.
 * AmountCommit 96-col LDE openings live in the 6 fold unlockings. This kernel
 * concatenates T, prefixes A/L/N, and path-walks hashBitRoot.
 * Only compiled into the kernel of a layout that carries that data (`shaBit`).
 */
export const HASH_BIT_CHECK_ASM = `
${shaBitWalkFnAsm()}
${shaBitPrefixWantAsm()}
<9> OP_INPUTBYTECODE
${FIRST_PUSH_BODY}
<0> OP_INPUTBYTECODE
${FIRST_PUSH_BODY}
<${AIR_OFF_HASHBIT}> OP_SPLIT OP_NIP
<32> OP_SPLIT OP_DROP
OP_SIZE <32> OP_NUMEQUALVERIFY
OP_TOALTSTACK
${Array.from({ length: SHA_BIT_FOLDS }, (_, f) => foldShaShardAsm(FOLD_SHA_INPUT0 + f)).join("\n")}
${Array.from({ length: SHA_BIT_QUERIES }, (_, k) => shaBitWalkOneAsm(k)).join("\n")}
OP_2DROP
OP_2DROP
OP_2DROP
OP_2DROP
OP_FROMALTSTACK
OP_DROP
`;

const OLD_NOTE_ROOT = `<0> OP_UTXOTOKENCOMMITMENT ${EXTRACT_NOTE_ROOT}`;
const NEW_NOTE_ROOT = `<0> OP_OUTPUTTOKENCOMMITMENT ${EXTRACT_NOTE_ROOT}`;
const OLD_NF_ROOT = `<0> OP_UTXOTOKENCOMMITMENT ${EXTRACT_NF_ROOT}`;
const NEW_NF_ROOT = `<0> OP_OUTPUTTOKENCOMMITMENT ${EXTRACT_NF_ROOT}`;

/** Copy the item at `depth` and require its width. */
function pickSized(depth: number, bytes: number): string {
  return `<${depth}> OP_PICK OP_SIZE <${bytes}> OP_NUMEQUALVERIFY`;
}

/**
 * Unlocking (bottom→top):
 *   sig ownerKey amount8 rho | changeAmount8 changeRho changeOwnerTag |
 *   spentSteps createdSteps leaf nf amountCommit createdLeaf
 * The change triple is three empty pushes when no change note is created.
 *
 * Checked here, by the miner:
 *   amountCommit = SHA256(tag || amount8 || rho)
 *   leaf         = SHA256(amountCommit || rho || SHA256(ownerKey))
 *   sig          = owner signature over this transaction
 * DEPOSIT:  amount = pool value increase; an empty slot becomes `leaf`.
 * WITHDRAW: nf = SHA256(instance || SHA256(ownerKey) || rho), chained into nfRoot;
 *           the spent leaf becomes zero, so the note cannot be walked again;
 *           amount = pool value decrease + change amount, change leaf opened too.
 *
 * Depths below count from the top:
 *   0 createdLeaf 1 amountCommit 2 nf 3 leaf 4 createdSteps 5 spentSteps
 *   6 changeOwnerTag 7 changeRho 8 changeAmount8 9 rho 10 amount8 11 ownerKey 12 sig
 */
export const NOTE_AUTH_KERNEL_ASM = `
OP_2OVER OP_2OVER
OP_CAT OP_CAT OP_CAT
OP_SHA256
<0> OP_INPUTBYTECODE
<1> OP_SPLIT OP_NIP
<2> OP_SPLIT OP_NIP
OP_DUP
<${AIR_OFF_NET}> OP_SPLIT OP_NIP
<32> OP_SPLIT OP_DROP
OP_ROT
OP_EQUALVERIFY
${extractRaw32Asm(HASH_CELL_COMMIT)}
OP_3 OP_PICK
OP_EQUALVERIFY
${extractCellAsm(3)}
OP_TOALTSTACK

${pickSized(10, 8)}
${pickSized(10, 32)}
${AMOUNT_COMMIT_ASM}
OP_2 OP_PICK
OP_EQUALVERIFY
OP_OVER
<10> OP_PICK
OP_CAT
${pickSized(12, 33)}
OP_SHA256
OP_CAT
OP_SHA256
OP_4 OP_PICK
OP_EQUALVERIFY
<12> OP_PICK
<12> OP_PICK
OP_CHECKSIGVERIFY
<10> OP_PICK
OP_BIN2NUM
OP_DUP
OP_0 OP_GREATERTHAN
OP_VERIFY
OP_FROMALTSTACK
OP_DUP
<1> OP_NUMEQUAL
OP_IF
  OP_DROP
  <0> OP_OUTPUTVALUE
  <0> OP_UTXOVALUE
  OP_SUB
  OP_NUMEQUALVERIFY
  OP_3 OP_PICK
  OP_EQUALVERIFY
  OP_SWAP
  ${ZERO32_PUSH}
  OP_EQUALVERIFY
  OP_DROP
  ${ZERO32_PUSH}
  OP_2 OP_PICK
  ${NOTE_MERKLE_WALK_FULL}
  ${OLD_NOTE_ROOT}
  OP_EQUALVERIFY
  OP_SWAP
  ${NOTE_MERKLE_WALK_FULL}
  ${NEW_NOTE_ROOT}
  OP_EQUALVERIFY
  OP_DROP
  ${OLD_NF_ROOT}
  ${NEW_NF_ROOT}
  OP_EQUALVERIFY
OP_ELSE
  <2> OP_NUMEQUALVERIFY
  <0> OP_UTXOVALUE
  <0> OP_OUTPUTVALUE
  OP_SUB
  OP_DUP
  OP_0 OP_GREATERTHAN
  OP_VERIFY
  OP_SUB
  OP_TOALTSTACK

  <0> OP_UTXOTOKENCOMMITMENT
  ${EXTRACT_INSTANCE}
  <12> OP_PICK
  OP_SHA256
  OP_CAT
  <10> OP_PICK
  OP_CAT
  OP_SHA256
  OP_3 OP_PICK
  OP_EQUALVERIFY
  ${OLD_NF_ROOT}
  OP_3 OP_PICK
  OP_CAT
  OP_SHA256
  ${NEW_NF_ROOT}
  OP_EQUALVERIFY

  OP_3 OP_PICK
  OP_6 OP_PICK
  ${NOTE_MERKLE_WALK_FULL}
  ${OLD_NOTE_ROOT}
  OP_EQUALVERIFY
  ${ZERO32_PUSH}
  OP_6 OP_PICK
  ${NOTE_MERKLE_WALK_FULL}
  OP_TOALTSTACK

  OP_4 OP_PICK
  OP_SIZE OP_NIP
  OP_IF
    ${pickSized(8, 8)}
    ${pickSized(8, 32)}
    ${AMOUNT_COMMIT_ASM}
    <8> OP_PICK
    OP_CAT
    ${pickSized(7, 32)}
    OP_CAT
    OP_SHA256
    OP_OVER
    OP_EQUALVERIFY
    OP_FROMALTSTACK
    OP_FROMALTSTACK
    <10> OP_PICK
    OP_BIN2NUM
    OP_DUP
    OP_0 OP_GREATERTHAN
    OP_VERIFY
    OP_NUMEQUALVERIFY
    ${ZERO32_PUSH}
    OP_6 OP_PICK
    ${NOTE_MERKLE_WALK_FULL}
    OP_EQUALVERIFY
    OP_DUP
    OP_5 OP_PICK
    ${NOTE_MERKLE_WALK_FULL}
    ${NEW_NOTE_ROOT}
    OP_EQUALVERIFY
  OP_ELSE
    OP_DUP
    ${ZERO32_PUSH}
    OP_EQUALVERIFY
    OP_FROMALTSTACK
    ${NEW_NOTE_ROOT}
    OP_EQUALVERIFY
    OP_FROMALTSTACK
    OP_0
    OP_NUMEQUALVERIFY
  OP_ENDIF
  OP_2DROP
  OP_2DROP
  OP_2DROP
OP_ENDIF
OP_2DROP
OP_2DROP
OP_2DROP
OP_DROP
OP_1
`;

/** `shaBit`: also walk the SHA bit-AIR openings that envelope B carries. */
export function compileNoteAuthKernel(shaBit = false): Uint8Array {
  return cachedKernel(`note-auth-kernel-${shaBit}`, () => {
    const bin = cashAssemblyToBin(shaBit ? HASH_BIT_CHECK_ASM + NOTE_AUTH_KERNEL_ASM : NOTE_AUTH_KERNEL_ASM);
    if (typeof bin === "string") throw new Error(`note-auth-kernel: ${bin}`);
    return bin;
  });
}

export function compileNoteAuthLockP2sh32(shaBit = false): Uint8Array {
  return encodeLockingBytecodeP2sh32(hash256(compileNoteAuthKernel(shaBit)));
}

/** Prefix kernels after the FRI inputs: cqz, grind, algebraicC, note-auth. Tape hops carry cqz only. */
export function prefixExtraKernelCount(includePool = true): number {
  return includePool ? 4 : 1;
}

export function noteAuthKernelUnlocking(args: {
  shaBit?: boolean;
  note: Note;
  spentIndex: number;
  spentPath: Uint8Array[];
  createdIndex: number;
  createdPath: Uint8Array[];
  change?: Note;
  poolInstanceId?: Uint8Array;
  action?: "DEPOSIT" | "WITHDRAW";
  opens?: NoteAuthOpens;
  shaLdeBlob?: Uint8Array;
}): Uint8Array {
  const spentSteps = encodeWalkSteps(args.spentIndex, args.spentPath);
  const createdSteps = encodeWalkSteps(args.createdIndex, args.createdPath);
  const action = args.action ?? (args.change || args.createdPath.length ? "WITHDRAW" : "DEPOSIT");
  const opens =
    args.opens ??
    noteAuthPublicOpens({
      note: args.note,
      change: args.change,
      action: action === "DEPOSIT" && !args.change ? "DEPOSIT" : action,
      poolInstanceId: args.poolInstanceId ?? new Uint8Array(32),
    });
  const empty = new Uint8Array();
  const payload = concatBytes(
    pushData(noteSigPlaceholder()),
    pushData(ownerPublicKey(args.note.ownerSecret)),
    pushData(writeI64LE(args.note.amountSats)),
    pushData(args.note.rho),
    pushData(args.change ? writeI64LE(args.change.amountSats) : empty),
    pushData(args.change ? args.change.rho : empty),
    pushData(args.change ? ownerTag(args.change.ownerSecret) : empty),
    pushData(spentSteps),
    pushData(createdSteps),
    pushData(opens.leaf),
    pushData(opens.nf),
    pushData(opens.amountCommit),
    pushData(opens.createdLeaf),
    ...(args.shaLdeBlob && args.shaLdeBlob.length > 0 ? [pushData(args.shaLdeBlob)] : []),
  );
  const redeem = pushData(compileNoteAuthKernel(args.shaBit));
  return concatBytes(payload, redeem);
}

export function noteAuthUnlockingFromProof(args: {
  shaBit?: boolean;
  note: Note;
  change?: Note;
  proof: Uint8Array;
  statement: PoolStatement;
}): Uint8Array {
  const decoded = decodeFriProof(args.proof);
  const auth = decoded.auth;
  const deposit = args.statement.action === "DEPOSIT";
  const shaLdeBlob = decoded.shaBit
    ? undefined
    : decoded.hashBitLde
      ? encodeShaLdeBlob(decoded.hashBitLde)
      : undefined;
  return noteAuthKernelUnlocking({
    shaBit: args.shaBit,
    note: args.note,
    change: args.change,
    spentIndex: deposit ? auth.createdIndex : auth.index,
    spentPath: deposit ? auth.createdPath : auth.path,
    createdIndex: auth.createdIndex,
    createdPath: auth.createdPath,
    poolInstanceId: args.statement.oldState.poolInstanceId,
    action: args.statement.action,
    shaLdeBlob,
  });
}
