import { binToHex, cashAssemblyToBin, encodeLockingBytecodeP2sh32, hash256 } from "@bitauth/libauth";
import { compileFriQueryLockP2sh32, FRI_KERNEL_INPUTS } from "./fri-kernel.ts";
import { encodeLayerRootsPrefix } from "./fri-openings.ts";
import { AIR_PACKED_SIZE, compileCqzLockP2sh32, compileSlotsLockP2sh32, SLOT_KERNEL_COUNT, SLOTS_PER_KERNEL } from "./air-cqz.ts";
import { compileFoldLockP2sh32, foldBooleanityPins, foldKernelCount, foldQueriesPerKernel, slotInputsCount } from "./fold-kernel.ts";
import { compileGrindLockP2sh32 } from "./grind-kernel.ts";
import { compileAlgebraicCLockP2sh32 } from "./algebraic-c-kernel.ts";
import { compileNoteAuthLockP2sh32, prefixExtraKernelCount } from "./note-auth-kernel.ts";
import { booleanityKernelCount, compileBooleanityLocks } from "./booleanity-kernel.ts";
import {
  EXTRACT_INSTANCE,
  EXTRACT_RESERVE_NUM,
  EXTRACT_SEQ_NUM,
  EXTRACT_WD_NUM,
  encodeWalkSteps,
} from "./note-merkle.ts";
import { STATE_BASE_SATS } from "../pool/state.ts";
import { concatBytes, sha256 } from "../pool/bytes.ts";
import { AIR_OFF_PAYOUT, extractCellAsm } from "./air-cqz.ts";

/**
 * Pool lock = covenant, not P2PKH.
 * P2S: locking bytecode is this program.
 * P2SH32: hash256(program) in the lock (ShieldKit P1 shell).
 *
 * OP_SIZE leaves the commitment on the stack — OP_DROP it or the successor
 * fails with "Extra items left on stack" (seen on Chipnet against 0adce2ca…).
 *
 * The pool is input 0. Every kernel reads the pool through index 0, so a pool
 * spent at another index would leave them checking someone else's coin.
 *
 * Output-0's 128-byte PAA1 is bound: instance id, noteRoot (equal or
 * incremental append), nullifierRoot (equal or SHA-256(old||nf)).
 * Unlocking: <packed AIR 1704> [<redeem>]. Envelope B (and C pay hop) adds a
 * note-auth kernel that walks leaf+path to noteRoot, chains the nullifier
 * into nfRoot, and SHA-256-binds amount/rho/owner. A has no room for that
 * kernel. Batch-exit extra notes stay in verifyFri. Withdraw binds every
 * payout lock+value (not only output 1) and withdrawalCount delta = payout count.
 */
export const FIVE_POINT_PAA1 = `
OP_INPUTINDEX
OP_0 OP_NUMEQUALVERIFY
OP_0 OP_OUTPUTBYTECODE
OP_INPUTINDEX OP_UTXOBYTECODE
OP_EQUALVERIFY
OP_0 OP_OUTPUTTOKENCATEGORY
OP_INPUTINDEX OP_UTXOTOKENCATEGORY
OP_EQUALVERIFY
OP_0 OP_OUTPUTTOKENAMOUNT
OP_INPUTINDEX OP_UTXOTOKENAMOUNT
OP_NUMEQUALVERIFY
OP_0 OP_OUTPUTTOKENCOMMITMENT
OP_SIZE <128> OP_EQUALVERIFY
OP_DROP
OP_0 OP_OUTPUTTOKENCOMMITMENT
<4> OP_SPLIT OP_DROP
<0x50414131> OP_EQUALVERIFY
`;

/**
 * Every verifier input, pinned by position: the locks are concatenated in input
 * order and compared by hash, which keeps N step locks inside the pool's 10 KB
 * unlocking. The list always holds a note check: the note-auth kernel, or one step
 * kernel per note for a batch.
 */
function requireKernelsAsm(locks: readonly Uint8Array[]): string {
  return `
OP_TXINPUTCOUNT <${locks.length}> OP_GREATERTHAN OP_VERIFY
${locks.map((_, i) => `<${i + 1}> OP_UTXOBYTECODE${i === 0 ? "" : " OP_CAT"}`).join("\n")}
OP_HASH256 <0x${binToHex(hash256(concatBytes(...locks)))}> OP_EQUALVERIFY
`;
}

/** Bind new PAA1 cell. B note-auth kernel walks membership/nullifier; A does not. */
export const BIND_PAA1 = `
OP_INPUTINDEX OP_UTXOTOKENCOMMITMENT
OP_SIZE <128> OP_EQUALVERIFY
OP_DROP
OP_INPUTINDEX OP_UTXOTOKENCOMMITMENT
${EXTRACT_INSTANCE}
OP_0 OP_OUTPUTTOKENCOMMITMENT
${EXTRACT_INSTANCE}
OP_EQUALVERIFY
OP_INPUTINDEX OP_UTXOTOKENCOMMITMENT
${EXTRACT_SEQ_NUM}
<1> OP_ADD
OP_0 OP_OUTPUTTOKENCOMMITMENT
${EXTRACT_SEQ_NUM}
OP_NUMEQUALVERIFY
OP_INPUTINDEX OP_UTXOTOKENCOMMITMENT
${EXTRACT_RESERVE_NUM}
OP_0
OP_NUMEQUALVERIFY
OP_0 OP_OUTPUTTOKENCOMMITMENT
${EXTRACT_RESERVE_NUM}
OP_0
OP_NUMEQUALVERIFY
OP_INPUTINDEX OP_UTXOVALUE
<${Number(STATE_BASE_SATS)}>
OP_GREATERTHANOREQUAL
OP_VERIFY
OP_0 OP_OUTPUTVALUE
<${Number(STATE_BASE_SATS)}>
OP_GREATERTHANOREQUAL
OP_VERIFY
OP_DUP
${extractCellAsm(5)}
OP_OVER
${extractCellAsm(3)}
<2>
OP_NUMEQUAL
OP_IF
  OP_NEGATE
OP_ENDIF
OP_INPUTINDEX OP_UTXOVALUE
OP_ADD
OP_0 OP_OUTPUTVALUE
OP_NUMEQUALVERIFY
OP_DUP
${extractCellAsm(3)}
<2>
OP_NUMEQUAL
OP_IF
  OP_DUP
  ${extractCellAsm(5)}
  OP_TXOUTPUTCOUNT
  <3>
  OP_LESSTHAN
  OP_IF
    OP_1 OP_OUTPUTVALUE
  OP_ELSE
    OP_0
    <1>
    OP_BEGIN
      OP_DUP
      OP_OUTPUTVALUE
      OP_ROT
      OP_ADD
      OP_SWAP
      OP_1ADD
      OP_DUP
      OP_TXOUTPUTCOUNT
      OP_1SUB
      OP_GREATERTHANOREQUAL
    OP_UNTIL
    OP_DROP
  OP_ENDIF
  OP_NUMEQUALVERIFY
  OP_DUP
  <${AIR_OFF_PAYOUT}>
  OP_SPLIT
  OP_NIP
  <32>
  OP_SPLIT
  OP_DROP
  OP_TXOUTPUTCOUNT
  <4>
  OP_LESSTHAN
  OP_IF
    OP_1 OP_OUTPUTBYTECODE
    OP_HASH256
  OP_ELSE
    OP_1 OP_OUTPUTBYTECODE
    OP_HASH256
    OP_1 OP_OUTPUTVALUE
    <8> OP_NUM2BIN
    OP_CAT
    <2>
    OP_BEGIN
      OP_DUP
      OP_OUTPUTBYTECODE
      OP_HASH256
      OP_OVER
      OP_OUTPUTVALUE
      <8> OP_NUM2BIN
      OP_CAT
      OP_ROT
      OP_SWAP
      OP_CAT
      OP_SWAP
      OP_1ADD
      OP_DUP
      OP_TXOUTPUTCOUNT
      OP_1SUB
      OP_GREATERTHANOREQUAL
    OP_UNTIL
    OP_DROP
    OP_HASH256
  OP_ENDIF
  OP_EQUALVERIFY
  OP_INPUTINDEX OP_UTXOTOKENCOMMITMENT
  ${EXTRACT_WD_NUM}
  OP_0 OP_OUTPUTTOKENCOMMITMENT
  ${EXTRACT_WD_NUM}
  OP_SWAP
  OP_SUB
  OP_TXOUTPUTCOUNT
  <3>
  OP_LESSTHAN
  OP_IF
    <1>
  OP_ELSE
    OP_TXOUTPUTCOUNT
    <2>
    OP_SUB
  OP_ENDIF
  OP_NUMEQUALVERIFY
  OP_DUP
  <${AIR_OFF_PAYOUT}>
  OP_SPLIT
  OP_NIP
  <32>
  OP_SPLIT
  OP_DROP
  <4>
  OP_SPLIT
  OP_DROP
  <0x00>
  OP_CAT
  OP_BIN2NUM
  <2147483647>
  OP_MOD
  OP_OVER
  ${extractCellAsm(6)}
  OP_NUMEQUALVERIFY
OP_ENDIF
OP_1
`;

/** Packed AIR blob sits under the witness; drop it after BIND so only OP_1 remains. */
export const DROP_LAYER_ROOTS = `
OP_TOALTSTACK
OP_DROP
OP_FROMALTSTACK
`;

/**
 * Every verifier lock a pool spend carries after input 0, in input order. Funding,
 * pre-flight and tests read this list; the covenant pins the same one.
 */
export function poolKernelLocks(opts?: {
  slotKernels?: number;
  booleanity?: boolean;
  stepLocks?: readonly Uint8Array[];
}): Uint8Array[] {
  const slots = opts?.slotKernels ?? SLOT_KERNEL_COUNT;
  const steps = opts?.stepLocks ?? [];
  const boolN = booleanityKernelCount(slots, opts?.booleanity ?? booleanityKernelCount(slots) > 0);
  const foldN = foldKernelCount(slots);
  const foldQ = foldQueriesPerKernel(slots);
  const slotN = slotInputsCount(slots);
  const perSlot = slots > SLOT_KERNEL_COUNT ? SLOTS_PER_KERNEL : 1;
  const prefixN = steps.length > 0 ? 3 : prefixExtraKernelCount();
  const pins = boolN > 0 ? foldBooleanityPins(1 + FRI_KERNEL_INPUTS + prefixN + foldN + slotN, 0, boolN) : [];
  return [
    ...Array.from({ length: FRI_KERNEL_INPUTS }, (_, i) => compileFriQueryLockP2sh32(i)),
    compileCqzLockP2sh32(),
    compileGrindLockP2sh32(),
    compileAlgebraicCLockP2sh32(),
    ...(steps.length > 0 ? [] : [compileNoteAuthLockP2sh32(boolN > 0)]),
    ...Array.from({ length: foldN }, (_, f) => compileFoldLockP2sh32(foldQ, f * foldQ, f === 0 ? pins : [])),
    ...Array.from({ length: slotN }, (_, i) => compileSlotsLockP2sh32(i * perSlot, perSlot)),
    ...compileBooleanityLocks().slice(0, boolN),
    ...steps,
  ];
}

export type TapePin = { doneLock: Uint8Array; digest: Uint8Array };

export function compilePoolCovenant(opts?: {
  slotKernels?: number;
  /**
   * Envelope C: the last input must be the last tape hop's `done` token, and this
   * spend must carry the proof those hops checked. See tape-tip.ts.
   */
  tape?: TapePin;
  /**
   * Option B: the per-note step-kernel locks this transaction must carry, in
   * order. The first and last step anchor their roots to the pool NFT.
   */
  stepLocks?: readonly Uint8Array[];
  /** Envelope B: three occupancy booleanity kernels after the folds. Off on A. */
  booleanity?: boolean;
}): Uint8Array {
  const requireTape = opts?.tape
    ? `
OP_TXINPUTCOUNT OP_1SUB
OP_DUP OP_UTXOBYTECODE <0x${binToHex(opts.tape.doneLock)}> OP_EQUALVERIFY
OP_UTXOTOKENCATEGORY OP_0 OP_UTXOTOKENCATEGORY OP_EQUALVERIFY
OP_DUP OP_HASH256 <0x${binToHex(opts.tape.digest)}> OP_EQUALVERIFY`
    : "";
  const bin = cashAssemblyToBin(
    `${FIVE_POINT_PAA1}\n${requireKernelsAsm(poolKernelLocks(opts))}${requireTape}\n${BIND_PAA1}\n${DROP_LAYER_ROOTS}`,
  );
  if (typeof bin === "string") throw new Error(`covenant compile: ${bin}`);
  return bin;
}

export function poolLockP2s(): Uint8Array {
  return compilePoolCovenant();
}

export function poolLockP2sh32(opts?: {
  slotKernels?: number;
  tape?: TapePin;
  /** Option B: per-note step-kernel locks. See compilePoolCovenant. */
  stepLocks?: readonly Uint8Array[];
  booleanity?: boolean;
}): Uint8Array {
  return encodeLockingBytecodeP2sh32(hash256(compilePoolCovenant(opts)));
}

export function poolLockP2sFor(opts?: {
  slotKernels?: number;
  tape?: TapePin;
  /** Option B: per-note step-kernel locks. See compilePoolCovenant. */
  stepLocks?: readonly Uint8Array[];
  booleanity?: boolean;
}): Uint8Array {
  return compilePoolCovenant(opts);
}

function concatPrefix(packed: Uint8Array, pairs: Uint8Array): Uint8Array {
  const out = new Uint8Array(packed.length + pairs.length);
  out.set(packed, 0);
  out.set(pairs, packed.length);
  return out;
}

/** Bitcoin script push of `data` (redeem / unlocking payload). */
export function pushData(data: Uint8Array): Uint8Array {
  if (data.length <= 75) return Uint8Array.of(data.length, ...data);
  if (data.length <= 255) return Uint8Array.of(0x4c, data.length, ...data);
  if (data.length <= 0xffff) {
    return Uint8Array.of(0x4d, data.length & 0xff, (data.length >> 8) & 0xff, ...data);
  }
  throw new Error("push too large");
}

export type PoolUnlockWitness = {
  walkLeaf: Uint8Array;
  walkPath: Uint8Array[];
  walkIndex: number;
  nullifier: Uint8Array;
  amountSats: bigint;
  rho: Uint8Array;
  owner: Uint8Array;
  amountCommit: Uint8Array;
  spentLeaf: Uint8Array;
  spentPath: Uint8Array[];
  spentIndex: number;
};

function pushScriptNumber(n: bigint): Uint8Array {
  if (n === 0n) return Uint8Array.of(0x00);
  if (n >= 1n && n <= 16n) return Uint8Array.of(0x50 + Number(n));
  if (n < 0n || n > 0x7fffffffn) throw new Error(`script number ${n}`);
  const bytes: number[] = [];
  let v = n;
  while (v > 0n) {
    bytes.push(Number(v & 0xffn));
    v >>= 8n;
  }
  if ((bytes[bytes.length - 1]! & 0x80) !== 0) bytes.push(0);
  return pushData(Uint8Array.from(bytes));
}

export function poolWitnessPushes(w: PoolUnlockWitness): Uint8Array {
  const steps = encodeWalkSteps(w.walkIndex, w.walkPath);
  const spentSteps = encodeWalkSteps(w.spentIndex, w.spentPath);
  const parts = [
    pushData(w.walkLeaf),
    pushData(steps),
    pushData(w.nullifier),
    pushScriptNumber(w.amountSats),
    pushData(w.rho),
    pushData(w.owner),
    pushData(w.amountCommit),
    pushData(w.spentLeaf),
    pushData(spentSteps),
  ];
  const n = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function p2sh32Unlocking(
  w?: PoolUnlockWitness,
  layerRoots?: Uint8Array[] | Uint8Array,
  opts?: {
    slotKernels?: number;
    tape?: TapePin;
    /** Option B: must match the lock's step pins, for the same reason. */
    stepLocks?: readonly Uint8Array[];
    booleanity?: boolean;
  },
): Uint8Array {
  const redeem = pushData(compilePoolCovenant(opts));
  const prefix =
    layerRoots instanceof Uint8Array && layerRoots.length >= AIR_PACKED_SIZE
      ? pushData(layerRoots)
      : encodeLayerRootsPrefix(Array.isArray(layerRoots) ? layerRoots : []);
  if (!w) {
    const out = new Uint8Array(prefix.length + redeem.length);
    out.set(prefix, 0);
    out.set(redeem, prefix.length);
    return out;
  }
  const wit = poolWitnessPushes(w);
  const out = new Uint8Array(prefix.length + wit.length + redeem.length);
  out.set(prefix, 0);
  out.set(wit, prefix.length);
  out.set(redeem, prefix.length + wit.length);
  return out;
}

export function p2sUnlocking(w?: PoolUnlockWitness, layerRoots?: Uint8Array[] | Uint8Array): Uint8Array {
  const prefix =
    layerRoots instanceof Uint8Array && layerRoots.length >= AIR_PACKED_SIZE
      ? pushData(layerRoots)
      : encodeLayerRootsPrefix(Array.isArray(layerRoots) ? layerRoots : []);
  if (!w) return prefix;
  const wit = poolWitnessPushes(w);
  const out = new Uint8Array(prefix.length + wit.length);
  out.set(prefix, 0);
  out.set(wit, prefix.length);
  return out;
}

export function walkWitnessFromAuth(
  auth: {
    leaf: Uint8Array;
    index: number;
    path: Uint8Array[];
    nullifier: Uint8Array;
    createdLeaf: Uint8Array;
    createdIndex: number;
    createdPath: Uint8Array[];
    amountSats: bigint;
    publicDeltaSats: bigint;
    amountCommit: Uint8Array;
    rho: Uint8Array;
    owner: Uint8Array;
  },
  oldNoteRoot: Uint8Array,
  newNoteRoot: Uint8Array,
): PoolUnlockWitness {
  const same =
    oldNoteRoot.length === newNoteRoot.length && oldNoteRoot.every((b, i) => b === newNoteRoot[i]);
  const amountSats = auth.publicDeltaSats;
  return {
    walkLeaf: same ? auth.leaf : auth.createdLeaf,
    walkPath: same ? auth.path : auth.createdPath,
    walkIndex: same ? auth.index : auth.createdIndex,
    nullifier: auth.nullifier,
    amountSats,
    rho: auth.rho,
    owner: auth.owner,
    amountCommit: auth.amountCommit,
    spentLeaf: auth.leaf,
    spentPath: auth.path,
    spentIndex: auth.index,
  };
}
