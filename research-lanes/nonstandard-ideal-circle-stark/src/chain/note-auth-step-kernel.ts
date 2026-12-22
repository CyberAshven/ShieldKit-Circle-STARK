/**
 * Note-auth STEP kernel: one input per note of a batch exit, all in the pool spend.
 *
 * The single-note kernel reads its old and new nullifier roots from the pool NFT,
 * so it can express one insertion. A batch of N makes N insertions, so each step
 * bakes its own window into its redeem: nullifier root rIn -> rOut and note root
 * noteIn -> noteOut. The covenant pins every step lock by index.
 *
 * Each step checks, in Script:
 *   amountCommit, leaf and nf are the SHA-256 of the opened amount, rho and owner key
 *   sig is the owner's signature over this transaction
 *   nf > prevNf (unsigned), so no two steps can carry one note
 *   SHA256(rIn || nf) == rOut
 *   leaf is at its slot under noteIn, and zero at that slot gives noteOut
 *   output `payoutIndex` pays exactly the opened amount
 * The first step ties rIn and noteIn to the pool's old commitment, the last ties
 * rOut and noteOut to the new one, so the windows form one chain between them.
 *
 * Batch exit is full-note only (`transition.ts`), so there is no change branch.
 */
import { cashAssemblyToBin, encodeLockingBytecodeP2sh32, hash256 } from "@bitauth/libauth";
import { concatBytes, sha256, writeI64LE, ZERO32 } from "../pool/bytes.ts";
import {
  cmpUnsignedLe,
  commitNote,
  IncrementalMerkle,
  nullifierOf,
  ownerPublicKey,
  type Note,
} from "../pool/notes.ts";
import { noteSigPlaceholder } from "./note-sign.ts";
import { defaultInternalHash, type InternalHash } from "../backends/circle/internal-hash.ts";
import {
  AMOUNT_COMMIT_ASM,
  EXTRACT_NF_ROOT,
  EXTRACT_NOTE_ROOT,
  NOTE_MERKLE_WALK_FULL,
  encodeWalkSteps,
} from "./note-merkle.ts";

export { cmpUnsignedLe };

function hexPush(data: Uint8Array): string {
  return `<0x${Buffer.from(data).toString("hex")}>`;
}

function pushData(data: Uint8Array): Uint8Array {
  if (data.length <= 75) return Uint8Array.of(data.length, ...data);
  if (data.length <= 255) return Uint8Array.of(0x4c, data.length, ...data);
  return Uint8Array.of(0x4d, data.length & 0xff, (data.length >> 8) & 0xff, ...data);
}

export type StepSpec = {
  note: Note;
  index: number;
  path: Uint8Array[];
  poolInstanceId: Uint8Array;
  rIn: Uint8Array;
  rOut: Uint8Array;
  /** The previous step's nullifier; ZERO32 for the first. */
  prevNf: Uint8Array;
  noteIn: Uint8Array;
  noteOut: Uint8Array;
  /** The output that pays this note. */
  payoutIndex: number;
  first: boolean;
  last: boolean;
};

/** The redeem depends on the window only, never on the note's opening. */
export type StepWindow = Omit<StepSpec, "note" | "index" | "path">;

function pinRoot(source: string, extract: string, root: Uint8Array): string {
  return `<0> ${source} ${extract} ${hexPush(root)} OP_EQUALVERIFY`;
}

/**
 * Unlocking (bottom→top): sig ownerKey amount8 rho steps.
 * The nullifier compare is UNSIGNED (`<0x00> OP_CAT OP_BIN2NUM`): a 32-byte value
 * with its top byte >= 0x80 would otherwise read as negative.
 */
export function noteAuthStepKernelAsm(w: StepWindow): string {
  for (const k of ["poolInstanceId", "rIn", "rOut", "prevNf", "noteIn", "noteOut"] as const) {
    if (w[k].length !== 32) throw new Error(`${k} must be 32 bytes, got ${w[k].length}`);
  }
  return `
${w.first ? pinRoot("OP_UTXOTOKENCOMMITMENT", EXTRACT_NF_ROOT, w.rIn) : ""}
${w.first ? pinRoot("OP_UTXOTOKENCOMMITMENT", EXTRACT_NOTE_ROOT, w.noteIn) : ""}
${w.last ? pinRoot("OP_OUTPUTTOKENCOMMITMENT", EXTRACT_NF_ROOT, w.rOut) : ""}
${w.last ? pinRoot("OP_OUTPUTTOKENCOMMITMENT", EXTRACT_NOTE_ROOT, w.noteOut) : ""}
OP_TOALTSTACK
OP_SIZE <32> OP_NUMEQUALVERIFY
OP_SWAP
OP_SIZE <8> OP_NUMEQUALVERIFY
OP_DUP
OP_BIN2NUM
OP_DUP
OP_0 OP_GREATERTHAN
OP_VERIFY
<${w.payoutIndex}> OP_OUTPUTVALUE
OP_NUMEQUALVERIFY
OP_OVER
${AMOUNT_COMMIT_ASM}
OP_OVER
OP_CAT
OP_2 OP_PICK
OP_SIZE <33> OP_NUMEQUALVERIFY
OP_SHA256
OP_DUP
OP_TOALTSTACK
OP_CAT
OP_SHA256
OP_SWAP
OP_FROMALTSTACK
OP_SWAP
OP_CAT
${hexPush(w.poolInstanceId)}
OP_SWAP
OP_CAT
OP_SHA256
OP_DUP
<0x00> OP_CAT OP_BIN2NUM
${hexPush(concatBytes(w.prevNf, Uint8Array.of(0)))} OP_BIN2NUM
OP_GREATERTHAN
OP_VERIFY
${hexPush(w.rIn)}
OP_SWAP
OP_CAT
OP_SHA256
${hexPush(w.rOut)}
OP_EQUALVERIFY
OP_FROMALTSTACK
OP_TUCK
${NOTE_MERKLE_WALK_FULL}
${hexPush(w.noteIn)}
OP_EQUALVERIFY
${hexPush(ZERO32)}
OP_SWAP
${NOTE_MERKLE_WALK_FULL}
${hexPush(w.noteOut)}
OP_EQUALVERIFY
OP_CHECKSIG
`;
}

export function compileNoteAuthStepKernel(w: StepWindow): Uint8Array {
  const bin = cashAssemblyToBin(noteAuthStepKernelAsm(w));
  if (typeof bin === "string") throw new Error(`note-auth-step-kernel: ${bin}`);
  return bin;
}

/** One address per window, so step j and step k cannot be swapped. */
export function compileNoteAuthStepLockP2sh32(w: StepWindow): Uint8Array {
  return encodeLockingBytecodeP2sh32(hash256(compileNoteAuthStepKernel(w)));
}

/** Unlocking with a placeholder signature; `signNoteInput` fills it in. */
export function noteAuthStepUnlocking(step: StepSpec): Uint8Array {
  return concatBytes(
    pushData(noteSigPlaceholder()),
    pushData(ownerPublicKey(step.note.ownerSecret)),
    pushData(writeI64LE(step.note.amountSats)),
    pushData(step.note.rho),
    pushData(encodeWalkSteps(step.index, step.path)),
    pushData(compileNoteAuthStepKernel(step)),
  );
}

/**
 * The running roots a batch walks through: R_0 = old root, R_i = SHA256(R_{i-1} ||
 * nf_i), R_N = new root. Returned inclusive, so `roots.length === nullifiers.length + 1`.
 */
export function stepRoots(oldNfRoot: Uint8Array, nullifiers: readonly Uint8Array[]): Uint8Array[] {
  const out = [new Uint8Array(oldNfRoot)];
  // Plain SHA-256: this must match the VM's OP_SHA256, not whichever InternalHash
  // knob the prover happens to be using.
  for (const nf of nullifiers) out.push(sha256(concatBytes(out[out.length - 1]!, nf)));
  return out;
}

/**
 * Order N spends the way the on-chain guard compares them, and derive every
 * step's (rIn, rOut, prevNf).
 *
 * The kernel reads its nullifier with `OP_BIN2NUM` after appending 0x00, so the
 * comparison is UNSIGNED LITTLE-ENDIAN: byte 31 is the most significant. Sorting
 * any other way produces a plan the VM rejects, so this comparator is part of the
 * contract, not a convenience.
 *
 * Strictly increasing order is what makes a duplicate note unsatisfiable: two
 * copies of one note share a nullifier, and `nf > prevNf` is false for equals.
 */
export function stepPlan(args: {
  oldNfRoot: Uint8Array;
  oldNoteRoot: Uint8Array;
  poolInstanceId: Uint8Array;
  /** In payout order: `spends[i]` is paid by output 1 + i. */
  spends: ReadonlyArray<{ note: Note; index: number; path: Uint8Array[] }>;
  hash?: InternalHash;
}): {
  spends: StepSpec[];
  roots: Uint8Array[];
  noteRoots: Uint8Array[];
} {
  const hash = args.hash ?? defaultInternalHash();
  const ordered = args.spends.map((s, i) => ({
    ...s,
    payoutIndex: 1 + i,
    nf: nullifierOf(s.note, args.poolInstanceId, hash),
  }));
  ordered.sort((a, b) => cmpUnsignedLe(a.nf, b.nf));
  for (let i = 1; i < ordered.length; i += 1) {
    if (cmpUnsignedLe(ordered[i - 1]!.nf, ordered[i]!.nf) === 0) {
      throw new Error(`duplicate note at position ${i}: the same note cannot be spent twice`);
    }
  }
  const roots = stepRoots(args.oldNfRoot, ordered.map((s) => s.nf));
  const noteRoots = [new Uint8Array(args.oldNoteRoot)];
  for (const [i, s] of ordered.entries()) {
    const leaf = commitNote(s.note, hash);
    if (cmpUnsignedLe(IncrementalMerkle.rootFrom(leaf, s.index, s.path, hash), noteRoots[i]!) !== 0) {
      throw new Error(`step ${i}: the note path does not open the running note root`);
    }
    noteRoots.push(IncrementalMerkle.rootFrom(ZERO32, s.index, s.path, hash));
  }
  return {
    spends: ordered.map((s, i) => ({
      note: s.note,
      index: s.index,
      path: s.path,
      poolInstanceId: args.poolInstanceId,
      rIn: roots[i]!,
      rOut: roots[i + 1]!,
      prevNf: i === 0 ? new Uint8Array(32) : ordered[i - 1]!.nf,
      noteIn: noteRoots[i]!,
      noteOut: noteRoots[i + 1]!,
      payoutIndex: s.payoutIndex,
      first: i === 0,
      last: i === ordered.length - 1,
    })),
    roots,
    noteRoots,
  };
}
