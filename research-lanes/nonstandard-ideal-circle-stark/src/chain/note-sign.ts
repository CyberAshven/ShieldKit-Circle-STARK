/**
 * Owner signature on a note-auth input.
 * Schnorr, SIGHASH_ALL|FORKID, over the P2SH32 redeem: it commits to every
 * outpoint and every output, so nobody who sees the opened note can redirect it.
 */
import { generateSigningSerializationBch, hash256, secp256k1 } from "@bitauth/libauth";
import { ownerPublicKey } from "../pool/notes.ts";

export const NOTE_SIG_BYTES = 65;
const SIGHASH_ALL_FORKID = 0x41;

type SignableTx = {
  version: number;
  locktime: number;
  inputs: Array<{
    outpointTransactionHash: Uint8Array;
    outpointIndex: number;
    sequenceNumber: number;
    unlockingBytecode: Uint8Array;
  }>;
  outputs: Array<{ lockingBytecode: Uint8Array; valueSatoshis: bigint; token?: unknown }>;
};

/** Unlocking prefix: placeholder signature, then the owner public key. */
export function noteSigPlaceholder(): Uint8Array {
  return new Uint8Array(NOTE_SIG_BYTES);
}

/** Replace the placeholder (the first push) of input `inputIndex` with a real signature. */
export function signNoteInput(args: {
  transaction: SignableTx;
  inputIndex: number;
  valueSatoshis: bigint;
  redeem: Uint8Array;
  ownerSecret: Uint8Array;
}): void {
  const input = args.transaction.inputs[args.inputIndex];
  if (!input) throw new Error("note signature: no such input");
  const unlocking = input.unlockingBytecode;
  if (unlocking[0] !== NOTE_SIG_BYTES || unlocking[NOTE_SIG_BYTES + 1] !== 33) {
    throw new Error("note signature: unlocking does not start with <sig> <owner key>");
  }
  const serialization = generateSigningSerializationBch(
    {
      inputIndex: args.inputIndex,
      // Only this input's value and token enter a SIGHASH_ALL|FORKID preimage.
      sourceOutputs: args.transaction.inputs.map((_, i) => ({
        lockingBytecode: new Uint8Array(),
        valueSatoshis: i === args.inputIndex ? args.valueSatoshis : 0n,
      })),
      transaction: args.transaction as never,
    },
    { coveredBytecode: args.redeem, signingSerializationType: Uint8Array.of(SIGHASH_ALL_FORKID) },
  );
  const sig = secp256k1.signMessageHashSchnorr(args.ownerSecret, hash256(serialization));
  if (typeof sig === "string") throw new Error(`note signature: ${sig}`);
  const out = new Uint8Array(unlocking);
  out.set(sig, 1);
  out[NOTE_SIG_BYTES] = SIGHASH_ALL_FORKID;
  input.unlockingBytecode = out;
}

export { ownerPublicKey };
