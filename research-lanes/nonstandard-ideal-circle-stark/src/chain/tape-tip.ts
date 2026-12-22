/**
 * Envelope C tape covenants. Own module so `chained.ts` and `covenant-spend.ts`
 * share it without a cycle.
 *
 * Genesis mints one pool-category NFT per tape hop, each under its own hop lock.
 * A hop spends its NFT as input 0 and moves it to `done[i]`. The next hop, and at
 * the end the pool, demand the previous `done` output WITH a pool-category token.
 * Pool-category tokens exist only because genesis minted them, and the hop locks
 * are the only way out for them, so a `done` token proves the hop really ran:
 *
 *   hop[i] requires   input-0 proof carrier hashes to `digest`
 *                     inputs 1..k are exactly the pinned kernel locks, then done[i-1]
 *                     one output: the pool-category token, under done[i]
 *   pool   requires   the same digest, and a pool-category token under done[last]
 *
 * A bare lock is not enough: anyone can pay sats to a P2SH32 address.
 */
import {
  binToHex,
  cashAssemblyToBin,
  encodeLockingBytecodeP2sh32,
  hash256,
} from "@bitauth/libauth";
import { concatBytes } from "../pool/bytes.ts";

export type TapeCovenant = {
  digest: Uint8Array;
  hopRedeems: Uint8Array[];
  hopLocks: Uint8Array[];
  doneRedeems: Uint8Array[];
  doneLocks: Uint8Array[];
};

function compile(asm: string): Uint8Array {
  const bin = cashAssemblyToBin(asm);
  if (typeof bin === "string") throw new Error(`tape covenant: ${bin}`);
  return bin;
}

const lockOf = (redeem: Uint8Array) => encodeLockingBytecodeP2sh32(hash256(redeem));

/** `kernelLocks[i]` are hop i's verifier inputs, in input order. */
export function tapeCovenant(digest: Uint8Array, kernelLocks: readonly Uint8Array[][]): TapeCovenant {
  if (digest.length !== 32) throw new Error(`tape digest must be 32 bytes, got ${digest.length}`);
  const doneRedeems = kernelLocks.map((_, i) => compile(`<0x${binToHex(digest)}> <${i}> OP_2DROP OP_1`));
  const doneLocks = doneRedeems.map(lockOf);
  const hopRedeems = kernelLocks.map((kernels, i) => {
    const pinned = i === 0 ? kernels : [...kernels, doneLocks[i - 1]!];
    const last = pinned.length;
    return compile(`
OP_HASH256 <0x${binToHex(digest)}> OP_EQUALVERIFY
OP_INPUTINDEX OP_0 OP_NUMEQUALVERIFY
OP_TXINPUTCOUNT <${last + 1}> OP_NUMEQUALVERIFY
${pinned.map((_, j) => `<${j + 1}> OP_UTXOBYTECODE${j === 0 ? "" : " OP_CAT"}`).join("\n")}
OP_HASH256 <0x${binToHex(hash256(concatBytes(...pinned)))}> OP_EQUALVERIFY
${i === 0 ? "" : `<${last}> OP_UTXOTOKENCATEGORY OP_0 OP_UTXOTOKENCATEGORY OP_EQUALVERIFY`}
OP_TXOUTPUTCOUNT OP_1 OP_NUMEQUALVERIFY
OP_0 OP_OUTPUTBYTECODE <0x${binToHex(doneLocks[i]!)}> OP_EQUALVERIFY
OP_0 OP_OUTPUTTOKENCATEGORY OP_0 OP_UTXOTOKENCATEGORY OP_EQUAL
`);
  });
  return { digest, hopRedeems, hopLocks: hopRedeems.map(lockOf), doneRedeems, doneLocks };
}

/** P2SH32 spend of a `done` output: just the redeem push. */
export function tapeDoneUnlocking(redeem: Uint8Array): Uint8Array {
  return pushRedeem(redeem);
}

/** Input 0 of a hop: the proof carrier the kernels read, then the hop redeem. */
export function tapeHopUnlocking(carrierPush: Uint8Array, redeem: Uint8Array): Uint8Array {
  return concatBytes(carrierPush, pushRedeem(redeem));
}

function pushRedeem(data: Uint8Array): Uint8Array {
  if (data.length <= 75) return Uint8Array.of(data.length, ...data);
  if (data.length <= 255) return Uint8Array.of(0x4c, data.length, ...data);
  return Uint8Array.of(0x4d, data.length & 0xff, (data.length >> 8) & 0xff, ...data);
}
