import {
  binToHex,
  encodeTransaction,
  generateTransaction,
  hashTransaction,
  hexToBin,
  walletTemplateP2pkhNonHd,
  walletTemplateToCompilerBCH,
} from "@bitauth/libauth";
import { encodePublicPaa1, encodeState, STATE_BASE_SATS, utxoValueFor, type AnyAmountState } from "../pool/state.ts";
import { concatBytes, isZero32 } from "../pool/bytes.ts";
import { LAB_PAYOUT_LOCKING } from "./payout.ts";
import { createLabWallet, p2pkhLockingOf, privateKeyOf, type LabWallet } from "./wallet.ts";
import { broadcast, connectChipnet, getTx, listUnspent } from "./electrum.ts";

async function sleep(ms: number): Promise<void> {
  await new Promise((r) => setTimeout(r, ms));
}

async function broadcastWithRetry(client: Awaited<ReturnType<typeof connectChipnet>>, rawHex: string): Promise<string> {
  let last: Error | undefined;
  for (let i = 0; i < 5; i += 1) {
    try {
      return await broadcast(client, rawHex);
    } catch (e) {
      last = e instanceof Error ? e : new Error(String(e));
      const msg = last.message.toLowerCase();
      if (!msg.includes("missing") && !msg.includes("orphan") && !msg.includes("bad-txns-inputs")) {
        throw last;
      }
      await sleep(1500 * (i + 1));
    }
  }
  throw last ?? new Error("broadcast retry exhausted");
}

async function waitForTx(client: Awaited<ReturnType<typeof connectChipnet>>, txid: string): Promise<void> {
  for (let i = 0; i < 8; i += 1) {
    try {
      await getTx(client, txid);
      return;
    } catch {
      await sleep(1000);
    }
  }
}
import {
  compilePoolCovenant,
  p2sUnlocking,
  p2sh32Unlocking,
  poolLockP2s,
  poolLockP2sFor,
  poolKernelLocks,
  type TapePin,
  poolLockP2sh32,
} from "./covenant-p2s.ts";
import { decodeFriProof } from "../backends/circle/fri.ts";
import { decodeState } from "../pool/state.ts";
import { compileFriQueryLockP2sh32, FRI_KERNEL_INPUTS } from "./fri-kernel.ts";
import {
  DUST_SATS,
  successorFeeCoinSats,
  successorFeeSats,
  TAPE_HOP_OUT_SATS,
  type TxEnvelope,
} from "./envelope.ts";
import { tapeDoneUnlocking, tapeHopUnlocking } from "./tape-tip.ts";
import { collectFriOpenings, friShardUnlockings, openingPairsBlob, packedWithPairs, queryPairShard } from "./fri-openings.ts";
import {
  cqzKernelUnlocking,
  AIR_PACKED_SIZE,
  encodeAirPacked,
  SLOT_KERNEL_COUNT,
  SLOT_KERNEL_COUNT_CONSENSUS,
  SLOTS_PER_KERNEL,
  slotsKernelUnlocking,
} from "./air-cqz.ts";
import { foldBooleanityPins, foldKernelCount, foldKernelUnlocking, foldQueriesPerKernel, slotInputsCount } from "./fold-kernel.ts";
import { grindKernelUnlocking } from "./grind-kernel.ts";
import { algebraicCKernelUnlocking } from "./algebraic-c-kernel.ts";
import {
  compileNoteAuthStepKernel,
  compileNoteAuthStepLockP2sh32,
  noteAuthStepUnlocking,
  type StepSpec,
} from "./note-auth-step-kernel.ts";
import { signNoteInput } from "./note-sign.ts";
import {
  compileNoteAuthKernel,
  noteAuthUnlockingFromProof,
  prefixExtraKernelCount,
} from "./note-auth-kernel.ts";
import {
  booleanityKernelCount,
  occupancyBoolUnlockings,
} from "./booleanity-kernel.ts";
import type { PoolStatement } from "../pool/statement.ts";
import type { Note } from "../pool/notes.ts";

export type LockKind = "p2s" | "p2sh32";

export type MeasuredTx = {
  raw: Uint8Array;
  txid: string;
  txBytes: number;
  unlockingBytes: number;
  lockP2sBytes: number;
  lockP2sh32Bytes: number;
  proofBytes: number;
  proofSlotBytes: number;
  lockKind: LockKind;
  changeValue?: number;
};

export function proofSlot(proof: Uint8Array): Uint8Array {
  return proof;
}

function compiler() {
  return walletTemplateToCompilerBCH(walletTemplateP2pkhNonHd);
}

function lockOf(
  kind: LockKind,
  slotKernels = SLOT_KERNEL_COUNT,
  tape?: TapePin,
  stepLocks: readonly Uint8Array[] = [],
  booleanity?: boolean,
): Uint8Array {
  return kind === "p2s"
    ? poolLockP2sFor({ slotKernels, tape, stepLocks, booleanity })
    : poolLockP2sh32({ slotKernels, tape, stepLocks, booleanity });
}

function measureOf(
  raw: Uint8Array,
  unlockingBytes: number,
  proof: Uint8Array,
  lockKind: LockKind,
): MeasuredTx {
  return {
    raw,
    txid: hashTransaction(raw),
    txBytes: raw.length,
    unlockingBytes,
    lockP2sBytes: poolLockP2s().length,
    lockP2sh32Bytes: poolLockP2sh32().length,
    proofBytes: proof.length,
    proofSlotBytes: 0,
    lockKind,
  };
}

/**
 * Genesis: P2PKH funds a P2S / P2SH32 five-point cell.
 * NFT commitment is the 128-byte PAA1 state (Layla). Verify is the FRI-kernel
 * input on the successor — genesis only creates the cell.
 */
export function compileCovenantSpend(args: {
  wallet: LabWallet;
  utxo: { tx_hash: string; tx_pos: number; value: number };
  state: AnyAmountState;
  proof: Uint8Array;
  lockKind?: LockKind;
  slotKernels?: number;
  envelope?: TxEnvelope;
  /**
   * Envelope C: mint one sibling NFT per tape hop in the same (genesis) category,
   * each under its own hop lock and holding the OLD PAA1, which cqz reads at input
   * 0. They land at vout 2..; change stays at vout 1.
   */
  siblingNfts?: { lockingBytecodes: readonly Uint8Array[]; satsEach?: bigint };
  /** Envelope C: pin the last hop's `done` token and the proof digest at genesis. */
  tape?: TapePin;
  /**
   * Option B: the per-note step-kernel locks the successor will carry. Genesis
   * commits the covenant, so the same list has to be known here or the
   * successor cannot spend what genesis created.
   */
  stepLocks?: readonly Uint8Array[];
  booleanity?: boolean;
}): MeasuredTx {
  const lockKind = args.lockKind ?? "p2sh32";
  const slotKernels = args.slotKernels ?? SLOT_KERNEL_COUNT_CONSENSUS;
  const wantBool = args.booleanity ?? args.envelope === "consensus";
  const c = compiler();
  const data = { keys: { privateKeys: { key: privateKeyOf(args.wallet) } } };
  const siblingLocks = args.siblingNfts?.lockingBytecodes ?? [];
  const siblingCount = siblingLocks.length;
  // A token output with a 128-byte commitment is ~210 B, so BCH dust is
  // ~3*(210+148) = ~1074 sats. 1000 drew "dust (code 64)" at genesis.
  const siblingSats = args.siblingNfts?.satsEach ?? 3_000n;
  // A 128-byte-commitment token output is ~170 B; 1200 only covers the base tx.
  const fee = 1_200n + BigInt(siblingCount) * 200n;
  const value = utxoValueFor(args.state);
  const change = BigInt(args.utxo.value) - value - fee - BigInt(siblingCount) * siblingSats;
  if (change < 546n) throw new Error("utxo too small for covenant spend");

  const commitment = encodePublicPaa1(args.state);
  if (commitment.length !== 128) throw new Error("PAA1 must be 128 bytes");

  const generated = generateTransaction({
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointIndex: args.utxo.tx_pos,
        outpointTransactionHash: hexToBin(args.utxo.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: {
          compiler: c,
          script: "unlock",
          data,
          valueSatoshis: BigInt(args.utxo.value),
        },
      },
    ],
    outputs: [
      {
        lockingBytecode: lockOf(
          lockKind,
          slotKernels,
          args.tape,
          args.stepLocks ?? [],
          wantBool,
        ),
        valueSatoshis: value,
        token: {
          amount: 0n,
          category: hexToBin(args.utxo.tx_hash),
          nft: { capability: "mutable", commitment },
        },
      },
      {
        lockingBytecode: { compiler: c, script: "lock", data },
        valueSatoshis: change,
      },
      ...siblingLocks.map((lockingBytecode) => ({
        lockingBytecode,
        valueSatoshis: siblingSats,
        token: {
          amount: 0n,
          category: hexToBin(args.utxo.tx_hash),
          nft: {
            capability: "mutable" as const,
            commitment,
          },
        },
      })),
    ],
  });
  if (!generated.success) {
    throw new Error(`covenant spend: ${JSON.stringify(generated.errors).slice(0, 500)}`);
  }
  const raw = encodeTransaction(generated.transaction);
  const measured = measureOf(raw, generated.transaction.inputs[0]!.unlockingBytecode.length, args.proof, lockKind);
  measured.changeValue = Number(change);
  return measured;
}

/**
 * Five-point successor: pool input 0 + FRI/fold/slot kernels.
 * Withdraws do **not** take a user P2PKH fee input (no relayer). Miner fee
 * comes from kernel-carrier sats. Deposits still need a funder for the net.
 */
export function compileCovenantSuccessor(args: {
  wallet?: LabWallet;
  feeUtxo?: { tx_hash: string; tx_pos: number; value: number };
  pool: {
    tx_hash: string;
    tx_pos: number;
    value: number | bigint;
    category: Uint8Array;
    commitment: Uint8Array;
  };
  newState: AnyAmountState;
  proof: Uint8Array;
  statement?: PoolStatement;
  lockKind?: LockKind;
  kernelUtxo?: { tx_hash: string; tx_pos: number; value: number };
  kernelUtxos?: Array<{ tx_hash: string; tx_pos: number; value: number }>;
  extraKernels?: Array<{ tx_hash: string; tx_pos: number; value: number }>;
  envelope?: TxEnvelope;
  slotKernels?: number;
  feeSats?: bigint;
  payoutLockingBytecode?: Uint8Array;
  extraPayouts?: Array<{ lockingBytecode: Uint8Array; sats: bigint }>;
  /** Last output (fee change). Default is a fresh P2PKH, not the funder. */
  changeLockingBytecode?: Uint8Array;
  /** Envelope C: the previous hop's `done` token. */
  tapeUtxo?: { tx_hash: string; tx_pos: number; value: number };
  /** When false, input 0 is an AIR carrier (tape hop), not the pool. */
  includePool?: boolean;
  /** Real AIR-carrier UTXO for tape hops (tests may omit and use a dummy prevout). */
  carrierUtxo?: { tx_hash: string; tx_pos: number; value: number };
  /** First FRI query index for fold/slot kernels on this hop. */
  queryStart?: number;
  /** How many foldPair kernels to run (default from slotKernels). */
  foldQueries?: number;
  /** Opened note for the B note-auth kernel (required when slotKernels > 4). */
  note?: Note;
  /** Change note when the withdraw appends. */
  change?: Note;
  /**
   * Option B (note-auth-step-kernel.ts): walk N notes in THIS transaction, one
   * step kernel per note, appended after the slots. The audited single-note
   * kernel is dropped when these are present - its one root step is exactly
   * what a batch cannot satisfy. The covenant pins each step lock by index, so
   * genesis must have been compiled with the same list.
   */
  stepSpends?: readonly StepSpec[];
  /** Tape hop: input 0's covenant and the lock its token moves to. */
  tapeHop?: { redeem: Uint8Array; doneLock: Uint8Array };
  /** Redeem of the previous hop's `done` output, spent as the last input. */
  tapeDoneRedeem?: Uint8Array;
  /** What the pool covenant pins (pay hop only). */
  tape?: TapePin;
  /** Envelope B SHA-in-C kernels. Default on when envelope is consensus. */
  booleanity?: boolean;
  /** Envelope C: one booleanity kernel on a tape hop (`start` is 0..2). */
  booleanitySlice?: { start: number; count: number };
}): MeasuredTx {
  const lockKind = args.lockKind ?? "p2sh32";
  const slotKernels =
    args.slotKernels ?? SLOT_KERNEL_COUNT_CONSENSUS;
  const occupancyA = args.envelope !== "consensus" && slotKernels > SLOT_KERNEL_COUNT;
  const wantBool = args.booleanity ?? args.envelope === "consensus";
  const boolStart = args.booleanitySlice?.start ?? 0;
  const boolN = args.booleanitySlice?.count ?? booleanityKernelCount(slotKernels, wantBool);
  const fee = args.feeSats ?? successorFeeSats(args.envelope ?? "standard");
  const value = utxoValueFor(args.newState);
  const poolIn = BigInt(args.pool.value);
  const net = value - poolIn;
  const depositNeed = net > 0n ? net : 0n;
  const userFee = Boolean(args.feeUtxo);
  const tape = Boolean(args.tapeUtxo);
  const stepSpends = args.stepSpends ?? [];
  const stepN = stepSpends.length;
  if (args.statement) {
    const spentNotes = Number(
      args.statement.newState.withdrawalCount - args.statement.oldState.withdrawalCount,
    );
    if (args.includePool !== false && spentNotes > 1 && stepN !== spentNotes) {
      throw new Error(
        `H1: ${spentNotes}-note withdraw requires ${spentNotes} step kernels (got ${stepN}); extras in verifyFri are not a B successor`,
      );
    }
  }
  const stepLocks = stepSpends.map(compileNoteAuthStepLockP2sh32);
  // A batch drops the audited kernel: one SHA256(old || nf) == new step cannot
  // express N insertions, and the step kernels do that job instead.
  // Tape hops carry proof work only: every note check runs in the pool spend.
  const wantNote = args.includePool !== false && stepN === 0;
  if (depositNeed > 0n && !args.feeUtxo) {
    throw new Error("deposit successor needs a funder utxo for the net");
  }
  if (userFee && !args.wallet) throw new Error("fee utxo needs a wallet to sign");
  if (tape && !args.tapeDoneRedeem) throw new Error("tape utxo needs its done redeem");
  if (args.includePool === false && !args.tapeHop) throw new Error("a tape hop needs its covenant");
  const signP2pkh = userFee;
  const c = signP2pkh ? compiler() : undefined;
  const data = signP2pkh ? { keys: { privateKeys: { key: privateKeyOf(args.wallet!) } } } : undefined;
  const change =
    userFee && args.feeUtxo
      ? BigInt(args.feeUtxo.value) - fee - depositNeed
      : 0n;
  if (userFee && change < DUST_SATS) throw new Error("fee utxo too small for successor");
  const withdrawSats = net < 0n ? -net : 0n;
  const payoutLock = args.payoutLockingBytecode ?? LAB_PAYOUT_LOCKING;
  const extraPayouts = args.extraPayouts ?? [];
  if (extraPayouts.length > 0) {
    const paySum = extraPayouts.reduce((n, p) => n + p.sats, 0n);
    if (paySum !== withdrawSats) {
      throw new Error(`extraPayouts sum ${paySum} != pool net ${withdrawSats} (would steal or leak reserve)`);
    }
  }
  const wantPayout =
    Boolean(args.statement) &&
    args.statement!.publicAmountSats < 0n &&
    !isZero32(args.statement!.payoutLockingDigest);
  const payoutOutputs =
    extraPayouts.length > 0
      ? extraPayouts.map((p) => ({ lockingBytecode: p.lockingBytecode, valueSatoshis: p.sats }))
      : wantPayout
        ? [{ lockingBytecode: payoutLock, valueSatoshis: withdrawSats }]
        : [];
  const commitment = encodePublicPaa1(args.newState);
  const oldState = decodeState(args.pool.commitment);
  const decoded = decodeFriProof(args.proof);
  const packed = args.statement ? encodeAirPacked(args.statement, decoded) : decoded.layerRoots;
  const carrierPacked =
    packed instanceof Uint8Array && packed.length >= AIR_PACKED_SIZE
      ? packed.length === AIR_PACKED_SIZE
        ? packedWithPairs(packed, args.proof)
        : packed
      : packed;
  const includePool = args.includePool !== false;
  const queryStart = args.queryStart ?? 0;
  const foldN = args.foldQueries ?? foldKernelCount(slotKernels);
  const slotN = args.foldQueries !== undefined ? args.foldQueries : slotInputsCount(slotKernels);
  const unlocking = includePool
    ? lockKind === "p2s"
      ? p2sUnlocking(undefined, carrierPacked)
      : p2sh32Unlocking(undefined, carrierPacked, {
          slotKernels,
          tape: args.tape,
          stepLocks,
          booleanity: wantBool,
        })
    : new Uint8Array();
  const shards = friShardUnlockings(args.proof, { allPairGroups: foldN > 1 });
  const dummy = "44".repeat(32);
  const kernels = args.kernelUtxos ??
    (args.kernelUtxo
      ? [args.kernelUtxo]
      : shards.map((_, i) => ({ tx_hash: dummy, tx_pos: i, value: 1000 })));
  if (kernels.length !== FRI_KERNEL_INPUTS) {
    throw new Error(`need ${FRI_KERNEL_INPUTS} FRI kernel UTXOs, got ${kernels.length}`);
  }
  // A batch drops the audited kernel, so the prefix is cqz+grind+algC = 3 even at
  // 36 slots. The covenant computes
  // the same 3 (requireFriInputsAsm), and a mismatch here would shift every fold
  // and slot index by one.
  const prefixN =
    stepN > 0 ? 3 : prefixExtraKernelCount(includePool);
  const extraNeed = prefixN + foldN + slotN + boolN + stepN;
  const extras = [
    ...(args.extraKernels ?? [
      { tx_hash: dummy, tx_pos: 10, value: 1000 },
      ...(includePool
        ? [
            { tx_hash: dummy, tx_pos: 11, value: 1000 },
            { tx_hash: dummy, tx_pos: 12, value: 1000 },
          ]
        : []),
      ...(wantNote ? [{ tx_hash: dummy, tx_pos: includePool ? 13 : 11, value: 1000 }] : []),
      ...Array.from({ length: foldN }, (_, f) => ({ tx_hash: dummy, tx_pos: 10 + prefixN + f, value: 1000 })),
      ...Array.from({ length: slotN }, (_, i) => ({ tx_hash: dummy, tx_pos: 10 + prefixN + foldN + i, value: 1000 })),
      ...Array.from({ length: boolN }, (_, i) => ({
        tx_hash: dummy,
        tx_pos: 10 + prefixN + foldN + slotN + i,
        value: 1000,
      })),
      ...Array.from({ length: stepN }, (_, i) => ({
        tx_hash: dummy,
        tx_pos: 10 + prefixN + foldN + slotN + boolN + i,
        value: 1000,
      })),
    ]),
  ];
  if (extras.length !== extraNeed) {
    throw new Error(`need ${extraNeed} extra kernel UTXOs, got ${extras.length}`);
  }
  const boolInput0 = 1 + FRI_KERNEL_INPUTS + prefixN + foldN + slotN;
  const foldPins = boolN > 0 ? foldBooleanityPins(boolInput0, boolStart, boolN) : [];
  if (wantNote) {
    if (!args.note) throw new Error("note-auth kernel needs the opened note (not the OTP-masked proof field)");
    if (!args.statement) throw new Error("note-auth kernel needs the statement");
  }

  const airPacked =
    packed instanceof Uint8Array && packed.length >= AIR_PACKED_SIZE
      ? packed.subarray(0, AIR_PACKED_SIZE)
      : args.statement
        ? encodeAirPacked(args.statement, decoded)
        : undefined;
  const in0 = includePool
    ? {
        outpointIndex: args.pool.tx_pos,
        outpointTransactionHash: hexToBin(args.pool.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: unlocking,
      }
    : {
        outpointIndex: args.carrierUtxo?.tx_pos ?? 0,
        outpointTransactionHash: hexToBin(args.carrierUtxo?.tx_hash ?? "aa".repeat(32)),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: tapeHopUnlocking(p2sUnlocking(undefined, carrierPacked), args.tapeHop!.redeem),
      };
  const baseInputs = [
      in0,
      ...shards.map((friUnlock, i) => ({
        outpointIndex: kernels[i]!.tx_pos,
        outpointTransactionHash: hexToBin(kernels[i]!.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: friUnlock,
      })),
      {
        outpointIndex: extras[0]!.tx_pos,
        outpointTransactionHash: hexToBin(extras[0]!.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: cqzKernelUnlocking(Array.isArray(carrierPacked) ? carrierPacked[0]! : carrierPacked),
      },
      ...(includePool
        ? [
            {
              outpointIndex: extras[1]!.tx_pos,
              outpointTransactionHash: hexToBin(extras[1]!.tx_hash),
              sequenceNumber: 0xffffffff,
              unlockingBytecode: grindKernelUnlocking(
                airPacked,
                occupancyA ? undefined : decoded.shaBit?.compact,
              ),
            },
            {
              outpointIndex: extras[2]!.tx_pos,
              outpointTransactionHash: hexToBin(extras[2]!.tx_hash),
              sequenceNumber: 0xffffffff,
              unlockingBytecode: algebraicCKernelUnlocking(),
            },
          ]
        : []),
      ...(wantNote
        ? [
            {
              outpointIndex: extras[includePool ? 3 : 1]!.tx_pos,
              outpointTransactionHash: hexToBin(extras[includePool ? 3 : 1]!.tx_hash),
              sequenceNumber: 0xffffffff,
              unlockingBytecode: noteAuthUnlockingFromProof({
                shaBit: boolN > 0,
                note: args.note!,
                change: args.change,
                proof: args.proof,
                statement: args.statement!,
              }),
            },
          ]
        : []),
      ...Array.from({ length: foldN }, (_, f) => ({
        outpointIndex: extras[prefixN + f]!.tx_pos,
        outpointTransactionHash: hexToBin(extras[prefixN + f]!.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: foldKernelUnlocking(
          foldQueriesPerKernel(slotKernels),
          queryStart + f * foldQueriesPerKernel(slotKernels),
          airPacked,
          queryPairShard(args.proof, queryStart + f * foldQueriesPerKernel(slotKernels), foldQueriesPerKernel(slotKernels)),
          occupancyA ? undefined : decoded.shaBit?.shards[f],
          f === 0 ? foldPins : [],
        ),
      })),
      ...Array.from({ length: slotN }, (_, i) => ({
        outpointIndex: extras[prefixN + foldN + i]!.tx_pos,
        outpointTransactionHash: hexToBin(extras[prefixN + foldN + i]!.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: slotsKernelUnlocking(
          (queryStart + i) * (slotKernels > SLOT_KERNEL_COUNT ? SLOTS_PER_KERNEL : 1),
          slotKernels > SLOT_KERNEL_COUNT ? SLOTS_PER_KERNEL : 1,
          airPacked,
        ),
      })),
      ...(boolN > 0
        ? occupancyBoolUnlockings(
            {
              note: args.note ?? stepSpends[0]!.note,
              statement: args.statement!,
              packed: airPacked ?? encodeAirPacked(args.statement!, decoded),
            },
            { start: boolStart, count: boolN },
          ).map((unlocking, i) => ({
            outpointIndex: extras[prefixN + foldN + slotN + i]!.tx_pos,
            outpointTransactionHash: hexToBin(extras[prefixN + foldN + slotN + i]!.tx_hash),
            sequenceNumber: 0xffffffff,
            unlockingBytecode: unlocking,
          }))
        : []),
      ...stepSpends.map((sp, i) => ({
        outpointIndex: extras[prefixN + foldN + slotN + boolN + i]!.tx_pos,
        outpointTransactionHash: hexToBin(extras[prefixN + foldN + slotN + boolN + i]!.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: noteAuthStepUnlocking(sp),
      })),
      ...(userFee && args.feeUtxo && c && data
        ? [
            {
              outpointIndex: args.feeUtxo.tx_pos,
              outpointTransactionHash: hexToBin(args.feeUtxo.tx_hash),
              sequenceNumber: 0xffffffff,
              unlockingBytecode: {
                compiler: c,
                script: "unlock",
                data,
                valueSatoshis: BigInt(args.feeUtxo.value),
              },
            },
          ]
        : []),
      ...(args.tapeUtxo && args.tapeDoneRedeem
        ? [
            {
              outpointIndex: args.tapeUtxo.tx_pos,
              outpointTransactionHash: hexToBin(args.tapeUtxo.tx_hash),
              sequenceNumber: 0xffffffff,
              unlockingBytecode: tapeDoneUnlocking(args.tapeDoneRedeem),
            },
          ]
        : []),
  ];
  const outputs = includePool
    ? [
      {
        lockingBytecode: lockOf(
          lockKind,
          slotKernels,
          args.tape,
          stepLocks,
          wantBool,
        ),
        valueSatoshis: value,
        token: {
          amount: 0n,
          category: args.pool.category,
          nft: { capability: "mutable" as const, commitment },
        },
      },
      ...payoutOutputs,
      ...(userFee
        ? [
            {
              lockingBytecode: args.changeLockingBytecode ?? p2pkhLockingOf(createLabWallet()),
              valueSatoshis: change,
            },
          ]
        : []),
    ]
    : [
        {
          // The only output. It carries the NEW commitment because cqz reads
          // OP_OUTPUTTOKENCOMMITMENT <0>, and its token is what proves to the next
          // spend that this hop ran.
          lockingBytecode: args.tapeHop!.doneLock,
          valueSatoshis: TAPE_HOP_OUT_SATS,
          token: {
            amount: 0n,
            category: args.pool.category,
            nft: { capability: "mutable" as const, commitment },
          },
        },
      ];
  const generated = generateTransaction({ version: 2, locktime: 0, inputs: baseInputs, outputs });
  if (!generated.success) {
    throw new Error(`covenant successor: ${JSON.stringify(generated.errors).slice(0, 500)}`);
  }
  // The owner signs once every outpoint and output is final.
  const kernel0 = 1 + FRI_KERNEL_INPUTS;
  if (wantNote) {
    signNoteInput({
      transaction: generated.transaction,
      inputIndex: kernel0 + 3,
      valueSatoshis: BigInt(extras[3]!.value),
      redeem: compileNoteAuthKernel(boolN > 0),
      ownerSecret: args.note!.ownerSecret,
    });
  }
  const step0 = prefixN + foldN + slotN + boolN;
  stepSpends.forEach((sp, i) =>
    signNoteInput({
      transaction: generated.transaction,
      inputIndex: kernel0 + step0 + i,
      valueSatoshis: BigInt(extras[step0 + i]!.value),
      redeem: compileNoteAuthStepKernel(sp),
      ownerSecret: sp.note.ownerSecret,
    }),
  );
  const raw = encodeTransaction(generated.transaction);
  const poolUnlock = generated.transaction.inputs[0]!.unlockingBytecode.length;
  return measureOf(raw, poolUnlock, args.proof, lockKind);
}

export function measureCovenantSpend(state: AnyAmountState, proof: Uint8Array, lockKind: LockKind = "p2sh32"): MeasuredTx {
  return compileCovenantSpend({
    wallet: createLabWallet(),
    utxo: { tx_hash: "11".repeat(32), tx_pos: 0, value: 1_000_000 },
    state,
    proof,
    lockKind,
  });
}

export function measureGenesisAndSuccessor(statement: PoolStatement, proof: Uint8Array, note: Note, change?: Note): {
  genesisP2sh32: MeasuredTx;
  genesisP2s: MeasuredTx;
  successorP2sh32: MeasuredTx;
} {
  const state = statement.oldState;
  const wallet = createLabWallet();
  const genesisP2sh32 = compileCovenantSpend({
    wallet,
    utxo: { tx_hash: "11".repeat(32), tx_pos: 0, value: 2_000_000 },
    state,
    proof,
    lockKind: "p2sh32",
  });
  const genesisP2s = compileCovenantSpend({
    wallet,
    utxo: { tx_hash: "22".repeat(32), tx_pos: 0, value: 2_000_000 },
    state,
    proof,
    lockKind: "p2s",
  });
  const successorP2sh32 = compileCovenantSuccessor({
    wallet,
    feeUtxo: { tx_hash: "33".repeat(32), tx_pos: 0, value: 250_000 },
    pool: {
      tx_hash: genesisP2sh32.txid,
      tx_pos: 0,
      value: utxoValueFor(state),
      category: hexToBin("11".repeat(32)),
      commitment: encodePublicPaa1(state),
    },
    newState: statement.newState,
    proof,
    statement,
    note,
    change,
    lockKind: "p2sh32",
  });
  return { genesisP2sh32, genesisP2s, successorP2sh32 };
}

/** CashTokens genesis is only legal from a parent vout=0. */
export function compileSelfSendVout0(
  wallet: LabWallet,
  utxo: { tx_hash: string; tx_pos: number; value: number },
): { raw: Uint8Array; txid: string; value: number } {
  const c = compiler();
  const data = { keys: { privateKeys: { key: privateKeyOf(wallet) } } };
  const fee = 400n;
  const value = BigInt(utxo.value) - fee;
  if (value < 546n) throw new Error("utxo too small to prep genesis vout0");
  const generated = generateTransaction({
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointIndex: utxo.tx_pos,
        outpointTransactionHash: hexToBin(utxo.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: {
          compiler: c,
          script: "unlock",
          data,
          valueSatoshis: BigInt(utxo.value),
        },
      },
    ],
    outputs: [
      {
        lockingBytecode: { compiler: c, script: "lock", data },
        valueSatoshis: value,
      },
    ],
  });
  if (!generated.success) {
    throw new Error(`self-send: ${JSON.stringify(generated.errors).slice(0, 400)}`);
  }
  const raw = encodeTransaction(generated.transaction);
  return { raw, txid: hashTransaction(raw), value: Number(value) };
}

/** 10 FRI + bind-T + slot C=QZ carriers. Fat leftover is a fresh treasury, not the successor. */
export function compileFundVerifierKernels(
  wallet: LabWallet,
  utxo: { tx_hash: string; tx_pos: number; value: number },
  kernelSats = 1_000,
  slotKernels = SLOT_KERNEL_COUNT,
  feeCoinSats: bigint = successorFeeCoinSats("standard"),
  /** Option B: one carrier per step kernel, funded after the slots. When these
   *  are present the audited note-auth carrier is NOT funded, matching what the
   *  covenant expects (requireFriInputsAsm drops it for a batch). */
  stepLocks: readonly Uint8Array[] = [],
  /** Occupancy envelope A: 6 fused folds, note-auth, no booleanity kernels. */
  occupancyA = false,
): {
  raw: Uint8Array;
  txid: string;
  fri: Array<{ tx_hash: string; tx_pos: number; value: number }>;
  extra: Array<{ tx_hash: string; tx_pos: number; value: number }>;
  cargo: Array<{ tx_hash: string; tx_pos: number; value: number }>;
  changeValue: number;
  changePos: number;
  treasuryValue?: number;
  treasuryPos?: number;
  treasuryAddress?: string;
} {
  const c = compiler();
  const data = { keys: { privateKeys: { key: privateKeyOf(wallet) } } };
  const locks = poolKernelLocks({ slotKernels, booleanity: occupancyA ? false : undefined, stepLocks });
  const count = locks.length;
  const extraCount = count - FRI_KERNEL_INPUTS;
  // 10 FRI + bind-T + N slots is ~50 B/out; 1000 sats was under 1 sat/byte at N=36 (code 66).
  const fee = 2_000n + BigInt(count) * 80n;
  const minerPad = feeCoinSats;
  const leftover = BigInt(utxo.value) - BigInt(kernelSats) * BigInt(count) - minerPad - fee;
  if (leftover < DUST_SATS) throw new Error("utxo too small to fund verifier kernels");
  const treasuryWallet = createLabWallet();
  const fatFri = BigInt(kernelSats) + minerPad;
  const tail = [{ lockingBytecode: p2pkhLockingOf(treasuryWallet), valueSatoshis: leftover }];
  const generated = generateTransaction({
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointIndex: utxo.tx_pos,
        outpointTransactionHash: hexToBin(utxo.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: {
          compiler: c,
          script: "unlock",
          data,
          valueSatoshis: BigInt(utxo.value),
        },
      },
    ],
    outputs: [
      ...locks.map((lockingBytecode, i) => ({
        lockingBytecode,
        valueSatoshis: i === 0 ? fatFri : BigInt(kernelSats),
      })),
      ...tail,
    ],
  });
  if (!generated.success) {
    throw new Error(`fund verifier kernels: ${JSON.stringify(generated.errors).slice(0, 400)}`);
  }
  const raw = encodeTransaction(generated.transaction);
  const txid = hashTransaction(raw);
  return {
    raw,
    txid,
    fri: [
      { tx_hash: txid, tx_pos: 0, value: Number(fatFri) },
      ...Array.from({ length: FRI_KERNEL_INPUTS - 1 }, (_, i) => ({
        tx_hash: txid,
        tx_pos: i + 1,
        value: kernelSats,
      })),
    ],
    extra: Array.from({ length: extraCount }, (_, i) => ({
      tx_hash: txid,
      tx_pos: FRI_KERNEL_INPUTS + i,
      value: kernelSats,
    })),
    cargo: [],
    changeValue: Number(leftover),
    changePos: count,
    treasuryValue: Number(leftover),
    treasuryPos: count,
    treasuryAddress: treasuryWallet.address,
  };
}

/** Fund FRI-kernel P2SH32 carriers (one per proof shard) so the successor can spend them. */
export function compileFundFriKernels(
  wallet: LabWallet,
  utxo: { tx_hash: string; tx_pos: number; value: number },
  count = FRI_KERNEL_INPUTS,
  kernelSats = 1_000,
): {
  raw: Uint8Array;
  txid: string;
  kernels: Array<{ tx_hash: string; tx_pos: number; value: number }>;
  changeValue: number;
} {
  const c = compiler();
  const data = { keys: { privateKeys: { key: privateKeyOf(wallet) } } };
  const fee = 800n;
  const change = BigInt(utxo.value) - BigInt(kernelSats) * BigInt(count) - fee;
  if (change < 546n) throw new Error("utxo too small to fund FRI kernels");
  const generated = generateTransaction({
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointIndex: utxo.tx_pos,
        outpointTransactionHash: hexToBin(utxo.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: {
          compiler: c,
          script: "unlock",
          data,
          valueSatoshis: BigInt(utxo.value),
        },
      },
    ],
    outputs: [
      ...Array.from({ length: count }, (_, i) => ({
        lockingBytecode: compileFriQueryLockP2sh32(i),
        valueSatoshis: BigInt(kernelSats),
      })),
      { lockingBytecode: { compiler: c, script: "lock", data }, valueSatoshis: change },
    ],
  });
  if (!generated.success) {
    throw new Error(`fund kernels: ${JSON.stringify(generated.errors).slice(0, 400)}`);
  }
  const raw = encodeTransaction(generated.transaction);
  const txid = hashTransaction(raw);
  return {
    raw,
    txid,
    kernels: Array.from({ length: count }, (_, i) => ({ tx_hash: txid, tx_pos: i, value: kernelSats })),
    changeValue: Number(change),
  };
}

/** @deprecated use compileFundFriKernels */
export function compileFundFriKernel(
  wallet: LabWallet,
  utxo: { tx_hash: string; tx_pos: number; value: number },
  kernelSats = 1_000,
): { raw: Uint8Array; txid: string; kernel: { tx_hash: string; tx_pos: number; value: number }; changeValue: number } {
  const funded = compileFundFriKernels(wallet, utxo, 1, kernelSats);
  return { raw: funded.raw, txid: funded.txid, kernel: funded.kernels[0]!, changeValue: funded.changeValue };
}

export async function broadcastCovenantGenesis(
  wallet: LabWallet,
  state: AnyAmountState,
  proof: Uint8Array,
  lockKind: LockKind = "p2sh32",
): Promise<MeasuredTx & { broadcast: string; prepTxid?: string; categoryHex: string }> {
  const client = await connectChipnet();
  try {
    const utxos = await listUnspent(client, wallet.address);
    if (utxos.length === 0) throw new Error("no Chipnet coins — fund the lab address");
    let picked = utxos.reduce((a, b) => (a.value >= b.value ? a : b));
    let prepTxid: string | undefined;
    if (picked.tx_pos !== 0) {
      const prep = compileSelfSendVout0(wallet, picked);
      prepTxid = await broadcastWithRetry(client, binToHex(prep.raw));
      picked = { tx_hash: prep.txid, tx_pos: 0, value: prep.value, height: 0 };
      await waitForTx(client, prep.txid);
    }
    const measured = compileCovenantSpend({
      wallet,
      utxo: picked,
      state,
      proof,
      lockKind,
    });
    const txid = await broadcastWithRetry(client, binToHex(measured.raw));
    return { ...measured, broadcast: txid, prepTxid, categoryHex: picked.tx_hash };
  } finally {
    client.close();
  }
}

export { compilePoolCovenant, STATE_BASE_SATS };
