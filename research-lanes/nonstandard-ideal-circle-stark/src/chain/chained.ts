/**
 * Envelope C: pre-signed unconfirmed chain. Tape hops check proof slices and never
 * pay. The last hop spends the pool, runs every note check, and needs the last
 * hop's `done` token, so a missing hop makes it invalid (tape-tip.ts).
 * BCHN still takes one tx at a time (not Core 1p1c). Notes stay unspent until pay
 * lands.
 */
import {
  encodeTransaction,
  generateTransaction,
  hash256,
  hashTransaction,
  hexToBin,
  walletTemplateP2pkhNonHd,
  walletTemplateToCompilerBCH,
} from "@bitauth/libauth";
import { concatBytes } from "../pool/bytes.ts";
import { tapeCovenant, tapeDoneUnlocking, type TapeCovenant } from "./tape-tip.ts";
import type { StepSpec } from "./note-auth-step-kernel.ts";
import { compileCovenantSuccessor, type MeasuredTx } from "./covenant-spend.ts";
import {
  AIR_PACKED_SIZE,
  compileCqzLockP2sh32,
  compileSlotsLockP2sh32,
  encodeAirPacked,
} from "./air-cqz.ts";
import { packedWithPairs } from "./fri-openings.ts";
import { compileBooleanityLockP2sh32, BOOL_KERNEL_COUNT, BOOL_SHARD_QUERIES } from "./booleanity-kernel.ts";
import { compileFoldLockP2sh32, foldBooleanityPins } from "./fold-kernel.ts";
import { compileFriQueryLockP2sh32, FRI_KERNEL_INPUTS } from "./fri-kernel.ts";
import { successorFeeCoinSats, TAPE_HOP_OUT_SATS } from "./envelope.ts";
import { FRI_QUERIES } from "../backends/circle/params.ts";
import { SLOT_KERNEL_COUNT } from "./air-cqz.ts";

import { broadcastSized, type BroadcastPath } from "./broadcast-tx.ts";
import type { BchnRpcConfig } from "./bchn-rpc.ts";
import {
  CHAINED_TX_BYTES,
  DUST_SATS,
  parseChainedHops,
  RELAY_STANDARD_TX_BYTES,
  STANDARD_SUCCESSOR_FEE_SATS,
  TAPE_TIMEOUT_CSV,
} from "./envelope.ts";
import type { CargoUtxo } from "./proof-cargo.ts";
import { p2pkhLockingOf, privateKeyOf, type LabWallet } from "./wallet.ts";
import type { AnyAmountState } from "../pool/state.ts";
import type { PoolStatement } from "../pool/statement.ts";

/** FS queries carried per tape hop. 36 queries / 2 = 18 tape hops. */
export const QUERIES_PER_TAPE_HOP = 2;

export const TAPE_MAGIC = new Uint8Array([0x54, 0x41, 0x50, 0x45, 0x31]); // TAPE1
const TIMEOUT_FEE_SATS = 400n;

export type ChainUtxo = { tx_hash: string; tx_pos: number; value: number };

export type ChainedHop = {
  role: "tape" | "pay";
  index: number;
  raw: Uint8Array;
  txid: string;
  txBytes: number;
  payoutCount: number;
  commitHex?: string;
};

export type ChainedWithdraw = {
  envelope: "chained";
  hops: ChainedHop[];
  totalBytes: number;
  payIndex: number;
  timeout: { raw: Uint8Array; txid: string; sequence: number };
};

function compiler() {
  return walletTemplateToCompilerBCH(walletTemplateP2pkhNonHd);
}

function opReturnLocking(payload: Uint8Array): Uint8Array {
  if (payload.length <= 75) return Uint8Array.of(0x6a, payload.length, ...payload);
  if (payload.length <= 255) return Uint8Array.of(0x6a, 0x4c, payload.length, ...payload);
  throw new Error("tape OP_RETURN too large");
}

export function tapeCommit(digest: Uint8Array, index: number, hopCount: number, chunkHash: Uint8Array): Uint8Array {
  return concatBytes(TAPE_MAGIC, digest, Uint8Array.of(index & 0xff, hopCount & 0xff), chunkHash);
}

export function compileTapeHop(args: {
  wallet: LabWallet;
  utxo: ChainUtxo;
  digest: Uint8Array;
  index: number;
  hopCount: number;
  chunkHash: Uint8Array;
  proof?: Uint8Array;
  feeSats?: bigint;
}): { raw: Uint8Array; txid: string; nextUtxo: ChainUtxo; commit: Uint8Array; cargoCount: number } {
  const fee = args.feeSats ?? STANDARD_SUCCESSOR_FEE_SATS;
  const nextValue = BigInt(args.utxo.value) - fee;
  if (nextValue < DUST_SATS) throw new Error("tape utxo too small");
  const c = compiler();
  const data = { keys: { privateKeys: { key: privateKeyOf(args.wallet) } } };
  const commit = tapeCommit(args.digest, args.index, args.hopCount, args.chunkHash);
  const carrier = {
    outpointIndex: args.utxo.tx_pos,
    outpointTransactionHash: hexToBin(args.utxo.tx_hash),
    sequenceNumber: 0xffffffff,
    unlockingBytecode: {
      compiler: c,
      script: "unlock" as const,
      data,
      valueSatoshis: BigInt(args.utxo.value),
    },
  };
  const outputs = [
    { lockingBytecode: p2pkhLockingOf(args.wallet), valueSatoshis: nextValue },
    { lockingBytecode: opReturnLocking(commit), valueSatoshis: 0n },
  ];
  const generated = generateTransaction({
    version: 2,
    locktime: 0,
    inputs: [carrier],
    outputs,
  });
  if (!generated.success) throw new Error(`tape hop: ${JSON.stringify(generated.errors).slice(0, 400)}`);
  const raw = encodeTransaction(generated.transaction);
  if (raw.length > RELAY_STANDARD_TX_BYTES) {
    throw new Error(`tape hop ${raw.length} > ${RELAY_STANDARD_TX_BYTES}`);
  }
  const txid = hashTransaction(raw);
  return {
    raw,
    txid,
    commit,
    cargoCount: 0,
    nextUtxo: { tx_hash: txid, tx_pos: 0, value: Number(nextValue) },
  };
}

/** Reclaims the sats of a stuck chain's last `done` output and burns its token. */
export function compileTapeTimeout(args: {
  wallet: LabWallet;
  tapeUtxo: ChainUtxo;
  doneRedeem: Uint8Array;
}): { raw: Uint8Array; txid: string; sequence: number } {
  const nextValue = BigInt(args.tapeUtxo.value) - TIMEOUT_FEE_SATS;
  if (nextValue < DUST_SATS) throw new Error("tape timeout utxo too small");
  const generated = generateTransaction({
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointIndex: args.tapeUtxo.tx_pos,
        outpointTransactionHash: hexToBin(args.tapeUtxo.tx_hash),
        sequenceNumber: TAPE_TIMEOUT_CSV,
        unlockingBytecode: tapeDoneUnlocking(args.doneRedeem),
      },
    ],
    outputs: [{ lockingBytecode: p2pkhLockingOf(args.wallet), valueSatoshis: nextValue }],
  });
  if (!generated.success) {
    throw new Error(`tape timeout: ${JSON.stringify(generated.errors).slice(0, 400)}`);
  }
  const raw = encodeTransaction(generated.transaction);
  return { raw, txid: hashTransaction(raw), sequence: TAPE_TIMEOUT_CSV };
}

/** Split genesis-change into a tape carrier and kernel funder. No leftover-fill cargo. */
export function compileTapeFunder(args: {
  wallet: LabWallet;
  utxo: ChainUtxo;
  tapeSats?: bigint;
  feeSats?: bigint;
}): { raw: Uint8Array; txid: string; tapeUtxo: ChainUtxo; funderUtxo: ChainUtxo; cargo: CargoUtxo[] } {
  const tapeSats = args.tapeSats ?? 300_000n;
  const fee = args.feeSats ?? 2_000n;
  const rest = BigInt(args.utxo.value) - tapeSats - fee;
  if (rest < DUST_SATS) throw new Error("change too small to fund tape + kernels");
  const c = compiler();
  const data = { keys: { privateKeys: { key: privateKeyOf(args.wallet) } } };
  const lock = p2pkhLockingOf(args.wallet);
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
      { lockingBytecode: lock, valueSatoshis: tapeSats },
      { lockingBytecode: lock, valueSatoshis: rest },
    ],
  });
  if (!generated.success) {
    throw new Error(`tape funder: ${JSON.stringify(generated.errors).slice(0, 400)}`);
  }
  const raw = encodeTransaction(generated.transaction);
  const txid = hashTransaction(raw);
  return {
    raw,
    txid,
    tapeUtxo: { tx_hash: txid, tx_pos: 0, value: Number(tapeSats) },
    cargo: [],
    funderUtxo: { tx_hash: txid, tx_pos: 1, value: Number(rest) },
  };
}

/** Hops 0..2 of a single spend also carry one booleanity shard each. */
export function tapeHopKernelLocks(g: number, withBooleanity: boolean): Uint8Array[] {
  const q0 = g * QUERIES_PER_TAPE_HOP;
  const qn = Math.min(QUERIES_PER_TAPE_HOP, FRI_QUERIES - q0);
  const hasBool = withBooleanity && g < BOOL_KERNEL_COUNT;
  const boolInput0 = 1 + FRI_KERNEL_INPUTS + 1 + 2 * qn;
  const pins = hasBool ? foldBooleanityPins(boolInput0, g, 1) : [];
  return [
    ...Array.from({ length: FRI_KERNEL_INPUTS }, (_, i) => compileFriQueryLockP2sh32(i)),
    compileCqzLockP2sh32(),
    // Fold and slot kernels bake ABSOLUTE query indices, so each hop has its own.
    ...Array.from({ length: qn }, (_, f) => compileFoldLockP2sh32(1, q0 + f, f === 0 ? pins : [])),
    ...Array.from({ length: qn }, (_, i) => compileSlotsLockP2sh32(q0 + i)),
    ...(hasBool ? [compileBooleanityLockP2sh32(g * BOOL_SHARD_QUERIES)] : []),
  ];
}

export const TAPE_HOPS = Math.ceil(FRI_QUERIES / QUERIES_PER_TAPE_HOP);

/** Everything genesis has to commit to for one chained spend. */
export function tapePlan(args: { statement: PoolStatement; proof: Uint8Array; batched?: boolean }): TapeCovenant {
  const packed = encodeAirPacked(args.statement, args.proof);
  const carrier = packed.length === AIR_PACKED_SIZE ? packedWithPairs(packed, args.proof) : packed;
  return tapeCovenant(
    hash256(carrier),
    Array.from({ length: TAPE_HOPS }, (_, g) => tapeHopKernelLocks(g, !args.batched)),
  );
}

export function compileChainedWithdraw(args: {
  wallet: LabWallet;
  hops?: number;
  proof: Uint8Array;
  pool: {
    tx_hash: string;
    tx_pos: number;
    value: number | bigint;
    category: Uint8Array;
    commitment: Uint8Array;
  };
  newState: AnyAmountState;
  statement: PoolStatement;
  kernelUtxos?: Array<ChainUtxo>;
  extraKernels?: Array<ChainUtxo>;
  extraPayouts?: Array<{ lockingBytecode: Uint8Array; sats: bigint }>;
  payoutLockingBytecode?: Uint8Array;
  note?: import("../pool/notes.ts").Note;
  change?: import("../pool/notes.ts").Note;
  /** Per tape hop: sibling NFT + FRI + extras. Tests omit (dummy prevouts). */
  tapeKernels?: Array<{
    carrier?: ChainUtxo;
    fri: ChainUtxo[];
    extra: ChainUtxo[];
  }>;
  /**
   * Spend N notes: `stepPlan`'s output. All N step kernels run in the pay hop,
   * where the pool, the payouts and the signatures are. Pass `extraPayouts` in
   * the order given to `stepPlan`, and a `feeUtxo`: the pool wants a change output
   * after N payouts.
   */
  batch?: readonly StepSpec[];
  feeUtxo?: ChainUtxo;
}): ChainedWithdraw {
  const hops: ChainedHop[] = [];
  const batch = args.batch;
  if (!batch && !args.note) throw new Error("chained withdraw needs the opened note or a batch");
  const qn = QUERIES_PER_TAPE_HOP;
  const tapeN = TAPE_HOPS;
  const hopCount = parseChainedHops(args.hops ?? tapeN + 1);
  if (hopCount < tapeN + 1) {
    throw new Error(`chained needs ${tapeN + 1} hops for ${FRI_QUERIES} unique-orbit slices (got ${hopCount})`);
  }
  const tape = tapePlan({ statement: args.statement, proof: args.proof, batched: Boolean(batch) });
  let utxo: ChainUtxo | undefined;
  for (let i = 0; i < tapeN; i += 1) {
    const q0 = i * qn;
    const thisN = Math.min(qn, FRI_QUERIES - q0);
    const group = args.tapeKernels?.[i];
    const sliceTx = compileCovenantSuccessor({
      includePool: false,
      tapeHop: { redeem: tape.hopRedeems[i]!, doneLock: tape.doneLocks[i]! },
      tapeUtxo: utxo,
      tapeDoneRedeem: i === 0 ? undefined : tape.doneRedeems[i - 1],
      carrierUtxo: group?.carrier,
      queryStart: q0,
      foldQueries: thisN,
      slotKernels: thisN,
      kernelUtxos: group?.fri,
      extraKernels: group?.extra,
      booleanitySlice: !batch && i < BOOL_KERNEL_COUNT ? { start: i, count: 1 } : undefined,
      note: args.note,
      pool: args.pool,
      newState: args.newState,
      proof: args.proof,
      statement: args.statement,
      lockKind: "p2sh32",
      envelope: "standard",
    });
    if (sliceTx.txBytes > RELAY_STANDARD_TX_BYTES) {
      throw new Error(`tape hop ${i} ${sliceTx.txBytes} > ${RELAY_STANDARD_TX_BYTES} (chunk queries across hops)`);
    }
    hops.push({
      role: "tape",
      index: i,
      raw: sliceTx.raw,
      txid: sliceTx.txid,
      txBytes: sliceTx.txBytes,
      payoutCount: 0,
      commitHex: Buffer.from(tape.digest).toString("hex"),
    });
    utxo = { tx_hash: sliceTx.txid, tx_pos: 0, value: Number(TAPE_HOP_OUT_SATS) };
  }
  const timeout = compileTapeTimeout({
    wallet: args.wallet,
    tapeUtxo: utxo!,
    doneRedeem: tape.doneRedeems[tapeN - 1]!,
  });
  const successor: MeasuredTx = compileCovenantSuccessor({
    wallet: args.wallet,
    feeUtxo: args.feeUtxo,
    tapeUtxo: utxo,
    tapeDoneRedeem: tape.doneRedeems[tapeN - 1],
    tape: { doneLock: tape.doneLocks[tapeN - 1]!, digest: tape.digest },
    pool: args.pool,
    newState: args.newState,
    proof: args.proof,
    statement: args.statement,
    lockKind: "p2sh32",
    envelope: "standard",
    slotKernels: SLOT_KERNEL_COUNT,
    stepSpends: batch,
    kernelUtxos: args.kernelUtxos,
    extraKernels: args.extraKernels,
    extraPayouts: args.extraPayouts,
    payoutLockingBytecode: args.payoutLockingBytecode,
    note: args.note,
    change: args.change,
  });
  if (successor.txBytes > RELAY_STANDARD_TX_BYTES) {
    throw new Error(
      `C pay hop ${successor.txBytes} > ${RELAY_STANDARD_TX_BYTES}${batch ? ` (${batch.length} notes; split the batch)` : ""}`,
    );
  }
  const payoutCount =
    args.extraPayouts && args.extraPayouts.length > 0
      ? args.extraPayouts.length
      : args.statement && args.statement.publicAmountSats < 0n
        ? 1
        : 0;
  hops.push({
    role: "pay",
    index: tapeN,
    raw: successor.raw,
    txid: successor.txid,
    txBytes: successor.txBytes,
    payoutCount,
  });
  const totalBytes = hops.reduce((n, h) => n + h.txBytes, 0);
  if (totalBytes > CHAINED_TX_BYTES) throw new Error(`chained ${totalBytes} > ${CHAINED_TX_BYTES}`);
  return {
    envelope: "chained",
    hops,
    totalBytes,
    payIndex: tapeN,
    timeout,
  };
}

/**
 * Fund every tape hop's kernels in one tx.
 *
 * compileChainedWithdraw takes per-hop kernels via `tapeKernels`; without it each
 * hop compiles against dummy prevouts (44../aa..) and any node answers
 * "Missing inputs". Lock order is `tapeHopKernelLocks`, the same list the hop
 * covenants pin.
 */
export function compileTapeKernelGroups(args: {
  wallet: LabWallet;
  utxo: { tx_hash: string; tx_pos: number; value: number };
  tapeHops: number;
  kernelSats?: number;
  feeSats?: bigint;
  /** Genesis sibling NFTs (vout 2+g), one per hop, each holding the OLD PAA1. */
  carriers: ChainUtxo[];
  /** A batch runs no booleanity shard on hops 0..2. */
  batched?: boolean;
}): {
  raw: Uint8Array;
  txid: string;
  groups: Array<{ carrier: ChainUtxo; fri: ChainUtxo[]; extra: ChainUtxo[] }>;
  changeValue: number;
} {
  if (args.carriers.length !== args.tapeHops) {
    throw new Error(`need ${args.tapeHops} sibling carriers, got ${args.carriers.length}`);
  }
  const kernelSats = BigInt(args.kernelSats ?? 1_000);
  const feeCoin = successorFeeCoinSats("standard");
  const locks = Array.from({ length: args.tapeHops }, (_, g) => tapeHopKernelLocks(g, !args.batched));
  const baseAt = (g: number) => locks.slice(0, g).reduce((n, l) => n + l.length, 0);
  const c = compiler();
  const data = { keys: { privateKeys: { key: privateKeyOf(args.wallet) } } };
  // The first FRI input of each hop also carries that hop's miner fee.
  const outputs = locks.flatMap((hop) =>
    hop.map((lockingBytecode, i) => ({
      lockingBytecode,
      valueSatoshis: i === 0 ? kernelSats + feeCoin : kernelSats,
    })),
  );

  const spend = outputs.reduce((n, o) => n + o.valueSatoshis, 0n);
  const fee = args.feeSats ?? 2_000n + BigInt(outputs.length) * 80n;
  const change = BigInt(args.utxo.value) - spend - fee;
  if (change < DUST_SATS) {
    throw new Error(
      `tape kernel groups need ${spend + fee + DUST_SATS}, utxo has ${args.utxo.value}`,
    );
  }
  outputs.push({ lockingBytecode: p2pkhLockingOf(args.wallet), valueSatoshis: change });

  const generated = generateTransaction({
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointIndex: args.utxo.tx_pos,
        outpointTransactionHash: hexToBin(args.utxo.tx_hash),
        sequenceNumber: 0xffffffff,
        unlockingBytecode: { compiler: c, script: "unlock", data, valueSatoshis: BigInt(args.utxo.value) },
      },
    ],
    outputs,
  });
  if (!generated.success) {
    throw new Error(`tape kernel groups: ${JSON.stringify(generated.errors).slice(0, 400)}`);
  }
  const raw = encodeTransaction(generated.transaction);
  const txid = hashTransaction(raw);

  const groups = Array.from({ length: args.tapeHops }, (_, g) => {
    const base = baseAt(g);
    const at = (i: number, v: bigint) => ({ tx_hash: txid, tx_pos: base + i, value: Number(v) });
    return {
      fri: [
        at(0, kernelSats + feeCoin),
        ...Array.from({ length: FRI_KERNEL_INPUTS - 1 }, (_, i) => at(i + 1, kernelSats)),
      ],
      extra: Array.from({ length: locks[g]!.length - FRI_KERNEL_INPUTS }, (_, i) => at(FRI_KERNEL_INPUTS + i, kernelSats)),
      carrier: args.carriers[g]!,
    };
  });
  return { raw, txid, groups, changeValue: Number(change) };
}

export async function broadcastChained(args: {
  hops: ChainedHop[];
  electrum?: (rawHex: string) => Promise<string>;
  rpc?: BchnRpcConfig;
}): Promise<Array<{ txid: string; path: BroadcastPath; index: number; role: "tape" | "pay" }>> {
  const sent: Array<{ txid: string; path: BroadcastPath; index: number; role: "tape" | "pay" }> = [];
  for (const hop of args.hops) {
    try {
      const r = await broadcastSized({ raw: hop.raw, electrum: args.electrum, rpc: args.rpc });
      sent.push({ txid: r.txid, path: r.path, index: hop.index, role: hop.role });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      throw new Error(`chained hop ${hop.index} ${hop.role}: ${msg}`);
    }
  }
  return sent;
}

export function chainedShape(chain: ChainedWithdraw): Record<string, unknown> {
  return {
    envelope: "chained",
    hops: chain.hops.map((h) => ({
      index: h.index,
      role: h.role,
      txid: h.txid,
      txBytes: h.txBytes,
      payoutCount: h.payoutCount,
      commitHex: h.commitHex ?? null,
    })),
    payIndex: chain.payIndex,
    totalBytes: chain.totalBytes,
    timeoutCsv: chain.timeout.sequence,
    timeoutTxid: chain.timeout.txid,
    note: "tape hops run fold/C=QZ slices and never pay; last hop is the 36-query consensus verifier (same as envelope B)",
  };
}
