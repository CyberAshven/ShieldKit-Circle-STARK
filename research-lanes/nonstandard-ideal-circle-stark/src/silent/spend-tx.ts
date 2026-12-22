/**
 * Full silent-spend transaction assembly:
 * - compiles every verifier kernel and pins their P2SH32 locks in the pool covenant;
 * - fills the carrier/kernel input unlockings from the proof data;
 * - constructs the 2-output consensus spend transaction.
 */
import { encodeLockingBytecodeP2sh32, hash256 as libHash256, hexToBin, binToHex, encodeTransaction, hashTransaction } from "@bitauth/libauth";
import { concatBytes, hexToBytes } from "../pool/bytes.ts";
import { encodeState, type AnyAmountState } from "../pool/state.ts";
import {
  AIR_FINAL_INPUT,
  AIR_KERNEL_BASE,
  AIR_PARTIALS_INPUT,
  CARRIER_REDEEM,
  DATA_A_CLAIM_BASE,
  DATA_A_CLAIM_CHUNKS,
  DATA_A_HEADER_INPUT,
  DATA_A_QT_INPUT,
  DATA_B_HEADER_INPUT,
  DERIVED_KERNEL_INPUT,
  GLOBAL_KERNEL_BASE,
  GROUP_LENGTHS,
  NF_PATH_INPUT,
  POOL_INPUT,
  PUB_INPUT,
  QUERY_COUNTER_INPUT,
  QUERY_COUNT,
  QUERY_DEEP_BASE,
  QUERY_INDEX_INPUT,
  QUERY_KERNEL_B_INPUT,
  QUERY_KERNEL_C_INPUT,
  QUERY_KERNEL_D_INPUT,
  QUERY_KERNEL_INPUT,
  QUERY_Q1_BASE,
  QUERY_RECORD_BASE,
  TOTAL_INPUTS,
  WEIGHT_CHUNKS,
  carrierUnlocking,
  pushDataRaw,
  type SilentTxData,
} from "./layout.ts";
import { AIR_SHARD_CONSTRAINTS } from "./air-shards.ts";
import { buildSilentTxData } from "./layout.ts";
import {
  buildQ1KernelAsm,
  buildQg0KernelAsm,
  buildQdaKernelAsm,
  buildQdbKernelAsm,
  buildQddKernelAsm,
  buildQdeKernelAsm,
  buildQdcKernelAsm,
} from "./q1-kernel.ts";
import { buildQ2KernelAsm } from "./q2-kernel.ts";
import {
  buildQueryKernelAsm,
  buildQueryKernelBAsm,
  buildQueryKernelCAsm,
  buildQueryKernelDAsm,
  buildTranscriptKernelAsm,
} from "./transcript-kernel.ts";
import { buildAirShardAsm } from "./air-script.ts";
import { buildAirFinalAsm } from "./air-final.ts";
import { buildDerivedKernelAsm } from "./derived-kernel.ts";
import { buildWeightKernelAsm } from "./weight-kernel.ts";
import { buildNfKernelAsm } from "./nf-kernel.ts";
import { buildPoolCovenantAsm, poolCovenantUnlock, silentSeedDigest } from "./pool-covenant.ts";
import type { SilentProof } from "./proof.ts";
import type { SilentPublic } from "./sha-trace.ts";

export type KernelScripts = {
  weight: Uint8Array[];
  q1: Uint8Array;
  qg0: Uint8Array;
  qda: Uint8Array;
  qdb: Uint8Array;
  qdd: Uint8Array;
  qde: Uint8Array;
  qdc: Uint8Array;
  q2: Uint8Array;
  transcriptGrind: Uint8Array;
  qka: Uint8Array;
  qkb: Uint8Array;
  qkc: Uint8Array;
  qkd: Uint8Array;
  airShards: Uint8Array[];
  airFinal: Uint8Array;
  derived: Uint8Array;
  nf: Uint8Array;
};

let cachedScripts: KernelScripts | null = null;

export function compileSpendScripts(): KernelScripts {
  if (cachedScripts) return cachedScripts;
  cachedScripts = {
    weight: Array.from({ length: GROUP_LENGTHS.length }, (_, g) => buildWeightKernelAsm(g).compiled),
    q1: buildQ1KernelAsm().compiled,
    qg0: buildQg0KernelAsm().compiled,
    qda: buildQdaKernelAsm().compiled,
    qdb: buildQdbKernelAsm().compiled,
    qdd: buildQddKernelAsm().compiled,
    qde: buildQdeKernelAsm().compiled,
    qdc: buildQdcKernelAsm().compiled,
    q2: buildQ2KernelAsm().compiled,
    transcriptGrind: buildTranscriptKernelAsm({ stopAfter: "grind" }).compiled,
    qka: buildQueryKernelAsm().compiled,
    qkb: buildQueryKernelBAsm().compiled,
    qkc: buildQueryKernelCAsm().compiled,
    qkd: buildQueryKernelDAsm().compiled,
    airShards: AIR_SHARD_CONSTRAINTS.map((_, s: number) => buildAirShardAsm(s).compiled),
    airFinal: buildAirFinalAsm().compiled,
    derived: buildDerivedKernelAsm().compiled,
    nf: buildNfKernelAsm().compiled,
  };
  return cachedScripts;
}

export function p2sh32Lock(redeem: Uint8Array): Uint8Array {
  return encodeLockingBytecodeP2sh32(libHash256(redeem));
}

/** Redeem script for each kernel/carrier input index 1..TOTAL_INPUTS-1. */
export function kernelRedeems(scripts: KernelScripts): Uint8Array[] {
  const out: Uint8Array[] = new Array(TOTAL_INPUTS - 1);
  const set = (i: number, script: Uint8Array): void => { out[i - 1] = script; };
  // Carriers.
  for (let i = 1; i < TOTAL_INPUTS; i += 1) out[i - 1] = CARRIER_REDEEM;
  // Weight carrier kernels.
  for (let g = 0; g < WEIGHT_CHUNKS.length; g += 1) set(WEIGHT_CHUNKS[g]!.input, scripts.weight[g]!);
  // Query kernels.
  for (let qi = 0; qi < QUERY_COUNT; qi += 1) {
    const base = QUERY_Q1_BASE + qi * 8;
    set(base + 0, scripts.q1);
    set(base + 1, scripts.qg0);
    set(base + 2, scripts.qda);
    set(base + 3, scripts.qdb);
    set(base + 4, scripts.qdd);
    set(base + 5, scripts.qde);
    set(base + 6, scripts.qdc);
    set(base + 7, scripts.q2);
  }
  set(GLOBAL_KERNEL_BASE, scripts.transcriptGrind);
  set(QUERY_KERNEL_INPUT, scripts.qka);
  set(QUERY_KERNEL_B_INPUT, scripts.qkb);
  set(QUERY_KERNEL_C_INPUT, scripts.qkc);
  set(QUERY_KERNEL_D_INPUT, scripts.qkd);
  for (let s = 0; s < scripts.airShards.length; s += 1) set(AIR_KERNEL_BASE + s, scripts.airShards[s]!);
  set(AIR_FINAL_INPUT, scripts.airFinal);
  set(DERIVED_KERNEL_INPUT, scripts.derived);
  set(NF_PATH_INPUT, scripts.nf);
  for (let i = 0; i < out.length; i += 1) if (!out[i]) throw new Error(`missing kernel redeem ${i + 1}`);
  return out;
}

export function computePoolLock(scripts: KernelScripts, payoutLock: Uint8Array): {
  poolRedeem: Uint8Array;
  poolLock: Uint8Array;
  kernelLocks: Uint8Array[];
  redeems: Uint8Array[];
} {
  const redeems = kernelRedeems(scripts);
  const kernelLocks = redeems.map((r) => p2sh32Lock(r));
  const poolRedeem = buildPoolCovenantAsm({
    kernelLocks,
    payoutLock,
    totalInputs: TOTAL_INPUTS,
    nfPathInput: NF_PATH_INPUT,
  }).compiled;
  const poolLock = p2sh32Lock(poolRedeem);
  return { poolRedeem, poolLock, kernelLocks, redeems };
}

export type SpendSeedArgs = {
  poolTxid: string; // display hex
  poolBoxIndex: number;
  oldCommitment: Uint8Array;
  newCommitment: Uint8Array;
  withdraw: bigint;
  poolLock: Uint8Array;
  poolCategory: Uint8Array;
  payoutLock: Uint8Array;
  poolValue: bigint;
};

export function computeSpendSeed(args: SpendSeedArgs): Uint8Array {
  const outpointBytes = hexToBin(args.poolTxid);
  return silentSeedDigest({
    outpointTxHash: new Uint8Array(outpointBytes).reverse(),
    outpointIndex: args.poolBoxIndex,
    oldCommitment: args.oldCommitment,
    newCommitment: args.newCommitment,
    withdraw: args.withdraw,
    outputs: [
      {
        value: args.poolValue - args.withdraw,
        lockingBytecode: args.poolLock,
        tokenCategory: concatBytes(new Uint8Array(args.poolCategory).reverse(), Uint8Array.of(1)),
        tokenAmount: 0n,
        tokenCommitment: args.newCommitment,
      },
      {
        value: args.withdraw,
        lockingBytecode: args.payoutLock,
        tokenCategory: new Uint8Array(),
        tokenAmount: 0n,
        tokenCommitment: new Uint8Array(),
      },
    ],
  });
}

export type BuiltSpendTx = {
  raw: Uint8Array;
  txid: string;
  inputs: any[];
  outputs: any[];
  sourceOutputs: any[];
  poolRedeem: Uint8Array;
  poolLock: Uint8Array;
  kernelLocks: Uint8Array[];
  data: SilentTxData;
  seedComputed: Uint8Array;
};

export function buildSpendTx(args: {
  proof: SilentProof;
  pub: SilentPublic;
  seed: Uint8Array;
  oldState: AnyAmountState;
  newState: AnyAmountState;
  cm1: Uint8Array;
  cm2: Uint8Array;
  nf: Uint8Array;
  notePath1: Uint8Array;
  notePath2: Uint8Array;
  nfPath: Uint8Array;
  payoutLock: Uint8Array;
  poolTxid: string;
  poolValue: bigint;
  poolCategory: Uint8Array;
  withdraw: bigint;
  kernelValues: bigint[];
  skipSeedCheck?: boolean;
}): BuiltSpendTx {
  const scripts = compileSpendScripts();
  const oldCommitment = encodeState(args.oldState);
  const newCommitment = encodeState(args.newState);
  const { poolRedeem, poolLock, kernelLocks, redeems } = computePoolLock(scripts, args.payoutLock);
  if (args.kernelValues.length !== TOTAL_INPUTS - 1) throw new Error("kernelValues length");
  const data = buildSilentTxData(args.proof, args.pub, args.seed);

  const seedComputed = computeSpendSeed({
    poolTxid: args.poolTxid,
    poolBoxIndex: 0,
    oldCommitment,
    newCommitment,
    withdraw: args.withdraw,
    poolLock,
    poolCategory: args.poolCategory,
    payoutLock: args.payoutLock,
    poolValue: args.poolValue,
  });
  if (!args.skipSeedCheck && !Buffer.from(seedComputed).equals(Buffer.from(args.seed))) {
    throw new Error(`spend seed mismatch: computed ${binToHex(seedComputed)} got ${binToHex(args.seed)}`);
  }

  // Unlocking for each kernel/carrier input index.
  const unlockings: Uint8Array[] = new Array(TOTAL_INPUTS);
  unlockings[0] = poolCovenantUnlock({
    cm1: args.cm1,
    cm2: args.cm2,
    nf: args.nf,
    notePath1: args.notePath1,
    notePath2: args.notePath2,
    redeem: poolRedeem,
  });
  const carrierAt = new Map<number, Uint8Array>();
  carrierAt.set(PUB_INPUT, data.pubBytes);
  carrierAt.set(DATA_A_HEADER_INPUT, data.dataAHeader);
  for (let c = 0; c < DATA_A_CLAIM_CHUNKS; c += 1) carrierAt.set(DATA_A_CLAIM_BASE + c, data.dataAClaimChunks[c]!);
  carrierAt.set(DATA_A_QT_INPUT, data.dataAQt);
  carrierAt.set(DATA_B_HEADER_INPUT, data.headerB);
  carrierAt.set(QUERY_INDEX_INPUT, data.queryIndices);
  for (let q = 0; q < QUERY_COUNT; q += 1) {
    carrierAt.set(QUERY_RECORD_BASE + q, data.queryRecords[q]!);
    carrierAt.set(QUERY_DEEP_BASE + q, data.deepPartials[q]!);
  }
  carrierAt.set(QUERY_COUNTER_INPUT, data.queryCounters);
  carrierAt.set(AIR_PARTIALS_INPUT, data.airPartials);

  for (let i = 1; i < TOTAL_INPUTS; i += 1) {
    const redeem = redeems[i - 1]!;
    const carrierData = carrierAt.get(i);
    if (carrierData) {
      unlockings[i] = carrierUnlocking(carrierData);
      continue;
    }
    // Weight carrier kernels: push(weights) push(claims) push(redeem).
    const wIdx = WEIGHT_CHUNKS.findIndex((c) => c.input === i);
    if (wIdx >= 0) {
      unlockings[i] = concatBytes(
        pushDataRaw(data.weightChunkData[wIdx]!),
        pushDataRaw(data.weightClaimsData[wIdx]!),
        pushDataRaw(redeem),
      );
      continue;
    }
    if (i === NF_PATH_INPUT) {
      if (args.nfPath.length !== 4096) throw new Error("nfPath length");
      unlockings[i] = concatBytes(pushDataRaw(args.nfPath), pushDataRaw(redeem));
      continue;
    }
    // All other kernels: unlocking is just the redeem push.
    unlockings[i] = pushDataRaw(redeem);
  }

  const txidBytes = hexToBin(args.poolTxid);
  const inputs: any[] = [];
  for (let i = 0; i < TOTAL_INPUTS; i += 1) {
    inputs.push({
      outpointIndex: i,
      outpointTransactionHash: txidBytes,
      sequenceNumber: 0xffffffff,
      unlockingBytecode: unlockings[i]!,
    });
  }
  const sourceOutputs: any[] = [
    {
      lockingBytecode: poolLock,
      valueSatoshis: args.poolValue,
      token: {
        category: args.poolCategory,
        amount: 0n,
        nft: { capability: "mutable" as const, commitment: oldCommitment },
      },
    },
    ...kernelLocks.map((lock, idx) => ({
      lockingBytecode: lock,
      valueSatoshis: args.kernelValues[idx]!,
    })),
  ];
  const outputs: any[] = [
    {
      lockingBytecode: poolLock,
      valueSatoshis: args.poolValue - args.withdraw,
      token: {
        category: args.poolCategory,
        amount: 0n,
        nft: { capability: "mutable" as const, commitment: newCommitment },
      },
    },
    {
      lockingBytecode: args.payoutLock,
      valueSatoshis: args.withdraw,
    },
  ];
  const tx: any = { version: 2, locktime: 0, inputs, outputs };
  const raw = encodeTransaction(tx);
  const txid = hashTransaction(raw);
  return {
    raw,
    txid,
    inputs,
    outputs,
    sourceOutputs,
    poolRedeem,
    poolLock,
    kernelLocks,
    data,
    seedComputed,
  };
}
