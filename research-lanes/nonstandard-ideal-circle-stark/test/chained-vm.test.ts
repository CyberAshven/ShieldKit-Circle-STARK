/**
 * Envelope C on the 2026 VM, whole transactions with real source outputs: every
 * tape hop, then the pay hop, for a single note and for a batch. The negatives
 * change one source output or one byte of an accepted transaction.
 */
import assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { createVirtualMachineBch2026, decodeTransaction, type TransactionCommon } from "@bitauth/libauth";
import { compileChainedWithdraw, tapeHopKernelLocks, tapePlan, TAPE_HOPS } from "../src/chain/chained.ts";
import { compileNoteAuthStepLockP2sh32, stepPlan } from "../src/chain/note-auth-step-kernel.ts";
import { runBatchSuccessor, runMixSuccessor } from "../src/pool/mix-successor.ts";
import { createLabWallet, p2pkhLockingOf } from "../src/chain/wallet.ts";
import { encodePublicPaa1, utxoValueFor, type AnyAmountState } from "../src/pool/state.ts";
import { AIR_OFF_FINAL, AIR_OFF_IDX, SLOT_KERNEL_COUNT } from "../src/chain/air-cqz.ts";
import { FRI_KERNEL_INPUTS } from "../src/chain/fri-kernel.ts";
import { poolKernelLocks, poolLockP2sh32 } from "../src/chain/covenant-p2s.ts";
import { RELAY_STANDARD_TX_BYTES, TAPE_HOP_OUT_SATS } from "../src/chain/envelope.ts";

const CAT = new Uint8Array(32).fill(0x33);
const OTHER_CAT = new Uint8Array(32).fill(0x44);
const KERNEL_SATS = 1000n;
const FEE_VALUE = 200_000;
const wallet = createLabWallet();

type Output = { lockingBytecode: Uint8Array; valueSatoshis: bigint; token?: unknown };
type Built = {
  chain: ReturnType<typeof compileChainedWithdraw>;
  tape: ReturnType<typeof tapePlan>;
  oldState: AnyAmountState;
  poolLock: Uint8Array;
  payLocks: Uint8Array[];
  batched: boolean;
};

const token = (state: AnyAmountState, category = CAT) => ({
  amount: 0n,
  category,
  nft: { capability: "mutable" as const, commitment: encodePublicPaa1(state) },
});
const poolOf = (state: AnyAmountState) => ({
  tx_hash: "33".repeat(32),
  tx_pos: 0,
  value: utxoValueFor(state),
  category: CAT,
  commitment: encodePublicPaa1(state),
});

function single(): Built {
  const mix = runMixSuccessor({ depositCount: 6, withdrawSats: 1_000n });
  const tape = tapePlan({ statement: mix.statement, proof: mix.proof });
  return {
    chain: compileChainedWithdraw({
      wallet,
      proof: mix.proof,
      pool: poolOf(mix.oldState),
      newState: mix.newState,
      statement: mix.statement,
      note: mix.spent.note,
      change: mix.witness.created?.note,
    }),
    tape,
    oldState: mix.oldState,
    poolLock: poolLockP2sh32({
      slotKernels: SLOT_KERNEL_COUNT,
      tape: { doneLock: tape.doneLocks[TAPE_HOPS - 1]!, digest: tape.digest },
    }),
    payLocks: poolKernelLocks({ slotKernels: SLOT_KERNEL_COUNT }),
    batched: false,
  };
}

function batch(noteCount: number): Built {
  const b = runBatchSuccessor({ depositCount: Math.max(6, noteCount), noteCount });
  const plan = stepPlan({
    oldNfRoot: b.oldState.nullifierRoot,
    oldNoteRoot: b.oldState.noteRoot,
    poolInstanceId: b.oldState.poolInstanceId,
    spends: b.spends,
  });
  const tape = tapePlan({ statement: b.statement, proof: b.proof, batched: true });
  const stepLocks = plan.spends.map(compileNoteAuthStepLockP2sh32);
  return {
    chain: compileChainedWithdraw({
      wallet,
      proof: b.proof,
      pool: poolOf(b.oldState),
      newState: b.newState,
      statement: b.statement,
      batch: plan.spends,
      extraPayouts: b.payouts,
      feeUtxo: { tx_hash: "ee".repeat(32), tx_pos: 0, value: FEE_VALUE },
    }),
    tape,
    oldState: b.oldState,
    poolLock: poolLockP2sh32({
      slotKernels: SLOT_KERNEL_COUNT,
      stepLocks,
      tape: { doneLock: tape.doneLocks[TAPE_HOPS - 1]!, digest: tape.digest },
    }),
    payLocks: poolKernelLocks({ slotKernels: SLOT_KERNEL_COUNT, stepLocks }),
    batched: true,
  };
}

function txOf(built: Built, i: number): TransactionCommon {
  const tx = decodeTransaction(built.chain.hops[i]!.raw);
  if (typeof tx === "string") throw new Error(tx);
  return tx;
}
const kernels = (locks: Uint8Array[]): Output[] =>
  locks.map((lockingBytecode) => ({ lockingBytecode, valueSatoshis: KERNEL_SATS }));
/** The previous hop's real output, so the chain is checked as a chain. */
const doneOutput = (built: Built, i: number): Output => txOf(built, i).outputs[0]!;

function hopSources(built: Built, i: number): Output[] {
  return [
    { lockingBytecode: built.tape.hopLocks[i]!, valueSatoshis: TAPE_HOP_OUT_SATS, token: token(built.oldState) },
    ...kernels(tapeHopKernelLocks(i, !built.batched)),
    ...(i === 0 ? [] : [doneOutput(built, i - 1)]),
  ];
}
function paySources(built: Built): Output[] {
  return [
    { lockingBytecode: built.poolLock, valueSatoshis: utxoValueFor(built.oldState), token: token(built.oldState) },
    ...kernels(built.payLocks),
    ...(built.batched ? [{ lockingBytecode: p2pkhLockingOf(wallet), valueSatoshis: BigInt(FEE_VALUE) }] : []),
    doneOutput(built, TAPE_HOPS - 1),
  ];
}
function verify(transaction: TransactionCommon, sourceOutputs: Output[]): string {
  assert.equal(transaction.inputs.length, sourceOutputs.length, "input count");
  const r = createVirtualMachineBch2026(true).verify({ transaction, sourceOutputs } as never);
  return r === true ? "ok" : String(r);
}
/** Input 0 is the hop covenant or the pool covenant. */
const rejectedByCovenant = (tx: TransactionCommon, sources: Output[], why: string) => {
  const vm = createVirtualMachineBch2026(true);
  const state = vm.evaluate({ inputIndex: 0, transaction: tx, sourceOutputs: sources } as never);
  assert.notEqual(vm.stateSuccess(state), true, why);
  assert.notEqual(verify(tx, sources), "ok", why);
};

describe("envelope C on the 2026 VM", { timeout: 900_000 }, () => {
  let one: Built;
  let three: Built;
  before(() => {
    one = single();
    three = batch(3);
  });

  it("single note: 18 tape hops and the pay hop verify, all standard-size", () => {
    assert.equal(TAPE_HOPS, 18);
    for (let i = 0; i < TAPE_HOPS; i += 1) assert.equal(verify(txOf(one, i), hopSources(one, i)), "ok", `hop ${i}`);
    assert.equal(verify(txOf(one, TAPE_HOPS), paySources(one)), "ok", "pay hop");
    for (const h of one.chain.hops) assert.ok(h.txBytes <= RELAY_STANDARD_TX_BYTES, `hop ${h.index} ${h.txBytes}`);
  });

  it("batch of 3: every hop verifies, and the pay hop runs all three note checks", () => {
    for (let i = 0; i < TAPE_HOPS; i += 1) assert.equal(verify(txOf(three, i), hopSources(three, i)), "ok", `hop ${i}`);
    assert.equal(verify(txOf(three, TAPE_HOPS), paySources(three)), "ok", "pay hop");
    assert.ok(three.chain.hops[TAPE_HOPS]!.txBytes <= RELAY_STANDARD_TX_BYTES);
  });

  it("a batch too large for a standard pay hop is refused when it is built", () => {
    assert.throws(() => batch(24), /C pay hop \d+ > 100000 \(24 notes; split the batch\)/);
  });

  it("the pool rejects a last input that only copies the done lock", () => {
    for (const built of [one, three]) {
      const tx = txOf(built, TAPE_HOPS);
      const sources = paySources(built);
      const done = sources.pop()!;
      const { token: _token, ...bare } = done;
      rejectedByCovenant(tx, [...sources, bare], "no token");
      rejectedByCovenant(tx, [...sources, { ...done, token: token(built.oldState, OTHER_CAT) }], "another category");
      rejectedByCovenant(tx, [...sources, { ...done, lockingBytecode: built.tape.doneLocks[TAPE_HOPS - 2]! }], "an earlier hop");
    }
  });

  it("a hop rejects a previous hop that is missing, skipped or token-less", () => {
    const tx = txOf(one, 5);
    const sources = hopSources(one, 5);
    const done = sources.pop()!;
    const { token: _token, ...bare } = done;
    rejectedByCovenant(tx, [...sources, bare], "no token");
    rejectedByCovenant(tx, [...sources, { ...done, lockingBytecode: one.tape.doneLocks[3]! }], "hop 4 skipped");
  });

  it("a hop rejects a verifier kernel swapped for another lock", () => {
    const tx = txOf(one, 4);
    for (const at of [1, FRI_KERNEL_INPUTS + 1, FRI_KERNEL_INPUTS + 2, FRI_KERNEL_INPUTS + 5]) {
      const sources = hopSources(one, 4);
      sources[at] = { lockingBytecode: Uint8Array.of(0x75, 0x51), valueSatoshis: KERNEL_SATS };
      rejectedByCovenant(tx, sources, `kernel at input ${at}`);
    }
  });

  it("a hop rejects its token leaving for any other lock, or a second output", () => {
    const sources = hopSources(one, 4);
    const moved = txOf(one, 4);
    moved.outputs[0] = { ...moved.outputs[0]!, lockingBytecode: one.tape.doneLocks[17]! };
    rejectedByCovenant(moved, sources, "straight to the last done lock");
    const extra = txOf(one, 4);
    extra.outputs.push({ lockingBytecode: p2pkhLockingOf(wallet), valueSatoshis: 1_000n });
    rejectedByCovenant(extra, sources, "second output");
  });

  it("hops and the pool reject a proof carrier with another digest", () => {
    for (const [i, sources] of [[4, hopSources(one, 4)], [TAPE_HOPS, paySources(one)]] as const) {
      const tx = txOf(one, i);
      const u = new Uint8Array(tx.inputs[0]!.unlockingBytecode);
      u[200]! ^= 1;
      tx.inputs[0] = { ...tx.inputs[0]!, unlockingBytecode: u };
      rejectedByCovenant(tx, sources, `carrier of hop ${i}`);
    }
  });

  it("the reclaim transaction spends the last done output", () => {
    const tx = decodeTransaction(one.chain.timeout.raw);
    if (typeof tx === "string") throw new Error(tx);
    assert.equal(verify(tx, [doneOutput(one, TAPE_HOPS - 1)]), "ok");
  });

  it("hop 0 fold kernel rejects a non-constant final layer", () => {
    const tx = txOf(one, 0);
    const sources = hopSources(one, 0);
    const u = new Uint8Array(tx.inputs[0]!.unlockingBytecode);
    const op = u[0]!;
    const dataOff = op <= 75 ? 1 : op === 0x4c ? 2 : 3;
    const idx0 = (u[dataOff + AIR_OFF_IDX]! << 8) | u[dataOff + AIR_OFF_IDX + 1]!;
    const k = idx0 % 8 === 1 ? 2 : 1;
    u[dataOff + AIR_OFF_FINAL + k * 16]! ^= 1;
    tx.inputs[0] = { ...tx.inputs[0]!, unlockingBytecode: u };
    const vm = createVirtualMachineBch2026(true);
    const st = vm.evaluate({ inputIndex: 9, transaction: tx, sourceOutputs: sources } as never);
    assert.notEqual(vm.stateSuccess(st), true, "hop 0 fold 0 must reject non-constant final layer");
  });
});
