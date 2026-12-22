/**
 * The step kernel on the 2026 VM: N notes of a batch exit in one transaction.
 * Each step opens its note, checks the owner's signature and its own payout, and
 * moves one window of the nullifier and note roots. Each negative changes one
 * thing in an accepted transaction.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createVirtualMachineBch2026 } from "@bitauth/libauth";
import {
  cmpUnsignedLe,
  compileNoteAuthStepKernel,
  compileNoteAuthStepLockP2sh32,
  noteAuthStepUnlocking,
  stepPlan,
  type StepSpec,
} from "../src/chain/note-auth-step-kernel.ts";
import { signNoteInput } from "../src/chain/note-sign.ts";
import { encodePublicPaa1, emptyState } from "../src/pool/state.ts";
import { applyBatchExit, applyDeposit, type PoolMachine } from "../src/pool/transition.ts";
import { IncrementalMerkle, NullifierSet, type Note } from "../src/pool/notes.ts";

const rnd32 = () => crypto.getRandomValues(new Uint8Array(32));
const CARRIER = Uint8Array.of(0x75, 0x51);
const CATEGORY = new Uint8Array(32).fill(0x11);
const payoutLock = (i: number) => Uint8Array.of(0x76, 0xa9, 0x14, ...new Uint8Array(20).fill(i), 0x88, 0xac);

function batchOf(n: number, keep = 1) {
  let machine: PoolMachine = { state: emptyState(rnd32()), notes: new IncrementalMerkle(), nullifiers: new NullifierSet() };
  const held: Array<{ note: Note; index: number }> = [];
  for (let i = 0; i < n + keep; i += 1) {
    const note: Note = { amountSats: 5_000n * BigInt(i + 1), rho: rnd32(), ownerSecret: rnd32() };
    const d = applyDeposit(machine, note);
    machine = d.machine;
    held.push({ note, index: d.index });
  }
  const b = applyBatchExit(
    machine,
    held.slice(0, n).map((h, i) => ({ ...h, withdrawSats: h.note.amountSats, payoutLocking: payoutLock(i) })),
  );
  const { oldState, newState } = b.statement;
  const plan = stepPlan({
    oldNfRoot: oldState.nullifierRoot,
    oldNoteRoot: oldState.noteRoot,
    poolInstanceId: oldState.poolInstanceId,
    spends: b.spent,
  });
  return { b, plan, oldState, newState };
}

type Batch = ReturnType<typeof batchOf>;

/** One transaction: a carrier with the pool's NFT, then the step inputs. */
function build(batch: Batch, opts: { steps?: StepSpec[]; locks?: StepSpec[]; payouts?: bigint[]; newState?: typeof batch.newState; signer?: Uint8Array } = {}) {
  const steps = opts.steps ?? batch.plan.spends;
  const locks = opts.locks ?? steps;
  const payouts = opts.payouts ?? batch.b.payouts.map((p) => p.sats);
  const nft = (state: typeof batch.oldState) => ({
    amount: 0n,
    category: CATEGORY,
    nft: { capability: "mutable" as const, commitment: encodePublicPaa1(state) },
  });
  const sourceOutputs: Array<{ lockingBytecode: Uint8Array; valueSatoshis: bigint; token?: unknown }> = [
    { lockingBytecode: CARRIER, valueSatoshis: 1_000_000n, token: nft(batch.oldState) },
    ...locks.map((s) => ({ lockingBytecode: compileNoteAuthStepLockP2sh32(s), valueSatoshis: 1000n })),
  ];
  const input = (tag: number, unlockingBytecode: Uint8Array) => ({
    outpointTransactionHash: new Uint8Array(32).fill(tag),
    outpointIndex: 0,
    sequenceNumber: 0xffffffff,
    unlockingBytecode,
  });
  const transaction = {
    version: 2,
    locktime: 0,
    inputs: [input(0x11, Uint8Array.of(4, 0, 0, 0, 0)), ...steps.map((s, k) => input(0xa0 + k, noteAuthStepUnlocking(s)))],
    outputs: [
      { lockingBytecode: CARRIER, valueSatoshis: 2_000n, token: nft(opts.newState ?? batch.newState) },
      ...payouts.map((valueSatoshis, i) => ({ lockingBytecode: payoutLock(i), valueSatoshis })),
    ],
  };
  steps.forEach((s, k) =>
    signNoteInput({
      transaction,
      inputIndex: 1 + k,
      valueSatoshis: 1000n,
      redeem: compileNoteAuthStepKernel(s),
      ownerSecret: opts.signer ?? s.note.ownerSecret,
    }),
  );
  return { sourceOutputs, transaction };
}

function verdict(tx: ReturnType<typeof build>): string {
  const r = createVirtualMachineBch2026(true).verify(tx as never);
  return r === true ? "ok" : String(r);
}
const accepts = (tx: ReturnType<typeof build>) => assert.equal(verdict(tx), "ok");
/** Rejected by a step's script, not by a malformed transaction. */
const rejects = (tx: ReturnType<typeof build>, why: string) =>
  assert.match(verdict(tx), /input index [1-9]/, why);

describe("note-auth step kernel: N notes in one transaction", () => {
  it("the plan runs from the pool's old roots to its new ones", () => {
    const { plan, oldState, newState } = batchOf(4);
    assert.deepEqual([plan.roots[0], plan.noteRoots[0]], [oldState.nullifierRoot, oldState.noteRoot]);
    assert.deepEqual([plan.roots[4], plan.noteRoots[4]], [newState.nullifierRoot, newState.noteRoot]);
    assert.deepEqual(plan.spends.map((s) => s.first), [true, false, false, false]);
    assert.deepEqual(plan.spends.map((s) => s.last), [false, false, false, true]);
  });

  it("accepts batches of 1, 3 and 8", () => {
    for (const n of [1, 3, 8]) accepts(build(batchOf(n)));
  });

  it("rejects a signature by any key but the owner's", () => {
    rejects(build(batchOf(2), { signer: rnd32() }), "signer");
  });

  it("rejects payouts changed or reordered after signing", () => {
    const tx = build(batchOf(2));
    tx.transaction.outputs[1] = { ...tx.transaction.outputs[1]!, lockingBytecode: payoutLock(0x77) };
    rejects(tx, "payout lock");
  });

  it("rejects a payout one sat away from its note, even when the sum still matches", () => {
    const batch = batchOf(2);
    const [a, b] = batch.b.payouts.map((p) => p.sats) as [bigint, bigint];
    for (const d of [-1n, 1n]) {
      rejects(build(batch, { payouts: [a + d, b] }), `payout ${d}`);
      rejects(build(batch, { payouts: [a + d, b - d] }), `moved ${d}`);
    }
  });

  it("rejects a step fed another note, or the notes swapped between steps", () => {
    const batch = batchOf(3);
    const [s0, s1, s2] = batch.plan.spends as [StepSpec, StepSpec, StepSpec];
    const put = (w: StepSpec, from: StepSpec): StepSpec => ({ ...w, note: from.note, index: from.index, path: from.path });
    rejects(build(batch, { steps: [put(s0, s1), s1, s2] }), "one note twice");
    rejects(build(batch, { steps: [put(s0, s1), put(s1, s0), s2] }), "swapped");
  });

  it("a duplicate note is refused by the planner and by the order check in script", () => {
    const batch = batchOf(2);
    const one = batch.b.spent[0]!;
    assert.throws(
      () =>
        stepPlan({
          oldNfRoot: batch.oldState.nullifierRoot,
          oldNoteRoot: batch.oldState.noteRoot,
          poolInstanceId: batch.oldState.poolInstanceId,
          spends: [one, one],
        }),
      /duplicate note/,
    );
    const s1 = batch.plan.spends[1]!;
    const own = { ...s1, prevNf: batch.b.spent[1]!.nullifier };
    rejects(build(batch, { steps: [batch.plan.spends[0]!, own] }), "nf must exceed the previous one");
  });

  it("rejects a pool commitment the steps do not start from or land on", () => {
    const batch = batchOf(2);
    for (const k of ["nullifierRoot", "noteRoot"] as const) {
      rejects(build(batch, { newState: { ...batch.newState, [k]: rnd32() } }), `new ${k}`);
      rejects(build({ ...batch, oldState: { ...batch.oldState, [k]: rnd32() } }), `old ${k}`);
    }
    rejects(build(batch, { newState: { ...batch.newState, noteRoot: batch.oldState.noteRoot } }), "leaves not removed");
  });

  it("rejects a path that is not 16 levels", () => {
    const batch = batchOf(1);
    const s = batch.plan.spends[0]!;
    rejects(build(batch, { steps: [{ ...s, path: s.path.slice(0, 15) }] }), "15 levels");
    rejects(build(batch, { steps: [{ ...s, path: [...s.path, rnd32()] }] }), "17 levels");
  });

  it("every field of a window changes the lock", () => {
    const s = batchOf(2).plan.spends[0]!;
    const base = Buffer.from(compileNoteAuthStepLockP2sh32(s)).toString("hex");
    const changes: Array<Partial<StepSpec>> = [
      { rIn: rnd32() },
      { rOut: rnd32() },
      { prevNf: rnd32() },
      { noteIn: rnd32() },
      { noteOut: rnd32() },
      { poolInstanceId: rnd32() },
      { payoutIndex: s.payoutIndex + 1 },
      { first: !s.first },
      { last: !s.last },
    ];
    const locks = changes.map((c) => Buffer.from(compileNoteAuthStepLockP2sh32({ ...s, ...c })).toString("hex"));
    assert.equal(new Set([base, ...locks]).size, changes.length + 1);
    assert.throws(() => compileNoteAuthStepKernel({ ...s, rIn: new Uint8Array(31) }), /rIn must be 32/);
  });

  it("the sort matches the VM's unsigned little-endian comparison", () => {
    const lo = new Uint8Array(32);
    lo[31] = 0x10;
    const hi = new Uint8Array(32);
    hi[31] = 0xfe; // a signed read would put this below 0x10
    assert.equal(cmpUnsignedLe(lo, hi), -1);
    assert.equal(cmpUnsignedLe(hi, lo), 1);
    assert.equal(cmpUnsignedLe(lo, lo), 0);
  });
});
