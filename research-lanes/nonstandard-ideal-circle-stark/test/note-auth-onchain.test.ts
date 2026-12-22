/**
 * The single-note kernel on the 2026 VM: the miner recomputes the note hashes,
 * checks the owner's signature and the amounts, and removes the spent leaf.
 * Each negative starts from an accepted transaction and changes one thing.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createVirtualMachineBch2026 } from "@bitauth/libauth";
import { applyDeposit, applyWithdraw, type PoolMachine } from "../src/pool/transition.ts";
import { commitNote, IncrementalMerkle, NullifierSet, nullifierOf, ownerTag, type Note } from "../src/pool/notes.ts";
import { concatBytes, sha256 } from "../src/pool/bytes.ts";
import { emptyState } from "../src/pool/state.ts";
import { LAB_PAYOUT_DIGEST } from "../src/chain/payout.ts";
import { compileNoteAuthKernel, compileNoteAuthLockP2sh32, noteAuthKernelUnlocking, prefixExtraKernelCount } from "../src/chain/note-auth-kernel.ts";
import { poolKernelLocks } from "../src/chain/covenant-p2s.ts";
import { SLOT_KERNEL_COUNT, SLOT_KERNEL_COUNT_CONSENSUS } from "../src/chain/air-cqz.ts";
import { UNLOCKING_MAX_BYTES } from "../src/chain/envelope.ts";
import { buildNoteAuthTx, evaluateNoteAuthKernel } from "../src/chain/vm-verifier.ts";

type Args = Parameters<typeof buildNoteAuthTx>[0];
const rnd32 = () => crypto.getRandomValues(new Uint8Array(32));
const newNote = (amountSats: bigint): Note => ({ amountSats, rho: rnd32(), ownerSecret: rnd32() });
const pool = (): PoolMachine => ({
  state: emptyState(rnd32()),
  notes: new IncrementalMerkle(),
  nullifiers: new NullifierSet(),
});

function deposit(note = newNote(20_000n), machine = pool()) {
  const d = applyDeposit(machine, note);
  const args: Args = {
    oldState: d.statement.oldState,
    newState: d.statement.newState,
    action: 1n,
    note,
    spentIndex: d.index,
    spentPath: d.path,
    createdIndex: d.index,
    createdPath: d.path,
  };
  return { d, note, args };
}

/** A pool with other notes on both sides of the spent one. */
function withdraw(sats: bigint, amount = 20_000n) {
  const before = deposit(newNote(50_000n));
  const mine = deposit(newNote(amount), before.d.machine);
  const after = deposit(newNote(4_000n), mine.d.machine);
  const w = applyWithdraw(after.d.machine, mine.note, mine.d.index, LAB_PAYOUT_DIGEST, sats);
  const args: Args = {
    oldState: w.statement.oldState,
    newState: w.statement.newState,
    action: 2n,
    note: mine.note,
    change: w.created?.note,
    spentIndex: mine.d.index,
    spentPath: w.path,
    createdIndex: w.created?.index ?? 0,
    createdPath: w.created?.path ?? [],
  };
  return { w, note: mine.note, index: mine.d.index, args };
}

const accepts = (args: Args, why: string) => {
  const ev = evaluateNoteAuthKernel(args);
  assert.equal(ev.accepted, true, `${why}: ${ev.error}`);
  assert.ok(ev.unlockingBytes <= UNLOCKING_MAX_BYTES, `unlocking ${ev.unlockingBytes}`);
};
/** Rejected by a script check on the note input, not by a malformed transaction. */
const rejects = (args: Args, why: string) => {
  const ev = evaluateNoteAuthKernel(args);
  assert.equal(ev.accepted, false, why);
  assert.match(ev.error ?? "", /input index 1/, `${why}: ${ev.error}`);
};

describe("on-chain note opening, owner signature, amounts and spend-once", () => {
  it("fits one input, and every pool layout carries it", () => {
    for (const shaBit of [false, true]) assert.ok(compileNoteAuthKernel(shaBit).length <= UNLOCKING_MAX_BYTES);
    assert.equal(prefixExtraKernelCount(), 4);
    assert.equal(prefixExtraKernelCount(false), 1);
    for (const slotKernels of [SLOT_KERNEL_COUNT, SLOT_KERNEL_COUNT_CONSENSUS]) {
      for (const booleanity of [false, true]) {
        const locks = poolKernelLocks({ slotKernels, booleanity }).map((l) => Buffer.from(l).toString("hex"));
        const shaBit = booleanity && slotKernels > SLOT_KERNEL_COUNT;
        const want = Buffer.from(compileNoteAuthLockP2sh32(shaBit)).toString("hex");
        assert.equal(locks.filter((l) => l === want).length, 1, `slots=${slotKernels} booleanity=${booleanity}`);
      }
    }
  });

  it("accepts deposit, partial withdraw with change, and full withdraw", () => {
    accepts(deposit().args, "deposit");
    accepts(withdraw(7_777n).args, "partial");
    accepts(withdraw(20_000n).args, "full");
    accepts(withdraw(19_999n).args, "1 sat of change");
  });

  it("rejects a signature by any key but the owner's", () => {
    rejects({ ...deposit().args, signer: rnd32() }, "deposit signer");
    rejects({ ...withdraw(7_777n).args, signer: rnd32() }, "withdraw signer");
  });

  it("rejects a payout changed after signing", () => {
    const { sourceOutputs, transaction } = buildNoteAuthTx(withdraw(7_777n).args);
    const vm = createVirtualMachineBch2026(true);
    assert.equal(vm.verify({ sourceOutputs, transaction }), true);
    transaction.outputs[1] = { ...transaction.outputs[1]!, lockingBytecode: Uint8Array.of(0x51) };
    const evalInput = vm.evaluate({ inputIndex: 1, sourceOutputs, transaction } as never);
    assert.notEqual(vm.stateSuccess(evalInput), true);
  });

  it("rejects a deposit whose amount is one sat off the pool's increase", () => {
    const { args } = deposit();
    for (const delta of [-1n, 1n]) {
      const newState = { ...args.newState, reserveSats: args.newState.reserveSats + delta };
      rejects({ ...args, newState }, `deposit ${delta}`);
    }
  });

  it("rejects a withdraw that takes one sat more or less than note minus change", () => {
    for (const sats of [7_777n, 20_000n]) {
      const { args } = withdraw(sats);
      for (const delta of [-1n, 1n]) {
        const newState = { ...args.newState, reserveSats: args.newState.reserveSats + delta };
        rejects({ ...args, newState }, `withdraw ${sats} ${delta}`);
      }
    }
  });

  it("rejects a change note worth one sat more or less than what is left", () => {
    const { args, w, index } = withdraw(7_777n);
    for (const delta of [-1n, 1n]) {
      const change = { ...args.change!, amountSats: args.change!.amountSats + delta };
      // A consistent tree for the wrong amount, so only the amount rule can object.
      const base = IncrementalMerkle.rootFrom(new Uint8Array(32), index, w.path);
      assert.ok(IncrementalMerkle.verify(new Uint8Array(32), args.createdIndex, args.createdPath, base));
      const noteRoot = IncrementalMerkle.rootFrom(commitNote(change), args.createdIndex, args.createdPath);
      rejects({ ...args, change, newState: { ...args.newState, noteRoot } }, `change ${delta}`);
    }
  });

  it("rejects a spend that leaves the spent leaf in the tree", () => {
    const { args } = withdraw(20_000n);
    rejects({ ...args, newState: { ...args.newState, noteRoot: args.oldState.noteRoot } }, "leaf not removed");
  });

  it("rejects the same note a second time, with its old path or its new one", () => {
    const first = withdraw(7_777n);
    const after = first.w.machine;
    const nf = nullifierOf(first.note, after.state.poolInstanceId);
    for (const path of [first.args.spentPath, after.notes.authPath(first.index)]) {
      const oldState = after.state;
      const newState = {
        ...oldState,
        sequence: oldState.sequence + 1n,
        reserveSats: oldState.reserveSats - first.note.amountSats,
        nullifierRoot: sha256(concatBytes(oldState.nullifierRoot, nf)),
      };
      rejects(
        { oldState, newState, action: 2n, note: first.note, spentIndex: first.index, spentPath: path, createdIndex: 0, createdPath: [] },
        "second spend",
      );
    }
  });

  it("rejects a nullifier root that is not the chain over this note's nullifier", () => {
    const { args } = withdraw(7_777n);
    rejects({ ...args, newState: { ...args.newState, nullifierRoot: rnd32() } }, "random root");
    rejects({ ...args, newState: { ...args.newState, nullifierRoot: args.oldState.nullifierRoot } }, "unmoved root");
    const dep = deposit().args;
    rejects({ ...dep, newState: { ...dep.newState, nullifierRoot: rnd32() } }, "deposit moved the root");
  });

  it("rejects a note opening that is not the one in the tree", () => {
    for (const { args } of [deposit(), withdraw(7_777n)]) {
      rejects({ ...args, note: { ...args.note, rho: rnd32() } }, "rho");
      rejects({ ...args, note: { ...args.note, ownerSecret: rnd32() } }, "owner");
    }
  });

  it("rejects a cooked path, a wrong slot, and a path that is not 16 levels", () => {
    const { args } = withdraw(7_777n);
    const cooked = args.spentPath.map((p) => new Uint8Array(p));
    cooked[0]![0]! ^= 0xff;
    rejects({ ...args, spentPath: cooked }, "cooked");
    rejects({ ...args, spentIndex: args.spentIndex ^ 1 }, "slot");
    rejects({ ...args, spentPath: args.spentPath.slice(0, 15) }, "15 levels");
    rejects({ ...args, spentPath: [...args.spentPath, rnd32()] }, "17 levels");
  });

  it("puts the owner's public key on chain, never the secret", () => {
    const { args, note } = withdraw(7_777n);
    const u = Buffer.from(
      noteAuthKernelUnlocking({ ...args, action: "WITHDRAW", poolInstanceId: args.oldState.poolInstanceId }),
    ).toString("hex");
    assert.equal(u.includes(Buffer.from(note.ownerSecret).toString("hex")), false);
    assert.equal(u.includes(Buffer.from(ownerTag(args.change!.ownerSecret)).toString("hex")), true, "change owner is a tag");
  });
});
