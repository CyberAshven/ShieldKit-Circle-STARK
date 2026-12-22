/**
 * What a spend reveals on chain.
 *
 * The kernels open the spent note: amount, rho and the owner's PUBLIC key. The
 * leaf was already public, so a spend always names its deposit; the opening adds
 * the amount and rho. The owner's secret never appears.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { noteAuthKernelUnlocking } from "../src/chain/note-auth-kernel.ts";
import { noteAuthStepUnlocking, stepPlan } from "../src/chain/note-auth-step-kernel.ts";
import { emptyState } from "../src/pool/state.ts";
import { applyDeposit, applyBatchExit } from "../src/pool/transition.ts";
import { IncrementalMerkle, NullifierSet, commitNote, ownerPublicKey, type Note } from "../src/pool/notes.ts";
import { defaultInternalHash } from "../src/backends/circle/internal-hash.ts";
import { writeI64LE } from "../src/pool/bytes.ts";

const rnd32 = () => crypto.getRandomValues(new Uint8Array(32));
const PAYOUT = Uint8Array.of(0x76, 0xa9, 0x14, ...new Uint8Array(20), 0x88, 0xac);
const H = defaultInternalHash();
const hex = (u: Uint8Array) => Buffer.from(u).toString("hex");

/** A pool with `n` deposits, of which `spend` are exited in one batch. */
function pool(n: number, spend: number) {
  let m: {
    state: ReturnType<typeof emptyState>;
    notes: IncrementalMerkle;
    nullifiers: NullifierSet;
  } = { state: emptyState(rnd32()), notes: new IncrementalMerkle(), nullifiers: new NullifierSet() };
  const deposits: Array<{ note: Note; index: number; leaf: Uint8Array }> = [];
  for (let i = 0; i < n; i += 1) {
    const note: Note = { amountSats: 1000n * BigInt(i + 1), rho: rnd32(), ownerSecret: rnd32() };
    const d = applyDeposit(m, note);
    m = d.machine;
    deposits.push({ note, index: d.index, leaf: commitNote(note, H) });
  }
  const picked = deposits.slice(0, spend);
  const b = applyBatchExit(
    m,
    picked.map((p) => ({
      note: p.note,
      index: p.index,
      withdrawSats: p.note.amountSats,
      payoutLocking: PAYOUT,
    })),
  );
  return { deposits, b };
}

describe("what a walked note reveals on chain", () => {
  const assertOpened = (u: string, n: Note) => {
    assert.equal(u.includes(hex(n.ownerSecret)), false, "the owner secret is not in the unlocking");
    assert.equal(u.includes(hex(ownerPublicKey(n.ownerSecret))), true, "the owner public key is");
    assert.equal(u.includes(hex(n.rho)), true, "rho is");
    assert.equal(u.includes(hex(writeI64LE(n.amountSats))), true, "the amount is");
  };

  it("the single-note kernel opens amount, rho and owner key, never the secret", () => {
    const { b } = pool(4, 1);
    const sp = b.spent[0]!;
    const u = noteAuthKernelUnlocking({
      note: sp.note,
      spentIndex: sp.index,
      spentPath: sp.path,
      createdIndex: 0,
      createdPath: [],
    });
    assertOpened(hex(u), sp.note);
  });

  it("each step kernel opens its own note only", () => {
    const { b } = pool(6, 3);
    const plan = stepPlan({
      oldNfRoot: b.statement.oldState.nullifierRoot,
      oldNoteRoot: b.statement.oldState.noteRoot,
      poolInstanceId: b.statement.oldState.poolInstanceId,
      spends: b.spent,
    });
    for (const sp of plan.spends) {
      const u = hex(noteAuthStepUnlocking(sp));
      assertOpened(u, sp.note);
      for (const other of plan.spends) if (other !== sp) assert.equal(u.includes(hex(other.note.rho)), false);
    }
  });

  it("the proof, by contrast, does mask the preimage", async () => {
    // The OTP masking in the PROOF is real and is a different thing from the
    // on-chain unlocking. This is why the two written claims both looked true.
    const { maskAuth, freshViewingKey } = await import("../src/backends/circle/witness-mask.ts");
    const key = freshViewingKey();
    const auth = {
      leaf: new Uint8Array(32),
      index: 0,
      path: [],
      root: new Uint8Array(32),
      nullifier: new Uint8Array(32),
      rho: new Uint8Array(32).fill(0xaa),
      owner: new Uint8Array(32).fill(0xbb),
      amountSats: 1234n,
      publicDeltaSats: 0n,
      amountCommit: new Uint8Array(32),
      createdLeaf: new Uint8Array(32),
      createdIndex: 0,
      createdPath: [],
    } as never;
    const masked = maskAuth(auth, key) as { rho: Uint8Array; owner: Uint8Array };
    assert.notDeepEqual(masked.rho, new Uint8Array(32).fill(0xaa), "rho is masked in the proof");
    assert.notDeepEqual(masked.owner, new Uint8Array(32).fill(0xbb), "owner is masked in the proof");
  });
});
