/**
 * Genesis, kernel funding and the pool spend as the CLI builds them, with the spend
 * verified against the outputs those two transactions really create.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createVirtualMachineBch2026, decodeTransaction, type Output } from "@bitauth/libauth";
import { runMixSuccessor } from "../src/pool/mix-successor.ts";
import { encodePublicPaa1, utxoValueFor } from "../src/pool/state.ts";
import {
  compileCovenantSpend,
  compileCovenantSuccessor,
  compileFundVerifierKernels,
} from "../src/chain/covenant-spend.ts";
import { SLOT_KERNEL_COUNT_CONSENSUS } from "../src/chain/air-cqz.ts";
import { successorFeeCoinSats } from "../src/chain/envelope.ts";
import { createLabWallet } from "../src/chain/wallet.ts";

function outputsOf(raw: Uint8Array): Output[] {
  const tx = decodeTransaction(raw);
  if (typeof tx === "string") throw new Error(tx);
  return tx.outputs;
}

describe("genesis, kernels, pool spend", () => {
  it("the spend verifies against the outputs of its own genesis and kernel transactions", () => {
    const mix = runMixSuccessor({ depositCount: 3, withdrawSats: 1_000n });
    const wallet = createLabWallet();
    const parent = "11".repeat(32);
    const genesis = compileCovenantSpend({
      wallet,
      utxo: { tx_hash: parent, tx_pos: 0, value: 5_000_000 },
      state: mix.oldState,
      proof: mix.proof,
      lockKind: "p2sh32",
    });
    const funded = compileFundVerifierKernels(
      wallet,
      { tx_hash: genesis.txid, tx_pos: 1, value: genesis.changeValue! },
      1_000,
      SLOT_KERNEL_COUNT_CONSENSUS,
      successorFeeCoinSats("standard"),
      [],
      true,
    );
    const spend = compileCovenantSuccessor({
      wallet,
      pool: {
        tx_hash: genesis.txid,
        tx_pos: 0,
        value: utxoValueFor(mix.oldState),
        category: Uint8Array.from(Buffer.from(parent, "hex")),
        commitment: encodePublicPaa1(mix.oldState),
      },
      newState: mix.newState,
      proof: mix.proof,
      statement: mix.statement,
      note: mix.spent.note,
      change: mix.change,
      lockKind: "p2sh32",
      kernelUtxos: funded.fri,
      extraKernels: funded.extra,
    });
    const transaction = decodeTransaction(spend.raw);
    if (typeof transaction === "string") throw new Error(transaction);
    const created = new Map([
      [genesis.txid, outputsOf(genesis.raw)],
      [funded.txid, outputsOf(funded.raw)],
    ]);
    const sourceOutputs = transaction.inputs.map((input) => {
      const id = Buffer.from(input.outpointTransactionHash).toString("hex");
      const output = created.get(id)?.[input.outpointIndex];
      if (!output) throw new Error(`no such output ${id}:${input.outpointIndex}`);
      return output;
    });
    const verdict = createVirtualMachineBch2026(true).verify({ sourceOutputs, transaction });
    assert.equal(verdict, true, String(verdict));
    const sum = (outs: readonly Output[]) => outs.reduce((n, o) => n + o.valueSatoshis, 0n);
    const fee = sum(sourceOutputs) - sum(transaction.outputs);
    assert.ok(fee >= BigInt(spend.txBytes), `the kernel carriers pay ${fee} sats for ${spend.txBytes} bytes`);
  });
});
