/**
 * Land envelope A (100 KB), B (1 MB), and C (chained tape + last-hop pay)
 * on Chipnet, one after another. Not a Core 1p1c package.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { binToHex, hashTransaction, hexToBin } from "@bitauth/libauth";
import { loadLabWallet } from "./wallet.ts";
import { broadcast, connectChipnet, getTx, listUnspent } from "./electrum.ts";
import { rpcConfigFromEnv } from "./bchn-rpc.ts";
import { start9NsenterRpc } from "./start9-nsenter-rpc.ts";
import { broadcastSized } from "./broadcast-tx.ts";
import {
  compileCovenantSpend,
  compileCovenantSuccessor,
  compileFundVerifierKernels,
} from "./covenant-spend.ts";
import {
  broadcastChained,
  compileChainedWithdraw,
  compileTapeFunder,
  compileTapeKernelGroups,
  TAPE_HOPS,
  tapePlan,
} from "./chained.ts";
import { decodeFriProof, verifyFri } from "../backends/circle/fri.ts";
import { mixChangedRootsAndReserve, runMixSuccessor } from "../pool/mix-successor.ts";
import { encodePublicPaa1, utxoValueFor } from "../pool/state.ts";
import { SLOT_KERNEL_COUNT, SLOT_KERNEL_COUNT_CONSENSUS } from "./air-cqz.ts";
import { successorFeeCoinSats, TAPE_HOP_OUT_SATS, type TxEnvelope } from "./envelope.ts";

export type LandWhich = "standard" | "consensus" | "chained" | "all";

function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

export async function broadcastRetry(
  client: Awaited<ReturnType<typeof connectChipnet>>,
  raw: Uint8Array,
  expectedTxid: string,
): Promise<{ txid: string; path: string }> {
  const sent = await broadcastSized({
    raw,
    electrum: async (hex) => {
      let last: Error | undefined;
      for (let i = 0; i < 3; i += 1) {
        try {
          return await broadcast(client, hex);
        } catch (e) {
          last = e instanceof Error ? e : new Error(String(e));
          const msg = last.message.toLowerCase();
          if (
            !msg.includes("missing") &&
            !msg.includes("orphan") &&
            !msg.includes("bad-txns-inputs") &&
            !msg.includes("timed out")
          ) {
            break;
          }
          await sleep(1200 * (i + 1));
        }
      }
      try {
        await getTx(client, expectedTxid);
        return expectedTxid;
      } catch {
        throw last ?? new Error("electrum broadcast failed");
      }
    },
    rpc:
      raw.length > 100_000
        ? process.env.BCHN_RPC_URL
          ? rpcConfigFromEnv()
          : start9NsenterRpc()
        : undefined,
  });
  return sent;
}

export async function waitForTxid(client: Awaited<ReturnType<typeof connectChipnet>>, txid: string): Promise<void> {
  for (let i = 0; i < 12; i += 1) {
    try {
      await getTx(client, txid);
      return;
    } catch {
      await sleep(1500);
    }
  }
}

function pickFunded(
  utxos: Array<{ tx_hash: string; tx_pos: number; value: number; height: number }>,
  need: number,
) {
  const ok = utxos.filter((u) => u.value >= need).sort((a, b) => a.value - b.value);
  return ok[0];
}

async function landAB(
  envelope: "standard" | "consensus",
  slots: number,
  scratch: string,
): Promise<Record<string, unknown>> {
  const mix = runMixSuccessor({ depositCount: 6, withdrawSats: 1_000n });
  if (!mixChangedRootsAndReserve(mix)) throw new Error("mix did not update roots");
  const v = verifyFri(mix.statement, decodeFriProof(mix.proof), mix.witness);
  if (!v.ok) throw new Error(`verify: ${v.reason}`);
  const wallet = await loadLabWallet();
  const client = await connectChipnet();
  let step = "connect";
  try {
    step = "listunspent";
    // Genesis change funds the kernels + fee coin. Full-completeness B is now
    // standard-size, so both envelopes use the 100_000 fee coin.
    const need = 400_000;
    const utxos = await listUnspent(client, wallet.address);
    let picked = pickFunded(utxos, need);
    if (!picked) {
      return {
        envelope,
        slots,
        ok: false,
        error: `no funded utxo >= ${need}; count=${utxos.length} max=${utxos.reduce((m, u) => Math.max(m, u.value), 0)}`,
        address: wallet.address,
      };
    }
    let prepTxid: string | undefined;
    if (picked.tx_pos !== 0 || picked.value > need + 50_000) {
      step = "split-off";
      const split = compileTapeFunder({
        wallet,
        utxo: picked,
        tapeSats: BigInt(need),
      });
      prepTxid = (await broadcastRetry(client, split.raw, split.txid)).txid;
      await waitForTxid(client, split.txid);
      picked = { tx_hash: split.txid, tx_pos: 0, value: need, height: 0 };
    }
    step = "genesis";
    const genesis = compileCovenantSpend({
      wallet,
      utxo: picked,
      state: mix.oldState,
      proof: mix.proof,
      lockKind: "p2sh32",
      envelope,
      slotKernels: slots,
    });
    const genesisTxid = (await broadcastRetry(client, genesis.raw, genesis.txid)).txid;
    await waitForTxid(client, genesisTxid);
    // Below this compileFundVerifierKernels throws at "kernels" instead of here,
    // with prep + genesis already on chain.
    const funderMin = envelope === "consensus" ? 200_000 : 122_532;
    if (genesis.changeValue === undefined || genesis.changeValue < funderMin) {
      return {
        envelope,
        slots,
        ok: false,
        genesis: genesisTxid,
        prep: prepTxid ?? null,
        error: `change too small ${genesis.changeValue} < ${funderMin}`,
      };
    }
    step = "kernels";
    const funded = compileFundVerifierKernels(
      wallet,
      { tx_hash: genesisTxid, tx_pos: 1, value: genesis.changeValue },
      1_000,
      slots,
      successorFeeCoinSats(envelope),
      [],
      envelope === "standard" && slots > SLOT_KERNEL_COUNT,
    );
    const kernelTxid = (await broadcastRetry(client, funded.raw, funded.txid)).txid;
    await waitForTxid(client, kernelTxid);
    step = "successor";
    const successor = compileCovenantSuccessor({
      wallet,
      pool: {
        tx_hash: genesisTxid,
        tx_pos: 0,
        value: utxoValueFor(mix.oldState),
        category: hexToBin(picked.tx_hash),
        commitment: encodePublicPaa1(mix.oldState),
      },
      newState: mix.newState,
      proof: mix.proof,
      statement: mix.statement,
      lockKind: "p2sh32",
      envelope,
      slotKernels: slots,
      kernelUtxos: funded.fri,
      extraKernels: funded.extra,
      note: mix.spent.note,
      change: mix.witness.created?.note,
    });
    mkdirSync(scratch, { recursive: true });
    writeFileSync(join(scratch, `successor-${envelope}.hex`), binToHex(successor.raw));
    const sent = await broadcastRetry(client, successor.raw, successor.txid);
    return {
      envelope,
      slots,
      ok: true,
      address: wallet.address,
      prep: prepTxid ?? null,
      genesis: genesisTxid,
      kernels: kernelTxid,
      successor: sent.txid,
      txBytes: successor.txBytes,
      unlockingBytes: successor.unlockingBytes,
      broadcastPath: sent.path,
      explorer: {
        genesis: `https://bchexplorer.cash/chipnet/tx/${genesisTxid}`,
        kernels: `https://bchexplorer.cash/chipnet/tx/${kernelTxid}`,
        successor: `https://bchexplorer.cash/chipnet/tx/${sent.txid}`,
      },
      verify: v,
    };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new Error(`${envelope} ${step}: ${msg}`);
  } finally {
    client.close();
  }
}

async function landC(
  hops: number,
  scratch: string,
): Promise<Record<string, unknown>> {
  const mix = runMixSuccessor({ depositCount: 6, withdrawSats: 1_000n });
  if (!mixChangedRootsAndReserve(mix)) throw new Error("mix did not update roots");
  const { oldState, newState, statement, proof } = mix;
  const v = verifyFri(statement, decodeFriProof(proof), mix.witness);
  if (!v.ok) throw new Error(`verify: ${v.reason}`);
  const wallet = await loadLabWallet();
  const client = await connectChipnet();
  let step = "connect";
  try {
    step = "listunspent";
    // Genesis change funds the 18 sibling NFTs, the pay hop's kernels and its fee.
    const need = 400_000;
    const utxos = await listUnspent(client, wallet.address);
    let picked = pickFunded(utxos, need);
    if (!picked) {
      return {
        envelope: "chained",
        ok: false,
        error: `no funded utxo >= ${need}; count=${utxos.length} max=${utxos.reduce((m, u) => Math.max(m, u.value), 0)}`,
        address: wallet.address,
      };
    }
    let prepTxid: string | undefined;
    if (picked.tx_pos !== 0 || picked.value > need + 50_000) {
      step = "split-off";
      const split = compileTapeFunder({
        wallet,
        utxo: picked,
        tapeSats: BigInt(need),
      });
      prepTxid = (await broadcastRetry(client, split.raw, split.txid)).txid;
      await waitForTxid(client, split.txid);
      picked = { tx_hash: split.txid, tx_pos: 0, value: need, height: 0 };
    }
    step = "genesis";
    // Genesis mints the category, so it is the only place the hop NFTs can come
    // from. It also commits the pool lock, which pins the last hop and the proof.
    const tape = tapePlan({ statement, proof });
    const tapeHops = TAPE_HOPS;
    const genesis = compileCovenantSpend({
      wallet,
      utxo: picked,
      state: oldState,
      proof,
      lockKind: "p2sh32",
      envelope: "standard",
      slotKernels: SLOT_KERNEL_COUNT,
      tape: { doneLock: tape.doneLocks[tapeHops - 1]!, digest: tape.digest },
      siblingNfts: { lockingBytecodes: tape.hopLocks },
    });
    const genesisTxid = (await broadcastRetry(client, genesis.raw, genesis.txid)).txid;
    await waitForTxid(client, genesisTxid);
    const tapeCarriers = Array.from({ length: tapeHops }, (_, g) => ({
      tx_hash: genesisTxid,
      tx_pos: 2 + g,
      value: Number(TAPE_HOP_OUT_SATS),
    }));
    // Below this the run dies at "kernels" with genesis already on chain.
    if (genesis.changeValue === undefined || genesis.changeValue < 125_000) {
      return { envelope: "chained", ok: false, genesis: genesisTxid, error: `change too small ${genesis.changeValue}` };
    }
    step = "kernels";
    const funded = compileFundVerifierKernels(
      wallet,
      { tx_hash: genesisTxid, tx_pos: 1, value: genesis.changeValue },
      1_000,
      SLOT_KERNEL_COUNT,
      successorFeeCoinSats("standard"),
    );
    const kernelTxid = (await broadcastRetry(client, funded.raw, funded.txid)).txid;
    await waitForTxid(client, kernelTxid);
    // Every tape hop needs its own kernels. Without these compileChainedWithdraw
    // falls back to dummy prevouts (44../aa..) and the chain is unbroadcastable.
    step = "tape-kernels";
    const tapeNeed = 2_400_000;
    const tapePick = pickFunded(await listUnspent(client, wallet.address), tapeNeed);
    if (!tapePick) {
      return {
        envelope: "chained",
        ok: false,
        genesis: genesisTxid,
        error: `no funded utxo >= ${tapeNeed} for ${tapeHops} tape kernel groups`,
        address: wallet.address,
      };
    }
    const tapeGroups = compileTapeKernelGroups({
      wallet,
      utxo: tapePick,
      tapeHops,
      carriers: tapeCarriers,
    });
    const tapeKernelsTxid = (await broadcastRetry(client, tapeGroups.raw, tapeGroups.txid)).txid;
    await waitForTxid(client, tapeGroups.txid);

    step = "compile-chain";
    const chain = compileChainedWithdraw({
      wallet,
      tapeKernels: tapeGroups.groups,
      hops,
      proof,
      pool: {
        tx_hash: genesisTxid,
        tx_pos: 0,
        value: utxoValueFor(oldState),
        category: hexToBin(picked.tx_hash),
        commitment: encodePublicPaa1(oldState),
      },
      newState,
      statement,
      kernelUtxos: funded.fri,
      extraKernels: funded.extra,
      note: mix.spent.note,
      change: mix.witness.created?.note,
    });
    mkdirSync(scratch, { recursive: true });
    for (const hop of chain.hops) {
      writeFileSync(join(scratch, `chained-hop-${hop.index}-${hop.role}.hex`), binToHex(hop.raw));
    }
    step = "broadcast-chain";
    const sent = await broadcastChained({
      hops: chain.hops,
      electrum: async (hex) => {
        // Same shape as broadcastRetry, including its getTx fallback: a timed-out
        // broadcast is not proof of rejection, and aborting here costs the whole
        // 19-hop chain.
        //
        // One FRESH connection per hop. The shared `client` has been open for
        // minutes doing proving and small broadcasts by the time the chain starts,
        // and an 83 KB frame on it times out every time - while the identical tx
        // goes through instantly on a new socket. That cost three full runs.
        const expectedTxid = hashTransaction(hexToBin(hex));
        let last: Error | undefined;
        for (let i = 0; i < 3; i += 1) {
          const hopClient = await connectChipnet();
          try {
            return await broadcast(hopClient, hex);
          } catch (e) {
            last = e instanceof Error ? e : new Error(String(e));
            const msg = last.message.toLowerCase();
            if (
              !msg.includes("missing") &&
              !msg.includes("orphan") &&
              !msg.includes("bad-txns-inputs") &&
              !msg.includes("timed out")
            ) {
              break;
            }
            await sleep(1200 * (i + 1));
          } finally {
            hopClient.close();
          }
        }
        const check = await connectChipnet();
        try {
          await getTx(check, expectedTxid);
          return expectedTxid;
        } catch {
          throw last ?? new Error("electrum broadcast failed");
        } finally {
          check.close();
        }
      },
      rpc: chain.hops.some((h) => h.raw.length > 100_000) ? rpcConfigFromEnv() : undefined,
    });
    const pay = sent[sent.length - 1]!;
    return {
      envelope: "chained",
      ok: true,
      address: wallet.address,
      prep: prepTxid ?? null,
      genesis: genesisTxid,
      tapeKernels: tapeKernelsTxid,
      kernels: kernelTxid,
      hops: sent,
      shape: {
        hopBytes: chain.hops.map((h) => ({ index: h.index, role: h.role, txBytes: h.txBytes, payoutCount: h.payoutCount })),
        totalBytes: chain.totalBytes,
        payIndex: chain.payIndex,
      },
      successor: pay.txid,
      explorer: {
        genesis: `https://bchexplorer.cash/chipnet/tx/${genesisTxid}`,
        pay: `https://bchexplorer.cash/chipnet/tx/${pay.txid}`,
      },
      verify: v,
    };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new Error(`chained ${step}: ${msg}`);
  } finally {
    client.close();
  }
}

export async function landChipnetEnvelopes(args: {
  which: LandWhich;
  hops: number;
  scratch: string;
}): Promise<Record<string, unknown>> {
  mkdirSync(args.scratch, { recursive: true });
  const report: Record<string, unknown> = {
    network: "chipnet",
    started: new Date().toISOString(),
    which: args.which,
    slotKernelsStandard: SLOT_KERNEL_COUNT,
    slotKernelsConsensus: SLOT_KERNEL_COUNT_CONSENSUS,
    chainedHops: args.hops,
    scenarios: {} as Record<string, unknown>,
  };
  const scenarios = report.scenarios as Record<string, unknown>;
  const run = async (name: string, fn: () => Promise<Record<string, unknown>>) => {
    try {
      scenarios[name] = await fn();
    } catch (e) {
      scenarios[name] = { envelope: name, ok: false, error: e instanceof Error ? e.message : String(e) };
    }
  };
  if (args.which === "all" || args.which === "standard") {
    await run("standard", () => landAB("standard", SLOT_KERNEL_COUNT_CONSENSUS, args.scratch));
  }
  if (args.which === "all" || args.which === "consensus") {
    await run("consensus", () => landAB("consensus", SLOT_KERNEL_COUNT_CONSENSUS, args.scratch));
  }
  if (args.which === "all" || args.which === "chained") {
    await run("chained", () => landC(args.hops, args.scratch));
  }
  report.finished = new Date().toISOString();
  writeFileSync(join(args.scratch, "chipnet-land.log"), `${JSON.stringify(report, null, 2)}\n`);
  return report;
}

export type { TxEnvelope };
