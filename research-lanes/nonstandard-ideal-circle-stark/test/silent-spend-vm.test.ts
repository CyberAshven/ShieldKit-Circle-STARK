/**
 * Silent-spend Script verifier tests:
 * 1. Deterministic, self-contained tests of the split query kernels (QKA..QKD)
 *    proving QUERY_COUNTER_INPUT handoffs are bound across A->B->C->D.
 * 2. Full 331-input SLNT0001 VM verification and negative tamper suite when
 *    the local regtest fixture (.local/silent/regtest-landing) is present.
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  createVirtualMachineBch2026,
  decodeTransaction,
  encodeLockingBytecodeP2sh32,
  hash256,
  type TransactionCommon,
} from "@bitauth/libauth";
import {
  AIR_KERNEL_BASE,
  AIR_PARTIALS_INPUT,
  DATA_A_CLAIM_BASE,
  DATA_A_CLAIM_CHUNKS,
  DATA_A_CLAIM_CNT_PER_CHUNK,
  DATA_A_HEADER_INPUT,
  DATA_A_HEADER_LEN,
  DATA_A_LAST_CLAIM_CHUNK_COUNT,
  DATA_A_QT_INPUT,
  DATA_B_HEADER_INPUT,
  GLOBAL_KERNEL_BASE,
  HEADER_B_LEN,
  NF_PATH_INPUT,
  PUB_BYTES,
  PUB_INPUT,
  QUERY_COUNT,
  QUERY_COUNTER_INPUT,
  QUERY_INDEX_INPUT,
  QUERY_KERNEL_B_INPUT,
  QUERY_KERNEL_C_INPUT,
  QUERY_KERNEL_D_INPUT,
  QUERY_KERNEL_INPUT,
  QUERY_Q2_BASE,
  TOTAL_INPUTS,
  WEIGHT_BASE,
  carrierUnlocking,
  pushDataRaw,
} from "../src/silent/layout.ts";
import {
  buildQueryKernelAsm,
  buildQueryKernelBAsm,
  buildQueryKernelCAsm,
  buildQueryKernelDAsm,
} from "../src/silent/transcript-kernel.ts";
import { SILENT_N } from "../src/silent/domain.ts";
import { encodeK4List } from "../src/silent/fri.ts";
import { deriveQueryCounters, deriveQueryIndices } from "../src/silent/transcript.ts";
import { decodeSilentProof } from "../src/silent/encode.ts";
import { buildSpendTx } from "../src/silent/spend-tx.ts";
import { decodeState } from "../src/pool/state.ts";

function writeU32BEInto(out: Uint8Array, off: number, v: number): void {
  out[off] = (v >>> 24) & 0xff;
  out[off + 1] = (v >>> 16) & 0xff;
  out[off + 2] = (v >>> 8) & 0xff;
  out[off + 3] = v & 0xff;
}

function makeSyntheticQueryTx() {
  const seed = new Uint8Array(32).fill(0x11);
  const traceRoot = new Uint8Array(32).fill(0x22);
  const quotRoot = new Uint8Array(32).fill(0x33);
  const friRoots = [
    new Uint8Array(32).fill(0x44),
    new Uint8Array(32).fill(0x55),
    new Uint8Array(32).fill(0x66),
  ];
  const finalCoeffs = Array.from({ length: 8 }, (_, i) => [i + 1, 0, 0, 0] as const);
  const grindNonce = 7;
  const nonceBytes = new Uint8Array(4);
  writeU32BEInto(nonceBytes, 0, grindNonce);

  const claimCount =
    (DATA_A_CLAIM_CHUNKS - 1) * DATA_A_CLAIM_CNT_PER_CHUNK + DATA_A_LAST_CLAIM_CHUNK_COUNT;
  const claims = new Uint8Array(claimCount * 16);
  const qt = new Uint8Array(64);
  const claimsBytes = new Uint8Array(claims.length + qt.length);
  claimsBytes.set(claims, 0);
  claimsBytes.set(qt, claims.length);

  const indices = deriveQueryIndices(
    seed,
    traceRoot,
    quotRoot,
    claimsBytes,
    friRoots,
    finalCoeffs,
    grindNonce,
    SILENT_N,
  );
  const counters = deriveQueryCounters(
    seed,
    traceRoot,
    quotRoot,
    claimsBytes,
    friRoots,
    finalCoeffs,
    grindNonce,
    SILENT_N,
  );
  const qIdxBytes = new Uint8Array(QUERY_COUNT * 4);
  const qCntBytes = new Uint8Array(QUERY_COUNT * 4);
  for (let i = 0; i < QUERY_COUNT; i += 1) {
    writeU32BEInto(qIdxBytes, i * 4, indices[i]!);
    writeU32BEInto(qCntBytes, i * 4, counters[i]!);
  }

  const dataAHeader = new Uint8Array(DATA_A_HEADER_LEN);
  dataAHeader.set(traceRoot, 0);
  dataAHeader.set(quotRoot, 32);
  dataAHeader.set(friRoots[0]!, 64);
  dataAHeader.set(friRoots[1]!, 96);
  dataAHeader.set(friRoots[2]!, 128);
  dataAHeader.set(encodeK4List(finalCoeffs), 160);
  dataAHeader.set(nonceBytes, 288);

  const pubBytes = new Uint8Array(PUB_BYTES);
  pubBytes.set(seed, 0);

  const qka = buildQueryKernelAsm().compiled;
  const qkb = buildQueryKernelBAsm().compiled;
  const qkc = buildQueryKernelCAsm().compiled;
  const qkd = buildQueryKernelDAsm().compiled;
  const dummyLock = Uint8Array.of(0x51);
  const lockOf = (redeem: Uint8Array) => encodeLockingBytecodeP2sh32(hash256(redeem));

  const unlockings: Uint8Array[] = Array.from({ length: TOTAL_INPUTS }, () => new Uint8Array());
  unlockings[PUB_INPUT] = carrierUnlocking(pubBytes);
  unlockings[DATA_A_HEADER_INPUT] = carrierUnlocking(dataAHeader);
  for (let c = 0; c < DATA_A_CLAIM_CHUNKS; c += 1) {
    const cnt = c === DATA_A_CLAIM_CHUNKS - 1 ? DATA_A_LAST_CLAIM_CHUNK_COUNT : DATA_A_CLAIM_CNT_PER_CHUNK;
    unlockings[DATA_A_CLAIM_BASE + c] = carrierUnlocking(new Uint8Array(cnt * 16));
  }
  unlockings[DATA_A_QT_INPUT] = carrierUnlocking(qt);
  unlockings[DATA_B_HEADER_INPUT] = carrierUnlocking(new Uint8Array(HEADER_B_LEN));
  unlockings[QUERY_INDEX_INPUT] = carrierUnlocking(qIdxBytes);
  unlockings[QUERY_COUNTER_INPUT] = carrierUnlocking(qCntBytes);
  unlockings[QUERY_KERNEL_INPUT] = pushDataRaw(qka);
  unlockings[QUERY_KERNEL_B_INPUT] = pushDataRaw(qkb);
  unlockings[QUERY_KERNEL_C_INPUT] = pushDataRaw(qkc);
  unlockings[QUERY_KERNEL_D_INPUT] = pushDataRaw(qkd);

  const sourceOutputs = Array.from({ length: TOTAL_INPUTS }, (_, i) => {
    if (i === QUERY_KERNEL_INPUT) return { lockingBytecode: lockOf(qka), valueSatoshis: 1000n };
    if (i === QUERY_KERNEL_B_INPUT) return { lockingBytecode: lockOf(qkb), valueSatoshis: 1000n };
    if (i === QUERY_KERNEL_C_INPUT) return { lockingBytecode: lockOf(qkc), valueSatoshis: 1000n };
    if (i === QUERY_KERNEL_D_INPUT) return { lockingBytecode: lockOf(qkd), valueSatoshis: 1000n };
    return { lockingBytecode: dummyLock, valueSatoshis: 1000n };
  });

  const makeTx = (cntBytes: Uint8Array) => {
    const inputs = unlockings.map((u, i) => ({
      outpointIndex: i,
      outpointTransactionHash: new Uint8Array(32).fill(1),
      sequenceNumber: 0xffffffff,
      unlockingBytecode: i === QUERY_COUNTER_INPUT ? carrierUnlocking(cntBytes) : u,
    }));
    return {
      version: 2,
      locktime: 0,
      inputs,
      outputs: [{ lockingBytecode: Uint8Array.of(0x6a), valueSatoshis: 0n }],
    };
  };

  return { counters, qCntBytes, sourceOutputs, makeTx };
}

describe("silent-spend split query counter handoffs", () => {
  it("accepts honest counters and rejects +/-1 tampering at every A->B->C->D handoff", () => {
    const vm = createVirtualMachineBch2026(false);
    const { counters, qCntBytes, sourceOutputs, makeTx } = makeSyntheticQueryTx();

    const honestTx = makeTx(qCntBytes);
    for (const [label, idx] of [
      ["QKA", QUERY_KERNEL_INPUT],
      ["QKB", QUERY_KERNEL_B_INPUT],
      ["QKC", QUERY_KERNEL_C_INPUT],
      ["QKD", QUERY_KERNEL_D_INPUT],
    ] as const) {
      const st = vm.evaluate({ inputIndex: idx, sourceOutputs, transaction: honestTx } as never);
      assert.equal(vm.stateSuccess(st), true, `${label} honest failed: ${String(vm.stateSuccess(st))}`);
    }

    for (const [label, slot, inputIdx] of [
      ["QKA counter[8]", 8, QUERY_KERNEL_INPUT],
      ["QKB counter[15]", 15, QUERY_KERNEL_B_INPUT],
      ["QKC counter[21]", 21, QUERY_KERNEL_C_INPUT],
    ] as const) {
      for (const delta of [-1, 1]) {
        const tampered = new Uint8Array(qCntBytes);
        const next = counters[slot]! + delta;
        if (next < 0) continue;
        writeU32BEInto(tampered, slot * 4, next);
        const st = vm.evaluate({ inputIndex: inputIdx, sourceOutputs, transaction: makeTx(tampered) } as never);
        assert.notEqual(
          vm.stateSuccess(st),
          true,
          `${label} delta=${delta} must be rejected`,
        );
      }
    }
  });
});

const FIXTURE_SETUP = ".local/silent/regtest-landing/setup.json";
const FIXTURE_PROOF = ".local/silent/regtest-landing/proof.bin";
const hasFixture = existsSync(FIXTURE_SETUP) && existsSync(FIXTURE_PROOF);

describe("silent-spend full 331-input VM verification (regtest fixture)", () => {
  it(
    "verifies inputs 1..330 within consensus limits and rejects tampered carriers",
    { skip: !hasFixture, timeout: 120_000 },
    () => {
      const vm = createVirtualMachineBch2026(false);
      const setup = JSON.parse(readFileSync(FIXTURE_SETUP, "utf8"));
      const proof = decodeSilentProof(new Uint8Array(readFileSync(FIXTURE_PROOF)));
      const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
      const pub = {
        root: unhex(setup.pub.root),
        nf: unhex(setup.pub.nf),
        cm1: unhex(setup.pub.cm1),
        cm2: unhex(setup.pub.cm2),
        withdraw: BigInt(setup.pub.withdraw),
      };
      const built = buildSpendTx({
        proof,
        pub,
        seed: unhex(setup.seed),
        oldState: decodeState(unhex(setup.oldCommit)),
        newState: decodeState(unhex(setup.newCommit)),
        cm1: pub.cm1,
        cm2: pub.cm2,
        nf: pub.nf,
        notePath1: unhex(setup.path1),
        notePath2: unhex(setup.path2),
        nfPath: unhex(setup.nfPath),
        payoutLock: unhex(setup.payoutLock),
        poolTxid: setup.genesisTxid,
        poolValue: BigInt(setup.poolValue),
        poolCategory: unhex(setup.poolCategory),
        withdraw: BigInt(setup.withdraw),
        kernelValues: setup.kernelValues.map((s: string) => BigInt(s)),
        // Fixture proof.bin was proved against the pre-hardening poolLock seed.
        skipSeedCheck: true,
      });
      assert.ok(built.raw.length <= 1_000_000, `tx bytes ${built.raw.length}`);
      assert.ok(built.poolRedeem.length <= 10_000, `pool redeem ${built.poolRedeem.length}`);

      const tx = decodeTransaction(built.raw);
      if (typeof tx === "string") throw new Error(tx);
      let maxUnlock = 0;
      let maxDensity = 0;
      for (let i = 1; i < TOTAL_INPUTS; i += 1) {
        const st = vm.evaluate({ inputIndex: i, sourceOutputs: built.sourceOutputs, transaction: tx } as never);
        assert.equal(vm.stateSuccess(st), true, `input ${i}: ${String(vm.stateSuccess(st))}`);
        const ulen = tx.inputs[i]!.unlockingBytecode.length;
        if (ulen > maxUnlock) maxUnlock = ulen;
        const m = (st as { metrics?: { operationCost?: number | bigint; maximumOperationCost?: number | bigint } }).metrics;
        const op = Number(m?.operationCost ?? 0);
        const max = Number(m?.maximumOperationCost ?? 0);
        if (max > 0) maxDensity = Math.max(maxDensity, op / max);
      }
      assert.ok(maxUnlock <= 10_000, `maxUnlock ${maxUnlock}`);
      assert.ok(maxDensity <= 1.0, `maxDensity ${maxDensity}`);

      const expectReject = (label: string, inputIdx: number, mutate: (t: TransactionCommon) => void) => {
        const copy = decodeTransaction(built.raw);
        if (typeof copy === "string") throw new Error(copy);
        mutate(copy);
        const st = vm.evaluate({ inputIndex: inputIdx, sourceOutputs: built.sourceOutputs, transaction: copy } as never);
        assert.notEqual(vm.stateSuccess(st), true, `${label} must fail input ${inputIdx}`);
      };

      // Input 0 (pool covenant) against the hardened poolLock/kernelLocks hashes,
      // patching PUB_INPUT's 32-byte seed slot to built.seedComputed.
      const patchSeed = (t: TransactionCommon) => {
        const u = t.inputs[PUB_INPUT]!.unlockingBytecode;
        assert.equal(u[0], 0x4c, "PUB_INPUT PUSHDATA1");
        assert.equal(u[1], PUB_BYTES, "PUB_INPUT payload length");
        u.set(built.seedComputed, 2);
      };
      const poolOkTx = decodeTransaction(built.raw);
      if (typeof poolOkTx === "string") throw new Error(poolOkTx);
      patchSeed(poolOkTx);
      const poolSt = vm.evaluate({ inputIndex: 0, sourceOutputs: built.sourceOutputs, transaction: poolOkTx } as never);
      assert.equal(vm.stateSuccess(poolSt), true, `input 0 (pool covenant): ${String(vm.stateSuccess(poolSt))}`);

      expectReject("pool outputs[0] lockingBytecode", 0, (t) => {
        patchSeed(t);
        t.outputs[0]!.lockingBytecode[2]! ^= 1;
      });
      expectReject("pool seed mismatch", 0, (t) => {
        patchSeed(t);
        t.inputs[PUB_INPUT]!.unlockingBytecode[2]! ^= 1;
      });

      expectReject("QUERY_COUNTER[8]", QUERY_KERNEL_INPUT, (t) => {
        t.inputs[QUERY_COUNTER_INPUT]!.unlockingBytecode[2 + 8 * 4 + 3]! ^= 1;
      });
      expectReject("QUERY_COUNTER[15]", QUERY_KERNEL_B_INPUT, (t) => {
        t.inputs[QUERY_COUNTER_INPUT]!.unlockingBytecode[2 + 15 * 4 + 3]! ^= 1;
      });
      expectReject("QUERY_COUNTER[21]", QUERY_KERNEL_C_INPUT, (t) => {
        t.inputs[QUERY_COUNTER_INPUT]!.unlockingBytecode[2 + 21 * 4 + 3]! ^= 1;
      });
      expectReject("CLAIM[0]=p weight0", WEIGHT_BASE, (t) => {
        const u = t.inputs[DATA_A_CLAIM_BASE]!.unlockingBytecode;
        u[3] = 0xff; u[4] = 0xff; u[5] = 0xff; u[6] = 0x7f;
      });
      expectReject("CLAIM[0]=p+1 weight0", WEIGHT_BASE, (t) => {
        const u = t.inputs[DATA_A_CLAIM_BASE]!.unlockingBytecode;
        u[3] = 0x00; u[4] = 0x00; u[5] = 0x00; u[6] = 0x80;
      });
      expectReject("CLAIM[0]=p air0", AIR_KERNEL_BASE, (t) => {
        const u = t.inputs[DATA_A_CLAIM_BASE]!.unlockingBytecode;
        u[3] = 0xff; u[4] = 0xff; u[5] = 0xff; u[6] = 0x7f;
      });
      expectReject("finalCoeffs grind", GLOBAL_KERNEL_BASE, (t) => {
        t.inputs[DATA_A_HEADER_INPUT]!.unlockingBytecode[3 + 160]! ^= 1;
      });
      expectReject("finalCoeffs Q2", QUERY_Q2_BASE, (t) => {
        t.inputs[DATA_A_HEADER_INPUT]!.unlockingBytecode[3 + 160]! ^= 1;
      });
      expectReject("airPartials air0", AIR_KERNEL_BASE, (t) => {
        t.inputs[AIR_PARTIALS_INPUT]!.unlockingBytecode[3]! ^= 1;
      });
      expectReject("nf pub carrier nf kernel", NF_PATH_INPUT, (t) => {
        t.inputs[PUB_INPUT]!.unlockingBytecode[2 + 64]! ^= 1;
      });
    },
  );
});
