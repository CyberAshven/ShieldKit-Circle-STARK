/**
 * Global transcript kernel: recompute Fiat-Shamir challenges, grind, and the
 * 27 unique-orbit query indices, then bind them to header-B and the query-index
 * carrier.
 *
 * Main stack after setup (bottom -> top):
 *   seed, traceRoot, quotRoot, friRoots, finalCoeffs, nonce, claimsBytes
 * headerB stays on the alt stack.
 */
import {
  DATA_A_CLAIM_BASE,
  DATA_A_CLAIM_CHUNKS,
  DATA_A_CLAIM_CNT_PER_CHUNK,
  DATA_A_HEADER_INPUT,
  DATA_A_HEADER_LEN,
  DATA_A_LAST_CLAIM_CHUNK_COUNT,
  DATA_A_QT_INPUT,
  DATA_B_HEADER_INPUT,
  HEADER_B_LEN,
  HEADER_B_OFF_ALPHA,
  HEADER_B_OFF_DELTA,
  HEADER_B_OFF_GAMMA,
  HEADER_B_OFF_LAMBDA,
  HEADER_B_OFF_Z,
  PUB_BYTES,
  PUB_INPUT,
  QUERY_BIND_SPLIT,
  QUERY_BIND_SPLIT_B,
  QUERY_BIND_SPLIT_C,
  QUERY_COUNT,
  QUERY_COUNTER_INPUT,
  QUERY_INDEX_INPUT,
  pushDataRaw,
} from "./layout.ts";
import { carrierDataOps } from "./script-io.ts";
import { compileAsm, FN_Q, invoke, pushBytes, SCRIPT_P, silentTranscriptDefs } from "./script.ts";
import { SILENT_N } from "./domain.ts";

const TAG_ALPHA = new TextEncoder().encode("silent/alpha");
const TAG_Z = new TextEncoder().encode("silent/z");
const TAG_GAMMA = new TextEncoder().encode("silent/gamma");
const TAG_DELTA = new TextEncoder().encode("silent/delta");
const TAG_LAMBDA = new TextEncoder().encode("silent/lambda");
const TAG_GRIND = new TextEncoder().encode("silent/grind");
const TAG_QUERY = new TextEncoder().encode("silent/query");

function load(input: number, len: number): string {
  return `<${input}> OP_INPUTBYTECODE\n${carrierDataOps(len)}`;
}

const HASH_TO_PACKED = `
<16> OP_SPLIT OP_DROP
OP_DUP <4> OP_SPLIT OP_DROP OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SCRIPT_P}> OP_MOD
OP_SWAP <4> OP_SPLIT OP_NIP
OP_DUP <4> OP_SPLIT OP_DROP OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SCRIPT_P}> OP_MOD
OP_SWAP <4> OP_SPLIT OP_NIP
OP_DUP <4> OP_SPLIT OP_DROP OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SCRIPT_P}> OP_MOD
OP_SWAP <4> OP_SPLIT OP_NIP
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SCRIPT_P}> OP_MOD
${invoke(FN_Q.PACK4)}
`;

const HASH_TO_BYTES = `
<16> OP_SPLIT OP_DROP
<4> OP_SPLIT OP_SWAP
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SCRIPT_P}> OP_MOD <4> OP_NUM2BIN
OP_SWAP <4> OP_SPLIT OP_SWAP
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SCRIPT_P}> OP_MOD <4> OP_NUM2BIN
OP_ROT OP_SWAP OP_CAT
OP_SWAP <4> OP_SPLIT OP_SWAP
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SCRIPT_P}> OP_MOD <4> OP_NUM2BIN
OP_ROT OP_SWAP OP_CAT
OP_SWAP
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SCRIPT_P}> OP_MOD <4> OP_NUM2BIN
OP_CAT
`;

function bindPacked(off: number): string {
  // Stack: ..., hash. Alt: headerB on top. Leaves headerB on alt.
  return `
OP_FROMALTSTACK OP_DUP OP_TOALTSTACK
OP_SWAP
OP_DUP
${HASH_TO_PACKED}
OP_SWAP OP_DROP
OP_SWAP
<${off}> OP_SPLIT OP_NIP <36> OP_SPLIT OP_DROP OP_BIN2NUM
OP_NUMEQUALVERIFY
`;
}

function u32bePush(n: number): string {
  return pushBytes(Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff));
}

function setupAsm(): string {
  const claimLens = Array.from({ length: DATA_A_CLAIM_CHUNKS }, (_, i) =>
    (i === DATA_A_CLAIM_CHUNKS - 1 ? DATA_A_LAST_CLAIM_CHUNK_COUNT : DATA_A_CLAIM_CNT_PER_CHUNK) * 16,
  );
  const L: string[] = [];
  L.push(load(PUB_INPUT, PUB_BYTES));
  L.push("<32> OP_SPLIT OP_DROP");
  L.push(load(DATA_A_HEADER_INPUT, DATA_A_HEADER_LEN));
  L.push("OP_DUP <32> OP_SPLIT OP_DROP");
  L.push("<1> OP_PICK <32> OP_SPLIT OP_NIP <32> OP_SPLIT OP_DROP");
  L.push("<2> OP_PICK <64> OP_SPLIT OP_NIP <96> OP_SPLIT OP_DROP");
  L.push("<3> OP_PICK <160> OP_SPLIT OP_NIP <128> OP_SPLIT OP_DROP");
  L.push("<4> OP_PICK <288> OP_SPLIT OP_NIP");
  L.push("<5> OP_ROLL OP_DROP");
  L.push(load(DATA_A_CLAIM_BASE, claimLens[0]!));
  for (let i = 1; i < DATA_A_CLAIM_CHUNKS; i += 1) {
    L.push(load(DATA_A_CLAIM_BASE + i, claimLens[i]!));
    L.push("OP_CAT");
  }
  L.push(load(DATA_A_QT_INPUT, 64));
  L.push("OP_CAT");
  L.push(load(DATA_B_HEADER_INPUT, HEADER_B_LEN));
  L.push("OP_TOALTSTACK");
  return L.join("\n");
}

function challengeAsm(stop: string): string {
  const L: string[] = [];
  // After setup, depths: claims 0, nonce 1, final 2, fri 3, quot 4, trace 5, seed 6.
  // CAT replaces the top item, so depths of items below the top stay fixed.
  L.push(`${pushBytes(TAG_ALPHA)} <7> OP_PICK OP_CAT <6> OP_PICK OP_CAT OP_SHA256`);
  L.push(bindPacked(HEADER_B_OFF_ALPHA));
  if (stop === "alpha") return L.join("\n");

  L.push(`${pushBytes(TAG_Z)} <7> OP_PICK OP_CAT <6> OP_PICK OP_CAT <5> OP_PICK OP_CAT OP_SHA256`);
  L.push("OP_DUP");
  L.push(HASH_TO_BYTES);
  L.push("OP_SWAP");
  L.push(bindPacked(HEADER_B_OFF_Z));
  if (stop === "z") return L.join("\n");

  // After z: zBytes 0, claims 1, nonce 2, final 3, fri 4, quot 5, trace 6, seed 7.
  L.push(`${pushBytes(TAG_GAMMA)} <8> OP_PICK OP_CAT <7> OP_PICK OP_CAT <6> OP_PICK OP_CAT <1> OP_PICK OP_CAT <2> OP_PICK OP_CAT OP_SHA256`);
  L.push("OP_DUP");
  L.push(HASH_TO_BYTES);
  L.push("OP_SWAP");
  L.push(bindPacked(HEADER_B_OFF_GAMMA));
  if (stop === "gamma") return L.join("\n");

  // After gamma: gammaBytes 0, zBytes 1, claims 2, nonce 3, final 4, fri 5, quot 6, trace 7, seed 8.
  L.push(`${pushBytes(TAG_DELTA)} <9> OP_PICK OP_CAT <8> OP_PICK OP_CAT <7> OP_PICK OP_CAT <2> OP_PICK OP_CAT <3> OP_PICK OP_CAT <1> OP_PICK OP_CAT OP_SHA256`);
  L.push(bindPacked(HEADER_B_OFF_DELTA));
  L.push("OP_DROP OP_DROP");
  if (stop === "delta") return L.join("\n");

  for (let stage = 0; stage < 3; stage += 1) {
    L.push(`${pushBytes(TAG_LAMBDA)} <7> OP_PICK OP_CAT ${u32bePush(stage)} OP_CAT <6> OP_PICK OP_CAT <5> OP_PICK OP_CAT <1> OP_PICK OP_CAT`);
    L.push(`<4> OP_PICK <${(stage + 1) * 32}> OP_SPLIT OP_DROP OP_CAT OP_SHA256`);
    L.push(bindPacked(HEADER_B_OFF_LAMBDA + stage * 36));
  }
  return L.join("\n");
}

function grindAsm(): string {
  // After challenges: claims 0, nonce 1, final 2, fri 3, quot 4, trace 5, seed 6.
  return `
${pushBytes(TAG_GRIND)} <7> OP_PICK OP_CAT <6> OP_PICK OP_CAT <5> OP_PICK OP_CAT <1> OP_PICK OP_CAT <4> OP_PICK OP_CAT <3> OP_PICK OP_CAT <2> OP_PICK OP_CAT OP_SHA256
OP_DUP <2> OP_SPLIT OP_DROP <0x0000> OP_EQUALVERIFY
<2> OP_SPLIT OP_NIP <1> OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM <4> OP_RSHIFTNUM OP_0 OP_NUMEQUALVERIFY
`;
}

function queryAsm(opts?: { acceptCount?: number; bindFrom?: number; bindTo?: number }): string {
  // After setup, main: seed, trace, quot, fri, final, nonce, claims.
  // Working stack above the 7 setup items: indices, qseed, used, usedCount, counter, accepted.
  const acceptCount = opts?.acceptCount ?? QUERY_COUNT;
  const bindFrom = opts?.bindFrom ?? 0;
  const bindTo = opts?.bindTo ?? QUERY_COUNT;
  const bindBody = `
          <3> OP_PICK <4> OP_MUL
          <8> OP_PICK
          OP_SWAP
          OP_SPLIT OP_NIP <4> OP_SPLIT OP_DROP
          OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM
          <2> OP_PICK OP_NUMEQUALVERIFY`;
  const bind =
    bindFrom === 0 && bindTo === QUERY_COUNT
      ? bindBody
      : `
          <3> OP_PICK
          OP_DUP <${bindFrom}> OP_GREATERTHANOREQUAL
          OP_SWAP <${bindTo}> OP_LESSTHAN
          OP_BOOLAND
          OP_IF
${bindBody}
          OP_ENDIF`;
  const resume =
    bindFrom === 0
      ? `
OP_0
OP_0
OP_0
OP_0`
      : `
OP_0
${Array.from({ length: bindFrom }, (_, i) => `
<2> OP_PICK
<${i * 4}> OP_SPLIT OP_NIP <4> OP_SPLIT OP_DROP
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <32768> OP_MOD
<2> OP_NUM2BIN OP_REVERSEBYTES OP_CAT`).join("\n")}
<${bindFrom}>
${load(QUERY_COUNTER_INPUT, QUERY_COUNT * 4)}
<${(bindFrom - 1) * 4}> OP_SPLIT OP_NIP <4> OP_SPLIT OP_DROP
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM OP_1ADD
<${bindFrom}>`;
  return `
${pushBytes(TAG_QUERY)} <7> OP_PICK OP_CAT <6> OP_PICK OP_CAT <5> OP_PICK OP_CAT <1> OP_PICK OP_CAT <4> OP_PICK OP_CAT <3> OP_PICK OP_CAT <2> OP_PICK OP_CAT OP_SHA256
${load(QUERY_INDEX_INPUT, QUERY_COUNT * 4)}
OP_SWAP
${resume}
OP_BEGIN
  OP_DUP <${acceptCount}> OP_LESSTHAN
  OP_IF
    OP_BEGIN
      <4> OP_PICK
      <1> OP_PICK <4> OP_NUM2BIN OP_REVERSEBYTES OP_CAT
      OP_SHA256
      <4> OP_SPLIT OP_DROP OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM <${SILENT_N}> OP_MOD
      OP_DUP <32768> OP_MOD
      OP_DUP <2> OP_NUM2BIN OP_REVERSEBYTES
      OP_0
      OP_0
      OP_BEGIN
        OP_DUP <8> OP_PICK OP_LESSTHAN
        OP_IF
          <8> OP_PICK
          OP_1 OP_PICK <2> OP_MUL
          OP_SPLIT OP_NIP <2> OP_SPLIT OP_DROP
          <3> OP_PICK OP_EQUAL
          OP_IF
            OP_SWAP OP_DROP OP_1 OP_SWAP
          OP_ENDIF
          OP_1ADD
          OP_0
        OP_ELSE
          OP_1
        OP_ENDIF
      OP_UNTIL
      OP_DROP
      OP_IF
        OP_DROP OP_DROP OP_DROP
        OP_1ADD
        OP_0
      OP_ELSE
        OP_DROP
${bind}
        OP_NIP
        OP_2 OP_NUM2BIN OP_REVERSEBYTES
        <4> OP_ROLL
        OP_SWAP OP_CAT
        <3> OP_ROLL OP_1ADD
        <3> OP_ROLL OP_1ADD
        <3> OP_ROLL
        OP_1
      OP_ENDIF
    OP_UNTIL
    OP_1ADD
    OP_0
  OP_ELSE
    OP_1
  OP_ENDIF
OP_UNTIL
OP_DUP <${acceptCount}> OP_NUMEQUALVERIFY
${acceptCount < QUERY_COUNT ? `OP_DROP
OP_1SUB
${load(QUERY_COUNTER_INPUT, QUERY_COUNT * 4)}
<${(acceptCount - 1) * 4}> OP_SPLIT OP_NIP <4> OP_SPLIT OP_DROP
OP_REVERSEBYTES <0x00> OP_CAT OP_BIN2NUM
OP_NUMEQUALVERIFY
OP_DROP OP_DROP OP_DROP OP_DROP` : `OP_DROP OP_DROP OP_DROP OP_DROP OP_DROP`}
`;
}

export function buildTranscriptKernelAsm(opts?: { stopAfter?: "setup" | "alpha" | "z" | "gamma" | "delta" | "lambda" | "challenges" | "grind" | "queries" }): {
  asm: string;
  compiled: Uint8Array;
} {
  const stop = opts?.stopAfter ?? "queries";
  const parts = [silentTranscriptDefs(), setupAsm()];
  if (stop !== "setup") parts.push(challengeAsm(stop));
  if (stop === "grind" || stop === "queries") parts.push(grindAsm());
  if (stop === "queries") parts.push(queryAsm());
  parts.push(`OP_BEGIN
  OP_DEPTH
  OP_IF
    OP_DROP OP_0
  OP_ELSE
    OP_1
  OP_ENDIF
OP_UNTIL`);
  parts.push("OP_DEPTH OP_0 OP_NUMEQUALVERIFY");
  parts.push("OP_1");
  const asm = parts.join("\n");
  return { asm, compiled: compileAsm(asm) };
}

export function transcriptUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildTranscriptKernelAsm({ stopAfter: "grind" });
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

function finishKernel(parts: string[]): { asm: string; compiled: Uint8Array } {
  parts.push(`OP_BEGIN
  OP_DEPTH
  OP_IF
    OP_DROP OP_0
  OP_ELSE
    OP_1
  OP_ENDIF
OP_UNTIL`);
  parts.push("OP_DEPTH OP_0 OP_NUMEQUALVERIFY");
  parts.push("OP_1");
  const asm = parts.join("\n");
  return { asm, compiled: compileAsm(asm) };
}

export function buildQueryKernelAsm(acceptCount = QUERY_BIND_SPLIT): { asm: string; compiled: Uint8Array } {
  return finishKernel([
    silentTranscriptDefs(),
    setupAsm(),
    queryAsm({ acceptCount, bindFrom: 0, bindTo: acceptCount }),
  ]);
}

export function buildQueryKernelBAsm(): { asm: string; compiled: Uint8Array } {
  return finishKernel([
    silentTranscriptDefs(),
    setupAsm(),
    queryAsm({ acceptCount: QUERY_BIND_SPLIT_B, bindFrom: QUERY_BIND_SPLIT, bindTo: QUERY_BIND_SPLIT_B }),
  ]);
}

export function buildQueryKernelCAsm(): { asm: string; compiled: Uint8Array } {
  return finishKernel([
    silentTranscriptDefs(),
    setupAsm(),
    queryAsm({ acceptCount: QUERY_BIND_SPLIT_C, bindFrom: QUERY_BIND_SPLIT_B, bindTo: QUERY_BIND_SPLIT_C }),
  ]);
}

export function buildQueryKernelDAsm(): { asm: string; compiled: Uint8Array } {
  return finishKernel([
    silentTranscriptDefs(),
    setupAsm(),
    queryAsm({ acceptCount: QUERY_COUNT, bindFrom: QUERY_BIND_SPLIT_C, bindTo: QUERY_COUNT }),
  ]);
}

export function queryKernelUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQueryKernelAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}

export function queryKernelBUnlock(): { unlock: Uint8Array; redeem: Uint8Array } {
  const { compiled } = buildQueryKernelBAsm();
  return { unlock: pushDataRaw(compiled), redeem: compiled };
}
