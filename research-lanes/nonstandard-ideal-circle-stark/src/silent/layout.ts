/**
 * Transaction input layout shared by the silent-spend Script verifier kernels.
 * Every non-pool input is a P2SH32 UTXO whose lock is pinned by the pool covenant.
 * Carrier inputs use redeem `OP_DROP OP_1` and unlocking `push(data) || push(redeem)`.
 */
import { concatBytes } from "../pool/bytes.ts";
import { compileAsm } from "./script.ts";
import { buildSilentScriptData, SILENT_CLAIM_GROUPS_TOTAL } from "./script-data.ts";
import { buildClaimGroups } from "./deep.ts";
import type { SilentProof } from "./proof.ts";
import type { SilentPublic } from "./sha-trace.ts";

export const POOL_INPUT = 0;
export const PUB_INPUT = 1;
export const DATA_A_HEADER_INPUT = 2;
export const DATA_A_CLAIM_BASE = 3;
export const DATA_A_CLAIM_CHUNKS = 15; // 14 x 32 claims + last 20 claims
export const DATA_A_QT_INPUT = DATA_A_CLAIM_BASE + DATA_A_CLAIM_CHUNKS; // 18
export const DATA_B_HEADER_INPUT = DATA_A_QT_INPUT + 1; // 19
export const WEIGHT_BASE = DATA_B_HEADER_INPUT + 1; // 20
export const WEIGHT_CHUNK_MAX = 8;

export const GROUP_LENGTHS = [177, 72, 96, 68, 4, 4, 6, 2, 32, 2, 4, 3, 2] as const;
export const GROUP_OFFSETS = (() => {
  const out: number[] = [];
  let o = 0;
  for (const l of GROUP_LENGTHS) {
    out.push(o);
    o += l;
  }
  return out;
})();

export type WeightChunk = { input: number; group: number; start: number; count: number; dataLen: number };
export const WEIGHT_CHUNKS: WeightChunk[] = (() => {
  const out: WeightChunk[] = [];
  let input = WEIGHT_BASE;
  for (let g = 0; g < GROUP_LENGTHS.length; g += 1) {
    const len = GROUP_LENGTHS[g]!;
    for (let s = 0; s < len; s += WEIGHT_CHUNK_MAX) {
      const count = Math.min(WEIGHT_CHUNK_MAX, len - s);
      out.push({ input: input++, group: g, start: s, count, dataLen: count * 36 });
    }
  }
  return out;
})();
export const WEIGHT_CHUNK_COUNT = WEIGHT_CHUNKS.length;
export const QUERY_INDEX_INPUT = WEIGHT_BASE + WEIGHT_CHUNK_COUNT;
export const QUERY_Q1_BASE = QUERY_INDEX_INPUT + 1;
export const QUERY_Q2_BASE = QUERY_Q1_BASE + 1;
export const QUERY_PAIR_STRIDE = 2;
export const QUERY_COUNT = 27;
export const GLOBAL_KERNEL_BASE = QUERY_Q1_BASE + QUERY_COUNT * QUERY_PAIR_STRIDE;

export const PUB_BYTES = 168; // seed32 root32 nf32 cm1_32 cm2_32 withdraw u64 BE
export const PUB_SEED_OFF = 0;
export const PUB_ROOT_OFF = 32;
export const PUB_NF_OFF = 64;
export const PUB_CM1_OFF = 96;
export const PUB_CM2_OFF = 128;
export const PUB_W_OFF = 160;

export const DATA_A_HEADER_LEN = 292;
export const DATA_A_CLAIM_CNT_PER_CHUNK = 32;
export const DATA_A_LAST_CLAIM_CHUNK_COUNT = 20;

export const HEADER_B_OFF_ALPHA = 0;
export const HEADER_B_OFF_Z = 36;
export const HEADER_B_OFF_GAMMA = 72;
export const HEADER_B_OFF_DELTA = 108;
export const HEADER_B_OFF_LAMBDA = 144; // 3 x 36
export const HEADER_B_OFF_DELTA_POWS = 252; // 13 x 36
export const HEADER_B_OFF_ZJ = 720; // 13 x 36
export const HEADER_B_OFF_VJ = 1188; // 13 x 36
export const HEADER_B_OFF_COUNTS = 1656; // 26
export const HEADER_B_OFF_DESC = 1682; // 472
export const HEADER_B_LEN = 2154;

export const CARRIER_REDEEM = compileAsm("OP_DROP OP_1");

export function pushDataRaw(data: Uint8Array): Uint8Array {
  if (data.length === 0) return Uint8Array.of(0);
  if (data.length <= 75) return Uint8Array.of(data.length, ...data);
  if (data.length <= 255) return Uint8Array.of(0x4c, data.length, ...data);
  const o = new Uint8Array(3 + data.length);
  o[0] = 0x4d;
  o[1] = data.length & 0xff;
  o[2] = (data.length >> 8) & 0xff;
  o.set(data, 3);
  return o;
}

export function carrierUnlocking(data: Uint8Array): Uint8Array {
  return concatBytes(pushDataRaw(data), pushDataRaw(CARRIER_REDEEM));
}

/** Fixed 36-byte packed (4 base-2^72 lanes) little-endian encoding of a K4 value. */
export function pack36(value: readonly number[]): Uint8Array {
  const out = new Uint8Array(36);
  for (let i = 0; i < 4; i += 1) {
    let n = BigInt(value[i]!);
    for (let j = 0; j < 9; j += 1) {
      out[9 * i + j] = Number(n & 0xffn);
      n >>= 8n;
    }
  }
  return out;
}

export type SilentTxData = {
  pubBytes: Uint8Array;
  dataAHeader: Uint8Array;
  dataAClaimChunks: Uint8Array[];
  dataAQt: Uint8Array;
  headerB: Uint8Array;
  weightChunkData: Uint8Array[];
  queryRecords: Uint8Array[];
  queryIndices: Uint8Array;
};

/** Split the encoded proof header (without magic) into Data A carrier chunks. */
export function splitDataA(dataA: Uint8Array): { header: Uint8Array; claims: Uint8Array[]; qt: Uint8Array } {
  if (dataA.length !== 7844) throw new Error("Data A length");
  const header = dataA.slice(0, DATA_A_HEADER_LEN);
  const claims = dataA.slice(DATA_A_HEADER_LEN, 7780);
  const qt = dataA.slice(7780, 7844);
  const chunks: Uint8Array[] = [];
  for (let i = 0; i < DATA_A_CLAIM_CHUNKS; i += 1) {
    const count = i === DATA_A_CLAIM_CHUNKS - 1 ? DATA_A_LAST_CLAIM_CHUNK_COUNT : DATA_A_CLAIM_CNT_PER_CHUNK;
    chunks.push(claims.slice(i * 512, i * 512 + count * 16));
  }
  return { header, claims: chunks, qt };
}

export function buildSilentTxData(proof: SilentProof, pub: SilentPublic, seed: Uint8Array): SilentTxData {
  const data = buildSilentScriptData(proof, pub, seed);
  const chunks = splitDataA(data.dataA);
  const headerParts: Uint8Array[] = [
    pack36(data.alpha),
    pack36(data.z),
    pack36(data.gamma),
    pack36(data.delta),
    ...data.lambdas.map(pack36),
    ...data.deltaPows.map(pack36),
    ...data.zj.map(pack36),
    ...data.Vj.map(pack36),
  ];
  const counts = new Uint8Array(26);
  for (let i = 0; i < 13; i += 1) {
    counts[2 * i] = GROUP_LENGTHS[i]! & 0xff;
    counts[2 * i + 1] = GROUP_LENGTHS[i]! >> 8;
  }
  // Descriptor order is canonical: column/offset groups incl. qt ids in group 0.
  const desc = Uint8Array.from(data.descriptors);
  const headerB = concatBytes(...headerParts, counts, desc);
  if (headerB.length !== HEADER_B_LEN) throw new Error(`headerB ${headerB.length}`);
  const weightChunkData: Uint8Array[] = [];
  for (const ch of WEIGHT_CHUNKS) {
    const parts: Uint8Array[] = [];
    for (let k = 0; k < ch.count; k += 1) {
      parts.push(pack36(data.weights[GROUP_OFFSETS[ch.group]! + ch.start + k]!));
    }
    weightChunkData.push(concatBytes(...parts));
  }
  const queryRecords: Uint8Array[] = [];
  const qi = new Uint8Array(QUERY_COUNT * 4);
  // Re-encode proofs per query straight from the wire format.
  const wire = data.dataA; // header only; use encodeSilentProof for full wire
  void wire;
  const full = (() => {
    // import lazily via buildSilentScriptData? encode here from proof directly.
    return null;
  })();
  void full;
  // Build query record bytes from proof.
  const { encodeSilentProof } = requireEncode();
  const fullWire = encodeSilentProof(proof);
  const headerLen = 8 + 7844;
  for (let q = 0; q < QUERY_COUNT; q += 1) {
    const rec = fullWire.slice(headerLen + q * 4040, headerLen + (q + 1) * 4040);
    queryRecords.push(rec);
    writeU32BEInto(qi, q * 4, proof.queries[q]!.index);
  }
  const pubBytes = new Uint8Array(PUB_BYTES);
  pubBytes.set(seed, PUB_SEED_OFF);
  pubBytes.set(pub.root, PUB_ROOT_OFF);
  pubBytes.set(pub.nf, PUB_NF_OFF);
  pubBytes.set(pub.cm1, PUB_CM1_OFF);
  pubBytes.set(pub.cm2, PUB_CM2_OFF);
  const w = pub.withdraw;
  for (let i = 0; i < 8; i += 1) pubBytes[PUB_W_OFF + 7 - i] = Number((w >> BigInt(8 * i)) & 0xffn);
  return {
    pubBytes,
    dataAHeader: chunks.header,
    dataAClaimChunks: chunks.claims,
    dataAQt: chunks.qt,
    headerB,
    weightChunkData,
    queryRecords,
    queryIndices: qi,
  };
}

function writeU32BEInto(out: Uint8Array, off: number, v: number): void {
  out[off] = (v >>> 24) & 0xff;
  out[off + 1] = (v >>> 16) & 0xff;
  out[off + 2] = (v >>> 8) & 0xff;
  out[off + 3] = v & 0xff;
}

// Avoid circular import at module load by requiring encode from the same folder at call time.
import { encodeSilentProof as _encodeSilentProof } from "./encode.ts";
function requireEncode() {
  return { encodeSilentProof: _encodeSilentProof };
}

export function weightCarrierIndex(group: number, chunkInGroup: number): number {
  const idx = WEIGHT_CHUNKS.findIndex((c) => c.group === group && c.start === chunkInGroup * WEIGHT_CHUNK_MAX);
  if (idx < 0) throw new Error("weight carrier");
  return WEIGHT_CHUNKS[idx]!.input;
}

export function queryInputs(qi: number): { q1: number; q2: number } {
  const q1 = QUERY_Q1_BASE + qi * QUERY_PAIR_STRIDE;
  return { q1, q2: q1 + 1 };
}
