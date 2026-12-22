/**
 * SHA witness as 36 occupancy-query LDE openings, not TRACE w-rows.
 * Lives in the note-auth unlocking (its own density), not fold leftover.
 * Leaf = public A/L/N prefix (12 B) || masked w-mix (16 × 4 B M31).
 * deg(Z·R) keeps 36 samples from interpolating TRACE.
 */
import { vanishingOnTrace } from "../backends/circle/air.ts";
import type { CirclePoint } from "../backends/circle/group.ts";
import { interpolateCircle, evalCirclePoly } from "../backends/circle/interpolate.ts";
import { MerkleTree } from "../backends/circle/merkle.ts";
import { add, encodeLe, mul, type M31El } from "../backends/circle/m31.ts";
import { FRI_LOG_N, FRI_N, FRI_QUERIES, TRACE_LEN } from "../backends/circle/params.ts";
import { evalMaskPoly, openingMaskCoeffs } from "../backends/circle/witness-mask.ts";
import type { InternalHash } from "../backends/circle/internal-hash.ts";
import { concatBytes, eq32 } from "../pool/bytes.ts";
const COMPACT_PATH_STRIDE = 3;

function uniqueTableAndIndex(hashes: Uint8Array[]): { table: Uint8Array; indexOf: Map<string, number> } {
  const indexOf = new Map<string, number>();
  const parts: Uint8Array[] = [];
  for (const h of hashes) {
    const k = Buffer.from(h).toString("hex");
    if (!indexOf.has(k)) {
      indexOf.set(k, parts.length);
      parts.push(h);
    }
  }
  const table = new Uint8Array(parts.length * 32);
  for (let i = 0; i < parts.length; i += 1) table.set(parts[i]!, i * 32);
  return { table, indexOf };
}

function compactPath(parentIndex: number, parentPath: Uint8Array[], indexOf: Map<string, number>): Uint8Array {
  const n = parentPath.length;
  const out = new Uint8Array(n * COMPACT_PATH_STRIDE);
  let i = parentIndex;
  for (let s = 0; s < n; s += 1) {
    const sib = parentPath[s]!;
    const idx = indexOf.get(Buffer.from(sib).toString("hex"));
    if (idx === undefined) throw new Error("sibling missing from unique table");
    out[s * COMPACT_PATH_STRIDE] = i & 1;
    out[s * COMPACT_PATH_STRIDE + 1] = idx & 0xff;
    out[s * COMPACT_PATH_STRIDE + 2] = (idx >> 8) & 0xff;
    i >>= 1;
  }
  return out;
}

function lookupTable(table: Uint8Array, index: number): Uint8Array {
  const o = index * 32;
  if (o + 32 > table.length) throw new Error(`table index ${index}`);
  return table.subarray(o, o + 32);
}
import {
  buildHashBitTrace,
  noteAuthPublicsFromWitness,
  packHashBitRow,
  wWordFromRow,
  type NoteAuthWitness,
} from "./note-auth-air.ts";
import type { NoteAuthOpens } from "./note-auth-bind.ts";

export const SHA_LDE_PREFIX = 12;
/** 16 consecutive mix felts / leaf → 64-leaf tree, depth 6. Depth 7 overflowed density; bundle 32 made value-SPLITS worse. */
export const SHA_LDE_BUNDLE = 16;
export const SHA_LDE_VALUE_BYTES = SHA_LDE_PREFIX + SHA_LDE_BUNDLE * 4;
/** 64-leaf tree: prefix‖16 consecutive masked w-mix LDE felts. Path depth 6. */
export const SHA_LDE_PATH_DEPTH = 6;
export const SHA_LDE_COMPACT = SHA_LDE_PATH_DEPTH * COMPACT_PATH_STRIDE;
/** deg(Z·R)≈32+600 > 36×16 samples, so TRACE w does not interpolate. */
export const SHA_LDE_OFF_DEGREE = 600;
export const SHA_LDE_SHARD_BYTES = 1200;
export const SHA_LDE_SHARD_COUNT = 6;
export const SHA_LDE_SLOT = SHA_LDE_SHARD_BYTES * SHA_LDE_SHARD_COUNT;

export type ShaLdeOpening = {
  index: number;
  value: Uint8Array;
  compact: Uint8Array;
};

export const SHA_LDE_N_LEAVES = FRI_N / SHA_LDE_BUNDLE;
export const SHA_LDE_VECTOR_BYTES = SHA_LDE_N_LEAVES * SHA_LDE_VALUE_BYTES;

export type ShaLdeProof = {
  root: Uint8Array;
  merkleRoot?: Uint8Array;
  table: Uint8Array;
  openings: ShaLdeOpening[];
  leaves: Uint8Array[];
};

/** Query-independent commitment: SHA256 of the 128-leaf SHA-LDE vector. */
export function shaLdeVectorRoot(leaves: Uint8Array[], hash: InternalHash): Uint8Array {
  if (leaves.length !== SHA_LDE_N_LEAVES) throw new Error("sha-lde leaves");
  return hash.digest(concatBytes(...leaves));
}

export function shaPublicPrefix(pubs: NoteAuthOpens): Uint8Array {
  const out = new Uint8Array(SHA_LDE_PREFIX);
  out.set(pubs.amountCommit.subarray(0, 4), 0);
  out.set(pubs.leaf.subarray(0, 4), 4);
  out.set(pubs.nf.subarray(0, 4), 8);
  return out;
}

export function shaWMixColumn(w: NoteAuthWitness): M31El[] {
  const trace = buildHashBitTrace(w);
  const col: M31El[] = [];
  for (let r = 0; r < TRACE_LEN; r += 1) {
    const word = wWordFromRow(packHashBitRow(trace.columns, r), 0);
    col.push(BigInt(word % 2147483647));
  }
  return col;
}

export function encodeShaLdeLeaf(prefix: Uint8Array, mixes: M31El[]): Uint8Array {
  if (prefix.length !== SHA_LDE_PREFIX) throw new Error("sha prefix");
  if (mixes.length !== SHA_LDE_BUNDLE) throw new Error("sha bundle");
  const out = new Uint8Array(SHA_LDE_VALUE_BYTES);
  out.set(prefix, 0);
  for (let i = 0; i < SHA_LDE_BUNDLE; i += 1) out.set(encodeLe(mixes[i]!), SHA_LDE_PREFIX + i * 4);
  return out;
}

export function buildShaLdeLeaves(args: {
  witness: NoteAuthWitness;
  small: CirclePoint[];
  big: CirclePoint[];
  commit: Uint8Array;
  hash: InternalHash;
}): { prefix: Uint8Array; leaves: Uint8Array[] } {
  const pubs = noteAuthPublicsFromWitness(args.witness);
  const prefix = shaPublicPrefix(pubs);
  const mix = shaWMixColumn(args.witness);
  const interp = interpolateCircle(args.small, mix);
  const zLde = vanishingOnTrace(args.big, args.small);
  const rOff = shaOffCoeffs(args.commit, args.hash);
  const mixes = args.big.map((p, i) => add(evalCirclePoly(interp, p), mul(zLde[i]!, evalMaskPoly(rOff, p.x))));
  const nLeaf = args.big.length / SHA_LDE_BUNDLE;
  const leaves = Array.from({ length: nLeaf }, (_, k) =>
    encodeShaLdeLeaf(prefix, mixes.slice(k * SHA_LDE_BUNDLE, (k + 1) * SHA_LDE_BUNDLE)),
  );
  return { prefix, leaves };
}

function shaOffCoeffs(commit: Uint8Array, hash: InternalHash): bigint[] {
  const base = openingMaskCoeffs(commit, hash, "off");
  const out = base.slice();
  while (out.length <= SHA_LDE_OFF_DEGREE) {
    const h = hash.digest(concatBytes(commit, Uint8Array.of(out.length)));
    out.push(
      (BigInt(h[0]!) | (BigInt(h[1]!) << 8n) | (BigInt(h[2]!) << 16n) | (BigInt(h[3]! & 0x7f) << 24n)) % 2147483647n,
    );
  }
  return out.slice(0, SHA_LDE_OFF_DEGREE + 1);
}

export function openShaLde(
  leaves: Uint8Array[],
  queryIndex: number[],
  hash: InternalHash,
): ShaLdeProof {
  const tree = new MerkleTree(leaves, hash);
  if (queryIndex.length !== FRI_QUERIES) throw new Error("sha queries");
  const sibs: Uint8Array[] = [];
  for (const i of queryIndex) sibs.push(...tree.path(Math.floor(i / SHA_LDE_BUNDLE)));
  const { table, indexOf } = uniqueTableAndIndex(sibs);
  const openings = queryIndex.map((index) => {
    const leafIndex = Math.floor(index / SHA_LDE_BUNDLE);
    return {
      index,
      value: leaves[leafIndex]!,
      compact: compactPath(leafIndex, tree.path(leafIndex), indexOf),
    };
  });
  return { root: tree.root, merkleRoot: tree.root, table, openings, leaves };
}

/** Honest cargo, no leftover-fill pad. nTable fits one byte (64-leaf tree). */
export function encodeShaLdeBlob(proof: ShaLdeProof): Uint8Array {
  const nTable = proof.table.length / 32;
  if (nTable > 255) throw new Error(`sha-lde nTable ${nTable}`);
  const values = concatBytes(...proof.openings.map((o) => o.value));
  const compact = concatBytes(...proof.openings.map((o) => o.compact));
  return concatBytes(Uint8Array.of(nTable), values, compact, proof.table);
}

export function encodeShaLdeShards(proof: ShaLdeProof): Uint8Array[] {
  const head = encodeShaLdeBlob(proof);
  if (head.length > SHA_LDE_SLOT) {
    throw new Error(`sha-lde cargo ${head.length} > ${SHA_LDE_SLOT}`);
  }
  const blob = new Uint8Array(SHA_LDE_SLOT);
  blob.set(head, 0);
  const shards: Uint8Array[] = [];
  for (let s = 0; s < SHA_LDE_SHARD_COUNT; s += 1) {
    shards.push(blob.subarray(s * SHA_LDE_SHARD_BYTES, (s + 1) * SHA_LDE_SHARD_BYTES));
  }
  return shards;
}

export function decodeShaLdeBlob(blob: Uint8Array): {
  nTable: number;
  values: Uint8Array;
  compact: Uint8Array;
  table: Uint8Array;
  leaves: Uint8Array[];
} {
  const nTable = blob[0]!;
  const vLen = FRI_QUERIES * SHA_LDE_VALUE_BYTES;
  const cLen = FRI_QUERIES * SHA_LDE_COMPACT;
  let o = 1;
  const values = blob.subarray(o, o + vLen);
  o += vLen;
  const compact = blob.subarray(o, o + cLen);
  o += cLen;
  const table = blob.subarray(o, o + nTable * 32);
  const leaves = Array.from({ length: FRI_QUERIES }, (_, q) =>
    values.subarray(q * SHA_LDE_VALUE_BYTES, (q + 1) * SHA_LDE_VALUE_BYTES),
  );
  return { nTable, values, compact, table, leaves };
}

export function walkShaOpening(
  value: Uint8Array,
  compact: Uint8Array,
  table: Uint8Array,
  root: Uint8Array,
  hash: InternalHash,
): boolean {
  if (compact.length !== SHA_LDE_COMPACT) return false;
  let acc = hash.digest(value);
  for (let s = 0; s < SHA_LDE_PATH_DEPTH; s += 1) {
    const o = s * COMPACT_PATH_STRIDE;
    const bit = compact[o]!;
    const idx = compact[o + 1]! | (compact[o + 2]! << 8);
    const sib = lookupTable(table, idx);
    acc = bit === 0 ? hash.digest(concatBytes(acc, sib)) : hash.digest(concatBytes(sib, acc));
  }
  return eq32(acc, root);
}

export function decodeShaLdeShards(shards: Uint8Array[]): {
  nTable: number;
  values: Uint8Array;
  compact: Uint8Array;
  table: Uint8Array;
  leaves: Uint8Array[];
} {
  const blob = concatBytes(...shards.map((s) => s.subarray(0, SHA_LDE_SHARD_BYTES)));
  const nTable = (blob[0]! << 8) | blob[1]!;
  const vLen = FRI_QUERIES * SHA_LDE_VALUE_BYTES;
  const cLen = FRI_QUERIES * SHA_LDE_COMPACT;
  let o = 2;
  const values = blob.subarray(o, o + vLen);
  o += vLen;
  const compact = blob.subarray(o, o + cLen);
  o += cLen;
  const table = blob.subarray(o, o + nTable * 32);
  const leaves = Array.from({ length: FRI_QUERIES }, (_, q) =>
    values.subarray(q * SHA_LDE_VALUE_BYTES, (q + 1) * SHA_LDE_VALUE_BYTES),
  );
  return { nTable, values, compact, table, leaves };
}
