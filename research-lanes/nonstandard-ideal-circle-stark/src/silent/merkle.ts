/**
 * Silent-spend commitment Merkle trees.
 * Leaf = SHA256(row bytes), node = SHA256(left||right), 32-byte caps.
 * Row byte encodings are little-endian uint32 limbs (M31 values).
 */
import { concatBytes, sha256 } from "../pool/bytes.ts";

export class SilentMerkle {
  readonly layers: Uint8Array[][];

  constructor(leafHashes: Uint8Array[]) {
    const n = leafHashes.length;
    if (n === 0 || (n & (n - 1)) !== 0) throw new Error("SilentMerkle: leaf count must be a power of two");
    for (const h of leafHashes) if (h.length !== 32) throw new Error("SilentMerkle: leaf hash width");
    const layers: Uint8Array[][] = [leafHashes];
    let cur = leafHashes;
    while (cur.length > 1) {
      const next: Uint8Array[] = new Array(cur.length / 2);
      for (let i = 0; i < cur.length; i += 2) {
        next[i / 2] = sha256(concatBytes(cur[i]!, cur[i + 1]!));
      }
      layers.push(next);
      cur = next;
    }
    this.layers = layers;
  }

  static fromRows(rows: Uint8Array[]): SilentMerkle {
    return new SilentMerkle(rows.map((r) => sha256(r)));
  }

  get depth(): number {
    return this.layers.length - 1;
  }

  get root(): Uint8Array {
    return this.layers[this.layers.length - 1]![0]!;
  }

  path(index: number): Uint8Array[] {
    if (index < 0 || index >= this.layers[0]!.length) throw new Error("SilentMerkle path index");
    const out: Uint8Array[] = [];
    let i = index;
    for (let d = 0; d < this.depth; d += 1) {
      out.push(this.layers[d]![i ^ 1]!);
      i >>= 1;
    }
    return out;
  }

  static verifyLeafHash(leafHash: Uint8Array, index: number, path: Uint8Array[], root: Uint8Array): boolean {
    if (leafHash.length !== 32 || root.length !== 32 || path.length > 32) return false;
    if (index < 0 || !Number.isInteger(index)) return false;
    let acc = leafHash;
    let i = index;
    for (const sib of path) {
      if (sib.length !== 32) return false;
      acc = sha256(i & 1 ? concatBytes(sib, acc) : concatBytes(acc, sib));
      i >>= 1;
    }
    if (i !== 0) return false;
    for (let j = 0; j < 32; j += 1) if (acc[j] !== root[j]) return false;
    return true;
  }

  static verifyRow(row: Uint8Array, index: number, path: Uint8Array[], root: Uint8Array): boolean {
    return SilentMerkle.verifyLeafHash(sha256(row), index, path, root);
  }
}

export function writeU32Le(out: Uint8Array, offset: number, value: number): void {
  if (!Number.isInteger(value) || value < 0 || value >= 2147483647) throw new Error(`writeU32Le value ${value}`);
  out[offset] = value & 0xff;
  out[offset + 1] = (value >>> 8) & 0xff;
  out[offset + 2] = (value >>> 16) & 0xff;
  out[offset + 3] = (value >>> 24) & 0xff;
}

export function readU32Le(bytes: Uint8Array, offset: number): number {
  return (
    bytes[offset]! |
    (bytes[offset + 1]! << 8) |
    (bytes[offset + 2]! << 16) |
    (bytes[offset + 3]! << 24)
  ) >>> 0;
}

/** Commit 1: 118 trace columns + 4 limbs of M = 122 uint32 LE = 488 bytes. */
export const TRACE_COMMIT_COLUMNS = 118;
export const TRACE_ROW_BYTES = (TRACE_COMMIT_COLUMNS + 4) * 4;
/** Fixed protocol tables: 55 M31 values = 220 bytes per row (fixed Merkle root). */
export const FIXED_TABLE_COLUMNS = 55;
export const FIXED_ROW_BYTES = FIXED_TABLE_COLUMNS * 4;
/** 4 quotient K elements = 16 uint32 LE = 64 bytes. */
export const QUOTIENT_ROW_BYTES = 16 * 4;

export function encodeTraceRow(
  columns: readonly ArrayLike<number>[],
  m: readonly ArrayLike<number>[],
  at: number,
  out = new Uint8Array(TRACE_ROW_BYTES),
): Uint8Array {
  if (columns.length !== TRACE_COMMIT_COLUMNS || m.length !== 4) throw new Error("encodeTraceRow widths");
  let o = 0;
  for (let c = 0; c < TRACE_COMMIT_COLUMNS; c += 1) {
    writeU32Le(out, o, columns[c]![at]!);
    o += 4;
  }
  for (let l = 0; l < 4; l += 1) {
    writeU32Le(out, o, m[l]![at]!);
    o += 4;
  }
  return out;
}

export function encodeFixedRow(columns: readonly ArrayLike<number>[], at: number, out = new Uint8Array(FIXED_ROW_BYTES)): Uint8Array {
  if (columns.length !== FIXED_TABLE_COLUMNS) throw new Error("encodeFixedRow width");
  let o = 0;
  for (let c = 0; c < FIXED_TABLE_COLUMNS; c += 1) {
    writeU32Le(out, o, columns[c]![at]!);
    o += 4;
  }
  return out;
}

export function encodeQuotientRow(qt: readonly (readonly ArrayLike<number>[])[], at: number, out = new Uint8Array(QUOTIENT_ROW_BYTES)): Uint8Array {
  if (qt.length !== 4) throw new Error("encodeQuotientRow width");
  let o = 0;
  for (let e = 0; e < 4; e += 1) {
    for (let l = 0; l < 4; l += 1) {
      writeU32Le(out, o, qt[e]![l]![at]!);
      o += 4;
    }
  }
  return out;
}
