/**
 * Fixed-layout silent-spend proof wire format.
 * All K4 values are 16 bytes (4 little-endian M31 limbs), roots/paths are 32 bytes,
 * indices/nonces are u32 big-endian.
 */
import { concatBytes, readU32BE, writeU32BE } from "../pool/bytes.ts";
import { decodeK4, encodeK4, FRI_LAYER_SIZES, FRI_QUERIES, FRI_FINAL_SIZE } from "./fri.ts";
import { FIXED_ROW_BYTES, TRACE_ROW_BYTES } from "./merkle.ts";
import type { K4 } from "./fastfield.ts";
import { SILENT_CLAIM_COUNT } from "./deep.ts";
import type { SilentCosetOpening, SilentProof, SilentQueryProof } from "./proof.ts";

const MAGIC = new TextEncoder().encode("SLNT0001");
const TRACE_PATH_DEPTH = Math.log2(FRI_LAYER_SIZES[0]);
const QUOT_PATH_DEPTH = Math.log2(FRI_LAYER_SIZES[0]);
const COSET_PATH_DEPTHS = [Math.log2(FRI_LAYER_SIZES[0]) - 3, Math.log2(FRI_LAYER_SIZES[1]) - 3, Math.log2(FRI_LAYER_SIZES[2]) - 3];
const QUERY_BYTES =
  4 +
  TRACE_ROW_BYTES +
  TRACE_PATH_DEPTH * 32 +
  FIXED_ROW_BYTES +
  QUOT_PATH_DEPTH * 32 +
  64 +
  QUOT_PATH_DEPTH * 32 +
  COSET_PATH_DEPTHS.reduce((n, d) => n + 8 * 16 + d * 32, 0);
const HEADER_BYTES = 8 + 32 + 32 + 3 * 32 + 8 * 16 + 4 + SILENT_CLAIM_COUNT * 16 + 4 * 16;
export const SILENT_PROOF_BYTES = HEADER_BYTES + FRI_QUERIES * QUERY_BYTES;
void FRI_FINAL_SIZE;

function concatAll(parts: Uint8Array[]): Uint8Array {
  return concatBytes(...parts);
}

export function encodeSilentProof(p: SilentProof): Uint8Array {
  if (p.friRoots.length !== 3 || p.finalCoeffs.length !== 8 || p.claims.length !== SILENT_CLAIM_COUNT) {
    throw new Error("encodeSilentProof header widths");
  }
  if (p.qtSamples.length !== 4 || p.queries.length !== FRI_QUERIES) throw new Error("encodeSilentProof widths");
  const parts: Uint8Array[] = [
    MAGIC,
    p.traceRoot,
    p.quotientRoot,
    ...p.friRoots,
    ...p.finalCoeffs.map(encodeK4),
    writeU32BE(p.grindNonce >>> 0),
    ...p.claims.map(encodeK4),
    ...p.qtSamples.map(encodeK4),
  ];
  for (const q of p.queries) {
    if (q.traceRow.length !== TRACE_ROW_BYTES || q.fixedRow.length !== FIXED_ROW_BYTES || q.quotientRow.length !== 64) {
      throw new Error("encodeSilentProof row width");
    }
    if (q.tracePath.length !== TRACE_PATH_DEPTH || q.fixedPath.length !== QUOT_PATH_DEPTH || q.quotientPath.length !== QUOT_PATH_DEPTH) {
      throw new Error("encodeSilentProof path depth");
    }
    parts.push(
      writeU32BE(q.index >>> 0),
      q.traceRow,
      ...q.tracePath,
      q.fixedRow,
      ...q.fixedPath,
      q.quotientRow,
      ...q.quotientPath,
    );
    for (let l = 0; l < 3; l += 1) {
      const c = q.cosets[l]!;
      if (c.values.length !== 8 || c.path.length !== COSET_PATH_DEPTHS[l]) {
        throw new Error(`encodeSilentProof coset ${l}`);
      }
      parts.push(...c.values.map(encodeK4), ...c.path);
    }
  }
  const out = concatAll(parts);
  if (out.length !== SILENT_PROOF_BYTES) throw new Error(`proof bytes ${out.length} != ${SILENT_PROOF_BYTES}`);
  return out;
}

export function decodeSilentProof(bytes: Uint8Array): SilentProof {
  if (bytes.length !== SILENT_PROOF_BYTES) throw new Error(`decodeSilentProof length ${bytes.length}`);
  let o = 0;
  const take = (n: number): Uint8Array => {
    const out = bytes.slice(o, o + n);
    o += n;
    return out;
  };
  const magic = take(8);
  for (let i = 0; i < 8; i += 1) if (magic[i] !== MAGIC[i]) throw new Error("decodeSilentProof magic");
  const traceRoot = take(32);
  const quotientRoot = take(32);
  const friRoots = [take(32), take(32), take(32)];
  const finalCoeffs: K4[] = [];
  for (let i = 0; i < 8; i += 1) finalCoeffs.push(decodeK4(take(16)));
  const grindNonce = readU32BE(bytes, o);
  o += 4;
  const claims: K4[] = [];
  for (let i = 0; i < SILENT_CLAIM_COUNT; i += 1) claims.push(decodeK4(take(16)));
  const qtSamples: K4[] = [];
  for (let i = 0; i < 4; i += 1) qtSamples.push(decodeK4(take(16)));
  const queries: SilentQueryProof[] = [];
  for (let i = 0; i < FRI_QUERIES; i += 1) {
    const index = readU32BE(bytes, o);
    o += 4;
    const traceRow = take(TRACE_ROW_BYTES);
    const tracePath: Uint8Array[] = [];
    for (let d = 0; d < TRACE_PATH_DEPTH; d += 1) tracePath.push(take(32));
    const fixedRow = take(FIXED_ROW_BYTES);
    const fixedPath: Uint8Array[] = [];
    for (let d = 0; d < QUOT_PATH_DEPTH; d += 1) fixedPath.push(take(32));
    const quotientRow = take(64);
    const quotientPath: Uint8Array[] = [];
    for (let d = 0; d < QUOT_PATH_DEPTH; d += 1) quotientPath.push(take(32));
    const cosets: SilentCosetOpening[] = [];
    for (let l = 0; l < 3; l += 1) {
      const values: K4[] = [];
      for (let k = 0; k < 8; k += 1) values.push(decodeK4(take(16)));
      const path: Uint8Array[] = [];
      for (let d = 0; d < COSET_PATH_DEPTHS[l]!; d += 1) path.push(take(32));
      cosets.push({ values, path });
    }
    queries.push({
      index,
      traceRow,
      tracePath,
      fixedRow,
      fixedPath,
      quotientRow,
      quotientPath,
      cosets: [cosets[0]!, cosets[1]!, cosets[2]!],
    });
  }
  if (o !== bytes.length) throw new Error("decodeSilentProof trailing bytes");
  return {
    traceRoot,
    quotientRoot,
    friRoots,
    finalCoeffs,
    grindNonce,
    claims,
    qtSamples,
    queries,
  };
}
