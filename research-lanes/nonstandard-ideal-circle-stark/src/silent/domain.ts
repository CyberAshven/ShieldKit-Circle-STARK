/**
 * Circle domains for the silent-spend STARK.
 *
 * p + 1 = 2^31. G = 2 + 1268011823 i has order 2^31, g_n = G^(2^31/n).
 * Trace T = 2^12: h_r = g_{2T}^(2r+1), so h_r^T = -1.
 * LDE N = 2^18:   d_i = g_{2N}^(2i+1), so d_i^N = -1.
 */
import { addPoints, CIRCLE_GEN, scalarMul, type CirclePoint } from "../backends/circle/group.ts";

export const SILENT_T = 4096;
export const SILENT_N = 262144;
export const SILENT_BLOWUP = 64;
export const SILENT_FRI_QUERIES = 27;
export const SILENT_GRIND_BITS = 20;
export const SILENT_FRI_FOLDS = 3;
export const SILENT_FRI_ARITY = 8;
export const SILENT_FRI_FINAL = 8;

export function gOfOrder(order: number): CirclePoint {
  if (!Number.isInteger(order) || order <= 0 || (order & (order - 1)) !== 0) {
    throw new Error(`gOfOrder: order must be a power of two, got ${order}`);
  }
  if (order > 2 ** 31) throw new Error("gOfOrder: order exceeds 2^31");
  return scalarMul(CIRCLE_GEN, (1n << 31n) / BigInt(order));
}

/** Points h_r = g_{2T}^(2r+1) for r = 0..T-1. */
export function traceDomain(t = SILENT_T): CirclePoint[] {
  const g2T = gOfOrder(2 * t);
  const step = addPoints(g2T, g2T); // g_T = g_{2T}^2
  const out: CirclePoint[] = [];
  let cur = g2T;
  for (let r = 0; r < t; r += 1) {
    out.push(cur);
    cur = addPoints(cur, step);
  }
  return out;
}

/** Points d_i = g_{2N}^(2i+1) for i = 0..N-1. */
export function ldeDomain(n = SILENT_N): CirclePoint[] {
  const g2N = gOfOrder(2 * n);
  const step = addPoints(g2N, g2N);
  const out: CirclePoint[] = [];
  let cur = g2N;
  for (let i = 0; i < n; i += 1) {
    out.push(cur);
    cur = addPoints(cur, step);
  }
  return out;
}

/** Row-rotation point: h_{r+1} = h_r * g_T. */
export function traceShift(): CirclePoint {
  const gT = gOfOrder(SILENT_T);
  return gT;
}
