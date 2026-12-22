/** Honest DEEP partial sums used as Script carrier data; kernels recompute and bind them. */
import {
  k4Add,
  k4Inv,
  k4Mul,
  k4Scale,
  k4Sub,
  K4_ZERO,
  type K4,
} from "./fastfield.ts";
import { buildClaimGroups } from "./deep.ts";
import { decodeK4, domainPointK4, FRI_LAYER_SIZES } from "./fri.ts";
import { FIXED_TABLE_COLUMNS, readU32Le } from "./merkle.ts";
import { SILENT_TRACE_COMMIT_COLUMNS } from "./deep.ts";
import type { SilentProof } from "./proof.ts";
import { buildSilentScriptData } from "./script-data.ts";
import type { SilentPublic } from "./sha-trace.ts";
import { concatBytes } from "../pool/bytes.ts";

const DEEP_SPLIT_A = 1;
const DEEP_SPLIT_B = 2;
const DEEP_SPLIT_D = 3;
const DEEP_SPLIT_E = 4;

function pack36(value: readonly number[]): Uint8Array {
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

export function computeDeepPartials(proof: SilentProof, pub: SilentPublic, seed: Uint8Array): Uint8Array[] {
  const data = buildSilentScriptData(proof, pub, seed);
  const groups = buildClaimGroups();
  const N = FRI_LAYER_SIZES[0];
  const out: Uint8Array[] = [];
  for (const qp of proof.queries) {
    const cols = new Array<number>(SILENT_TRACE_COMMIT_COLUMNS);
    for (let c = 0; c < SILENT_TRACE_COMMIT_COLUMNS; c += 1) cols[c] = readU32Le(qp.traceRow, 4 * c);
    const fixedCols = new Array<number>(FIXED_TABLE_COLUMNS);
    for (let c = 0; c < FIXED_TABLE_COLUMNS; c += 1) fixedCols[c] = readU32Le(qp.fixedRow, 4 * c);
    const mAt = [
      readU32Le(qp.traceRow, 4 * SILENT_TRACE_COMMIT_COLUMNS),
      readU32Le(qp.traceRow, 4 * (SILENT_TRACE_COMMIT_COLUMNS + 1)),
      readU32Le(qp.traceRow, 4 * (SILENT_TRACE_COMMIT_COLUMNS + 2)),
      readU32Le(qp.traceRow, 4 * (SILENT_TRACE_COMMIT_COLUMNS + 3)),
    ] as K4;
    const qtAt: K4[] = [];
    for (let e = 0; e < 4; e += 1) qtAt.push(decodeK4(qp.quotientRow, 16 * e));
    const dq = domainPointK4(N, qp.index);

    const groupTerm = (j: number): K4 => {
      const grp = groups[j]!;
      let Gj = K4_ZERO;
      const base = groups.slice(0, j).reduce((n, g) => n + g.claims.length, 0);
      for (let k = 0; k < grp.claims.length; k += 1) {
        const cl = grp.claims[k]!;
        const w = data.weights[base + k]!;
        if (cl.kind === "column") {
          const scalar =
            cl.column < SILENT_TRACE_COMMIT_COLUMNS
              ? cols[cl.column]!
              : fixedCols[cl.column - SILENT_TRACE_COMMIT_COLUMNS]!;
          Gj = k4Add(Gj, k4Scale(w, scalar));
        } else {
          Gj = k4Add(Gj, k4Mul(w, qtAt[cl.index]!));
        }
      }
      const denom = k4Sub(dq, data.zj[j]!);
      return k4Mul(data.deltaPows[j]!, k4Mul(k4Sub(Gj, data.Vj[j]!), k4Inv(denom)));
    };

    const grp0 = groups[0]!;
    let g0lo: K4 = K4_ZERO;
    for (let k = 0; k < 88; k += 1) {
      const cl = grp0.claims[k]!;
      const w = data.weights[k]!;
      if (cl.kind === "column") {
        const scalar =
          cl.column < SILENT_TRACE_COMMIT_COLUMNS
            ? cols[cl.column]!
            : fixedCols[cl.column - SILENT_TRACE_COMMIT_COLUMNS]!;
        g0lo = k4Add(g0lo, k4Scale(w, scalar));
      } else {
        g0lo = k4Add(g0lo, k4Mul(w, qtAt[cl.index]!));
      }
    }
    let fa: K4 = mAt;
    for (let j = 0; j < DEEP_SPLIT_A; j += 1) fa = k4Add(fa, groupTerm(j));
    let fb: K4 = K4_ZERO;
    for (let j = DEEP_SPLIT_A; j < DEEP_SPLIT_B; j += 1) fb = k4Add(fb, groupTerm(j));
    let fd: K4 = K4_ZERO;
    for (let j = DEEP_SPLIT_B; j < DEEP_SPLIT_D; j += 1) fd = k4Add(fd, groupTerm(j));
    let fe: K4 = K4_ZERO;
    for (let j = DEEP_SPLIT_D; j < DEEP_SPLIT_E; j += 1) fe = k4Add(fe, groupTerm(j));
    let fc: K4 = K4_ZERO;
    for (let j = DEEP_SPLIT_E; j < groups.length; j += 1) fc = k4Add(fc, groupTerm(j));
    out.push(concatBytes(pack36(g0lo), pack36(fa), pack36(fb), pack36(fd), pack36(fe), pack36(fc)));
  }
  return out;
}
