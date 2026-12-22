/**
 * Silent-spend AIR constraints C1..C14 over the 4096 x 118 M31 trace.
 * Every residual is normalized modulo M31. Degree <= 3 in trace cells times
 * row selectors; selectors are zero on zero-knowledge random rows.
 */
import { M31, type M31El } from "../backends/circle/m31.ts";
import { readU32BE } from "../pool/bytes.ts";
import {
  COL,
  IV,
  JOBS,
  JOB_ROWS,
  K256,
  K2,
  SILENT_COLUMNS,
  SILENT_T,
  TAG_AD,
  TAG_CM,
  TAG_NF,
  silentRingLayout,
  jobBase,
  type SilentPublic,
  type SilentTrace,
} from "./sha-trace.ts";

const P = M31;
const Q16 = 65536n;
const Q28 = 1n << 28n;

function fmod(x: bigint): M31El {
  const r = x % P;
  return r < 0n ? r + P : r;
}

function assertZero(x: bigint, msg: string): void {
  if (fmod(x) !== 0n) throw new Error(`${msg}: residual ${fmod(x)}`);
}

function assertEq(a: bigint, b: bigint, msg: string): void {
  if (fmod(a - b) !== 0n) throw new Error(`${msg}: ${fmod(a)} != ${fmod(b)}`);
}

/** rows[r + offset mod T][col]. */
function at(rows: M31El[][], r: number, offset: number, col: number): M31El {
  return rows[(r + offset + SILENT_T) % SILENT_T]![col]!;
}

const W16 = Array.from({ length: 16 }, (_, j) => 1n << BigInt(j));

type BitIndexFn = (k: number) => readonly [number, number, number];

function xor3(a: M31El, b: M31El, c: M31El): M31El {
  return fmod(a + b + c - 2n * (a * b + a * c + b * c) + 4n * a * b * c);
}

function bitsXor3Limb(
  rows: M31El[][],
  r: number,
  offset: number,
  bitBase: number,
  indexFn: BitIndexFn,
  hi: boolean,
): M31El {
  let sum = 0n;
  const start = hi ? 16 : 0;
  for (let j = 0; j < 16; j += 1) {
    const k = start + j;
    const idx = indexFn(k);
    const getBit = (i: number): M31El => {
      if (i < 0 || i >= 32) return 0n;
      return at(rows, r, offset, bitBase + i);
    };
    sum = fmod(sum + W16[j]! * xor3(getBit(idx[0]), getBit(idx[1]), getBit(idx[2])));
  }
  return sum;
}

function s1Limb(rows: M31El[][], r: number, offset: number, hi: boolean): M31El {
  return bitsXor3Limb(rows, r, offset, COL.E_BITS, (k) => [(k + 6) % 32, (k + 11) % 32, (k + 25) % 32], hi);
}

function s0Limb(rows: M31El[][], r: number, offset: number, hi: boolean): M31El {
  return bitsXor3Limb(rows, r, offset, COL.A_BITS, (k) => [(k + 2) % 32, (k + 13) % 32, (k + 22) % 32], hi);
}

function sig1Limb(rows: M31El[][], r: number, offset: number, hi: boolean): M31El {
  return bitsXor3Limb(
    rows,
    r,
    offset,
    COL.W_BITS,
    (k) => [(k + 17) % 32, (k + 19) % 32, k + 10 < 32 ? k + 10 : -1],
    hi,
  );
}

function sig0Limb(rows: M31El[][], r: number, offset: number, hi: boolean): M31El {
  return bitsXor3Limb(
    rows,
    r,
    offset,
    COL.W_BITS,
    (k) => [(k + 7) % 32, (k + 18) % 32, k + 3 < 32 ? k + 3 : -1],
    hi,
  );
}

function chLimb(rows: M31El[][], r: number, hi: boolean): M31El {
  let sum = 0n;
  const start = hi ? 16 : 0;
  for (let j = 0; j < 16; j += 1) {
    const k = start + j;
    const e = at(rows, r, -1, COL.E_BITS + k);
    const f = at(rows, r, -2, COL.E_BITS + k);
    const g = at(rows, r, -3, COL.E_BITS + k);
    sum = fmod(sum + W16[j]! * fmod(e * f + g - e * g));
  }
  return sum;
}

function majLimb(rows: M31El[][], r: number, hi: boolean): M31El {
  let sum = 0n;
  const start = hi ? 16 : 0;
  for (let j = 0; j < 16; j += 1) {
    const k = start + j;
    const a = at(rows, r, -1, COL.A_BITS + k);
    const b = at(rows, r, -2, COL.A_BITS + k);
    const c = at(rows, r, -3, COL.A_BITS + k);
    sum = fmod(sum + W16[j]! * fmod(a * b + a * c + b * c - 2n * a * b * c));
  }
  return sum;
}

function carryVal(row: M31El[], base: number, width: number): M31El {
  let v = 0n;
  for (let j = 0; j < width; j += 1) v += row[base + j]! << BigInt(j);
  return v;
}

function checkBooleanityAndLimbs(rows: M31El[][]): void {
  // C1 + C2: all non-random rows (idle rows 432..511 of each superblock are random).
  for (let r = 0; r < SILENT_T; r += 1) {
    if (r % 512 >= 432) continue;
    const row = rows[r]!;
    for (let c = 0; c < 96; c += 1) {
      const v = row[c]!;
      assertZero(v * (1n - v), `C1 bit r${r} c${c}`);
    }
    for (let c = COL.CELO; c <= COL.CWHI + 1; c += 1) {
      const v = row[c]!;
      assertZero(v * (1n - v), `C1 carry r${r} c${c}`);
    }
    const limbs: [number, number, number][] = [
      [COL.A_BITS, COL.ALO, COL.AHI],
      [COL.E_BITS, COL.ELO, COL.EHI],
      [COL.W_BITS, COL.WLO, COL.WHI],
    ];
    for (const [bitBase, loCol, hiCol] of limbs) {
      let lo = 0n;
      let hi = 0n;
      for (let j = 0; j < 16; j += 1) {
        lo += row[bitBase + j]! * W16[j]!;
        hi += row[bitBase + 16 + j]! * W16[j]!;
      }
      assertEq(row[loCol]!, lo, `C2 lo r${r} col${loCol}`);
      assertEq(row[hiCol]!, hi, `C2 hi r${r} col${hiCol}`);
    }
  }
}

function checkRounds(rows: M31El[][]): void {
  for (let job = 0; job < JOBS; job += 1) {
    const base = jobBase(job);
    for (const block of [1, 2] as const) {
      const startU = block === 1 ? 4 : 72;
      const endU = block === 1 ? 67 : 135;
      for (let u = startU; u <= endU; u += 1) {
        const r = base + u;
        const t = block === 1 ? u - 4 : u - 72;
        const kterm = block === 1 ? K256[t]! : K2[t]!;
        const s1sel = block === 1 ? 1n : 0n;
        const kLo = BigInt(kterm & 0xffff);
        const kHi = BigInt((kterm >>> 16) & 0xffff);
        const row = rows[r]!;
        const alo = row[COL.ALO]!;
        const ahi = row[COL.AHI]!;
        const elo = row[COL.ELO]!;
        const ehi = row[COL.EHI]!;
        const wlo = row[COL.WLO]!;
        const whi = row[COL.WHI]!;
        const cElo = carryVal(row, COL.CELO, 3);
        const cEhi = carryVal(row, COL.CEHI, 3);
        const cAlo = carryVal(row, COL.CALO, 2);
        const cAhi = carryVal(row, COL.CAHI, 2);

        // C4: E round.
        const eLoLhs = fmod(elo + Q16 * cElo);
        const eLoRhs = fmod(
          at(rows, r, -4, COL.ALO) +
            at(rows, r, -4, COL.ELO) +
            s1Limb(rows, r, -1, false) +
            chLimb(rows, r, false) +
            kLo +
            s1sel * wlo,
        );
        assertEq(eLoLhs, eLoRhs, `C4 E lo job${job} u${u}`);
        const eHiLhs = fmod(ehi + Q16 * cEhi);
        const eHiRhs = fmod(
          at(rows, r, -4, COL.AHI) +
            at(rows, r, -4, COL.EHI) +
            s1Limb(rows, r, -1, true) +
            chLimb(rows, r, true) +
            kHi +
            s1sel * whi +
            cElo,
        );
        assertEq(eHiLhs, eHiRhs, `C4 E hi job${job} u${u}`);

        // C5: A round.
        const aLoLhs = fmod(alo + at(rows, r, -4, COL.ALO) + Q16 * (cAlo - 1n));
        const aLoRhs = fmod(elo + s0Limb(rows, r, -1, false) + majLimb(rows, r, false));
        assertEq(aLoLhs, aLoRhs, `C5 A lo job${job} u${u}`);
        const aHiLhs = fmod(ahi + at(rows, r, -4, COL.AHI) + Q16 * (cAhi - 1n));
        const aHiRhs = fmod(ehi + s0Limb(rows, r, -1, true) + majLimb(rows, r, true) + (cAlo - 1n));
        assertEq(aHiLhs, aHiRhs, `C5 A hi job${job} u${u}`);
      }
    }

    // C6: feed-forward at u=68..71 and 136..139.
    for (const u of [68, 69, 70, 71, 136, 137, 138, 139]) {
      const r = base + u;
      const row = rows[r]!;
      const cAlo0 = row[COL.CALO]!;
      const cAhi0 = row[COL.CAHI]!;
      const cElo0 = row[COL.CELO]!;
      const cEhi0 = row[COL.CEHI]!;
      assertEq(row[COL.ALO]! + Q16 * cAlo0, at(rows, r, -4, COL.ALO) + at(rows, r, -68, COL.ALO), `C6 A lo job${job} u${u}`);
      assertEq(
        row[COL.AHI]! + Q16 * cAhi0,
        at(rows, r, -4, COL.AHI) + at(rows, r, -68, COL.AHI) + cAlo0,
        `C6 A hi job${job} u${u}`,
      );
      assertEq(row[COL.ELO]! + Q16 * cElo0, at(rows, r, -4, COL.ELO) + at(rows, r, -68, COL.ELO), `C6 E lo job${job} u${u}`);
      assertEq(
        row[COL.EHI]! + Q16 * cEhi0,
        at(rows, r, -4, COL.EHI) + at(rows, r, -68, COL.EHI) + cElo0,
        `C6 E hi job${job} u${u}`,
      );
    }

    // C7: message schedule u=20..67.
    for (let u = 20; u <= 67; u += 1) {
      const r = base + u;
      const row = rows[r]!;
      const cWlo = carryVal(row, COL.CWLO, 2);
      const cWhi = carryVal(row, COL.CWHI, 2);
      const lhsLo = fmod(row[COL.WLO]! + Q16 * cWlo);
      const rhsLo = fmod(
        sig1Limb(rows, r, -2, false) +
          at(rows, r, -7, COL.WLO) +
          sig0Limb(rows, r, -15, false) +
          at(rows, r, -16, COL.WLO),
      );
      assertEq(lhsLo, rhsLo, `C7 W lo job${job} u${u}`);
      const lhsHi = fmod(row[COL.WHI]! + Q16 * cWhi);
      const rhsHi = fmod(
        sig1Limb(rows, r, -2, true) +
          at(rows, r, -7, COL.WHI) +
          sig0Limb(rows, r, -15, true) +
          at(rows, r, -16, COL.WHI) +
          cWlo,
      );
      assertEq(lhsHi, rhsHi, `C7 W hi job${job} u${u}`);
    }
  }
}

function checkFlagsAndWiring(rows: M31El[][]): void {
  for (let job = 0; job < JOBS; job += 1) {
    const base = jobBase(job);
    // C8: flags constant over u=4..19 (use -1 offsets: compare u=5..19 to u-1).
    for (let u = 5; u <= 19; u += 1) {
      const cur = rows[base + u]!;
      const prev = rows[base + u - 1]!;
      for (let col = COL.CWLO; col <= COL.CWHI + 1; col += 1) {
        assertEq(cur[col]!, prev[col]!, `C8 const job${job} u${u} col${col}`);
      }
    }
    const frow = rows[base + 4]!;
    const fFree = job === 0 || job === 21 || job === 22 || job === 23 ? 1n : 0n;
    const fAmt = job === 1 || job === 22 || job === 23 ? 1n : 0n;
    const fNf = job === 21 ? 1n : 0n;
    assertEq(frow[COL.CWLO + 1]!, fFree, `C8 fFree job${job}`);
    assertEq(frow[COL.CWHI]!, fAmt, `C8 fAmt job${job}`);
    assertEq(frow[COL.CWHI + 1]!, fNf, `C8 fNf job${job}`);

    // C9: wiring.
    for (let u = 4; u <= 11; u += 1) {
      const row = rows[base + u]!;
      const b = row[COL.CWLO]!;
      const ff = row[COL.CWLO + 1]!;
      const f = fmod(1n - ff) * fmod(1n - b);
      assertZero(f * fmod(row[COL.WLO]! - row[COL.DLO]!), `C9 lo1 job${job} u${u}`);
      assertZero(f * fmod(row[COL.WHI]! - row[COL.DHI]!), `C9 hi1 job${job} u${u}`);
    }
    for (let u = 12; u <= 19; u += 1) {
      const row = rows[base + u]!;
      const b = row[COL.CWLO]!;
      const ff = row[COL.CWLO + 1]!;
      const f = fmod(1n - ff) * b;
      assertZero(f * fmod(row[COL.WLO]! - row[COL.DLO]!), `C9 lo2 job${job} u${u}`);
      assertZero(f * fmod(row[COL.WHI]! - row[COL.DHI]!), `C9 hi2 job${job} u${u}`);
    }
    {
      const row = rows[base + 4]!;
      const b = row[COL.CWLO]!;
      const ff = row[COL.CWLO + 1]!;
      const fa = row[COL.CWHI]!;
      assertZero(fa * fmod(1n - ff) * b, `C9 amt-free-b job${job}`);
    }

    // C10: amount encoding zeros, top-bit zeros, tags.
    for (let u = 14; u <= 18; u += 1) {
      const row = rows[base + u]!;
      const fa = row[COL.CWHI]!;
      assertZero(fa * row[COL.WLO]!, `C10 zero lo job${job} u${u}`);
      assertZero(fa * row[COL.WHI]!, `C10 zero hi job${job} u${u}`);
    }
    for (const u of [14, 15]) {
      const r = base + u;
      const fa = rows[r]![COL.CWHI]!;
      for (let k = 28; k < 32; k += 1) {
        assertZero(fa * at(rows, r, -2, COL.W_BITS + k), `C10 topbit job${job} u${u} k${k}`);
      }
    }
    const tagWord =
      job === 0 ? readU32BE(TAG_AD, 0) : job === 21 ? readU32BE(TAG_NF, 0) : job === 1 || job === 22 || job === 23 ? readU32BE(TAG_CM, 0) : null;
    if (tagWord !== null) {
      const row = rows[base + 19]!;
      assertEq(row[COL.WLO]!, BigInt(tagWord & 0xffff), `C10 tag lo job${job}`);
      assertEq(row[COL.WHI]!, BigInt((tagWord >>> 16) & 0xffff), `C10 tag hi job${job}`);
    }

    // C11: J21 and J0 share the first 15 words (offset +512 mod T).
    for (let u = 4; u <= 18; u += 1) {
      const r = base + u;
      const row = rows[r]!;
      const fn = row[COL.CWHI + 1]!;
      assertZero(fn * fmod(row[COL.WLO]! - at(rows, r, 512, COL.WLO)), `C11 lo job${job} u${u}`);
      assertZero(fn * fmod(row[COL.WHI]! - at(rows, r, 512, COL.WHI)), `C11 hi job${job} u${u}`);
    }
  }
}

function checkAmountSplitAndDigests(rows: M31El[][], pub: SilentPublic): void {
  const base22 = jobBase(22);
  const word = (r: number): M31El => {
    const row = rows[r % SILENT_T]!;
    return fmod(row[COL.WLO]! + Q16 * row[COL.WHI]!);
  };
  const bcol = (r: number): M31El => rows[r % SILENT_T]![COL.CWLO]!;
  const w0 = pub.withdraw & (Q28 - 1n);
  const w1 = pub.withdraw >> 28n;
  const r12 = base22 + 12;
  const r13 = base22 + 13;
  // C12: low 28-bit limb equation.
  assertZero(
    word(r13 + 512) + Q28 * (bcol(r13) + bcol(r13 + 144)) - (word(r13) + word(r13 + 144) + w0),
    "C12 low-28",
  );
  // C12: high limb equation.
  assertZero(
    word(r12 + 512) - (word(r12) + word(r12 + 144) + w1 + bcol(r12) + bcol(r12 + 144)),
    "C12 high-28",
  );

  // C13: ring D load and hold.
  const { load, hold } = silentRingLayout();
  const srcKind = ["E", "E", "A", "A", "A", "A", "E", "E"] as const;
  const srcOff = [-1, -3, -1, -3, -5, -7, -5, -7] as const;
  for (const [r, { k }] of load) {
    const off = srcOff[k]!;
    const isE = srcKind[k] === "E";
    const loCol = isE ? COL.ELO : COL.ALO;
    const hiCol = isE ? COL.EHI : COL.AHI;
    assertEq(rows[r]![COL.DLO]!, at(rows, r, off, loCol), `C13 load lo r${r}`);
    assertEq(rows[r]![COL.DHI]!, at(rows, r, off, hiCol), `C13 load hi r${r}`);
  }
  for (const [r, prev] of hold) {
    assertEq(rows[r]![COL.DLO]!, rows[prev]![COL.DLO]!, `C13 hold lo r${r}`);
    assertEq(rows[r]![COL.DHI]!, rows[prev]![COL.DHI]!, `C13 hold hi r${r}`);
  }

  // C14: digests of J20..J23 equal R, nf, cm1, cm2.
  const digests = [pub.root, pub.nf, pub.cm1, pub.cm2];
  for (let j = 0; j < 4; j += 1) {
    const job = 20 + j;
    const base = jobBase(job);
    const bytes = digests[j]!;
    const words = Array.from({ length: 8 }, (_, i) => readU32BE(bytes, i * 4));
    for (let i = 0; i < 4; i += 1) {
      const r = base + 139 - i;
      const row = rows[r]!;
      const hw = words[i]!;
      const ew = words[i + 4]!;
      assertEq(row[COL.ALO]!, BigInt(hw & 0xffff), `C14 A lo job${job} i${i}`);
      assertEq(row[COL.AHI]!, BigInt((hw >>> 16) & 0xffff), `C14 A hi job${job} i${i}`);
      assertEq(row[COL.ELO]!, BigInt(ew & 0xffff), `C14 E lo job${job} i${i}`);
      assertEq(row[COL.EHI]!, BigInt((ew >>> 16) & 0xffff), `C14 E hi job${job} i${i}`);
    }
  }
}

/** Check C3 (IV rows). */
function checkIvRows(rows: M31El[][]): void {
  for (let job = 0; job < JOBS; job += 1) {
    const base = jobBase(job);
    for (let u = 0; u < 4; u += 1) {
      const row = rows[base + u]!;
      const aw = IV[3 - u]!;
      const ew = IV[7 - u]!;
      assertEq(row[COL.ALO]!, BigInt(aw & 0xffff), `C3 A lo job${job} u${u}`);
      assertEq(row[COL.AHI]!, BigInt((aw >>> 16) & 0xffff), `C3 A hi job${job} u${u}`);
      assertEq(row[COL.ELO]!, BigInt(ew & 0xffff), `C3 E lo job${job} u${u}`);
      assertEq(row[COL.EHI]!, BigInt((ew >>> 16) & 0xffff), `C3 E hi job${job} u${u}`);
    }
  }
}

export function checkSilentAir(trace: SilentTrace): void {
  const { rows, public: pub } = trace;
  if (rows.length !== SILENT_T) throw new Error("trace rows");
  for (const row of rows) if (row.length !== SILENT_COLUMNS) throw new Error("trace columns");
  checkBooleanityAndLimbs(rows);
  checkIvRows(rows);
  checkRounds(rows);
  checkFlagsAndWiring(rows);
  checkAmountSplitAndDigests(rows, pub);
}

export { fmod as silentFieldMod };
