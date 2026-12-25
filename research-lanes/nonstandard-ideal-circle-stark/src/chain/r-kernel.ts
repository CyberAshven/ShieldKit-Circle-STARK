/**
 * On-chain R_on(i) + Z(i)·R_off(i). Slot kernels check (qTable−R)·Z against
 * packed booleanity C (amountCommit bit-AIR mixed into occupancy). Occupancy-only
 * leftover is N=0; honest mixed leftover is T(T−1) batched.
 */
import { cashAssemblyToBin } from "@bitauth/libauth";
import {
  FRI_OPEN_MASK_TAG,
  OPEN_MASK_DEGREE,
  OPEN_MASK_OFF_DEGREE,
  VIEWING_TAG,
} from "../backends/circle/witness-mask.ts";
import { M31_ADD, M31_MUL, M31_SUB } from "./m31-asm.ts";
import {
  AIR_OFF_IDX,
  AIR_OFF_NTABLE,
  AIR_OFF_OPEN_MASK,
  AIR_OFF_QTABLE,
  BE16_UNSIGNED,
  G1024,
  SCALAR_MUL_FAST,
  VANISH_XS,
  fsIndexSlotAsm,
  packedMagicAsm,
  vanishingUnrolledAsm,
} from "./air-cqz.ts";

/** Input 0 first push is packed+pairs (always PUSHDATA2). */

function hexPush(data: Uint8Array): string {
  return `<0x${Buffer.from(data).toString("hex")}>`;
}

function pushFelt(n: bigint): string {
  return `<${n.toString()}>`;
}

function defineFn(asm: string, index: number, name: string): string {
  const body = cashAssemblyToBin(asm);
  if (typeof body === "string") throw new Error(`${name}: ${body}`);
  return `${hexPush(body)}\n<${index}>\nOP_DEFINE`;
}

/** SHA256 blob → M31 felt (first 4 bytes, high bit cleared). */
export const FELT_FROM_SHA256 = `
OP_SHA256
<4> OP_SPLIT OP_DROP
<3> OP_SPLIT
<0x7f> OP_AND
OP_CAT
OP_BIN2NUM
<2147483647> OP_MOD
`;

/**
 * Horner eval of the PRF mask poly. Stack: prefix x → R.
 * Unrolled PRF of (stream,k) SHA-256 coeffs — same as JS `openingMaskCoeffs`.
 */
export function evalMaskPolyUnrolledAsm(stream: 0 | 1, degree: number): string {
  const lines: string[] = [`<0>`, `<1>`];
  for (let k = 0; k <= degree; k += 1) {
    lines.push(
      `OP_3 OP_PICK`,
      hexPush(Uint8Array.of(stream, k)),
      `OP_CAT`,
      FELT_FROM_SHA256,
      `OP_OVER`,
      M31_MUL,
      `OP_ROT`,
      M31_ADD,
      `OP_SWAP`,
    );
    if (k < degree) lines.push(`OP_2 OP_PICK`, M31_MUL);
  }
  lines.push(`OP_DROP`, `OP_NIP`, `OP_NIP`);
  return lines.join("\n");
}

/**
 * Same poly as `evalMaskPolyUnrolledAsm`, one Horner step in a loop.
 */
export function evalMaskPolyAsm(stream: 0 | 1, degree: number): string {
  const sk = hexPush(Uint8Array.of(stream));
  return `
<0>
<1>
<0>
OP_TOALTSTACK
OP_BEGIN
  OP_FROMALTSTACK
  OP_DUP
  <${degree}>
  OP_GREATERTHAN
  OP_IF
    OP_DROP
    OP_1
  OP_ELSE
    OP_DUP
    OP_TOALTSTACK
    OP_DROP
    OP_3 OP_PICK
    ${sk}
    OP_CAT
    OP_FROMALTSTACK
    OP_DUP
    OP_TOALTSTACK
    <1>
    OP_NUM2BIN
    OP_CAT
    ${FELT_FROM_SHA256}
    OP_OVER
    ${M31_MUL}
    OP_ROT
    ${M31_ADD}
    OP_SWAP
    OP_FROMALTSTACK
    OP_DUP
    <${degree}>
    OP_NUMEQUAL
    OP_IF
      OP_1ADD
      OP_TOALTSTACK
    OP_ELSE
      OP_1ADD
      OP_TOALTSTACK
      OP_2 OP_PICK
      ${M31_MUL}
    OP_ENDIF
    OP_0
  OP_ENDIF
OP_UNTIL
OP_DROP
OP_NIP
OP_NIP
`;
}

/**
 * Peel `n` 4-byte M31 encodings from a SHA-256 digest (high bit of each word cleared).
 * Stack: prefix acc hash → prefix acc' rest.
 */
function peelFeltsFromHashAsm(n: number): string {
  const peel = `
<4> OP_SPLIT
OP_SWAP
<3> OP_SPLIT
<0x7f> OP_AND
OP_CAT
OP_ROT
OP_SWAP
OP_CAT
OP_SWAP
`;
  return Array.from({ length: n }, () => peel).join("\n");
}

/**
 * SHA-256 mask coeffs once, squeezed: one digest → 8 felts.
 * On-stream: 1 block (8). Off-stream: 4 blocks, keep 31 (deg 30).
 * Stack: prefix → 156-byte blob.
 */
export function maskCoeffBlobAsm(): string {
  const block = (stream: 0 | 1, b: number, nFelts: number): string => `
OP_OVER
${hexPush(Uint8Array.of(stream, b))}
OP_CAT
OP_SHA256
${peelFeltsFromHashAsm(nFelts)}
OP_DROP
`;
  return `
OP_0
${block(0, 0, 8)}
${block(1, 0, 8)}
${block(1, 1, 8)}
${block(1, 2, 8)}
${block(1, 3, 7)}
OP_NIP
`;
}

/** Stack: packed → packed blob. */
export function maskCoeffBlobFromPackedAsm(): string {
  return `
OP_DUP
<${AIR_OFF_OPEN_MASK}> OP_SPLIT OP_NIP
<32> OP_SPLIT OP_DROP
${hexPush(VIEWING_TAG)} OP_SWAP OP_CAT
${hexPush(FRI_OPEN_MASK_TAG)} OP_CAT
${maskCoeffBlobAsm()}
`;
}

/**
 * Horner over a coeff blob that is already the stream (no 32-byte slice).
 * Stack: blob x → R (consumes blob and x). Unrolled: x, acc, pow, rest.
 * No altstack (loop k lived there and stole x from OP_3 PICK).
 * Reduces pow every 4 steps and acc once at the end (all inputs non-negative M31).
 */
export function evalMaskPolyWholeBlobAsm(degree: number): string {
  const step = (k: number): string => `
<4>
OP_SPLIT
OP_SWAP
OP_BIN2NUM
OP_2 OP_PICK
OP_MUL
OP_3 OP_ROLL
OP_ADD
OP_SWAP
OP_ROT
OP_SWAP
${k < degree
    ? `
OP_SWAP
OP_3 OP_PICK
OP_MUL
${(k + 1) % 4 === 0 ? `<2147483647> OP_MOD\n` : ""}OP_SWAP
`
    : ""}
`;
  return `
<0>
<1>
OP_3 OP_ROLL
${Array.from({ length: degree + 1 }, (_, k) => step(k)).join("\n")}
OP_DROP
OP_DROP
<2147483647> OP_MOD
OP_NIP
`;
}

/**
 * Same power-sum as `evalMaskPolyAsm`, coeffs from a 4-byte-felt blob.
 * Stack: blob x → R (consumes blob and x).
 * Each Horner step peels 4 bytes from the remainder (no PICK of the 32/144-byte blob).
 */
export function evalMaskPolyFromBlobAsm(offset: number, degree: number): string {
  const slice = offset === 0
    ? `
OP_SWAP
<32>
OP_SPLIT
OP_DROP
OP_SWAP
`
    : `
OP_SWAP
<${offset}>
OP_SPLIT
OP_NIP
OP_SWAP
`;
  return `
${slice}
${evalMaskPolyWholeBlobAsm(degree)}
`;
}

/**
 * On-stream mask only (fused R slot has N=0 so Z=0): R = R_on(i).
 * Stack: blob i Z → R (consumes blob and Z).
 */
export function openingMaskOnAtBlobAsm(smulDef = 2): string {
  return `
OP_DROP
${pushFelt(G1024.x)}
${pushFelt(G1024.y)}
<${smulDef}> OP_INVOKE
OP_DROP
OP_SWAP
<32> OP_SPLIT
OP_DROP
OP_SWAP
${evalMaskPolyWholeBlobAsm(OPEN_MASK_DEGREE)}
`;
}

/**
 * Stack: blob i Z → R (consumes blob).
 * R = R_on(i) + Z · R_off(i), x = i+1.
 * Split on/off once. Horner must see exactly (blob, x) — one extra item
 * under the loop makes OP_3 PICK steal x.
 */
export function openingMaskAtBlobAsm(smulDef = 2): string {
  return `
OP_TOALTSTACK
${pushFelt(G1024.x)}
${pushFelt(G1024.y)}
<${smulDef}> OP_INVOKE
OP_DROP
OP_SWAP
<32> OP_SPLIT
OP_TOALTSTACK
OP_SWAP
OP_DUP
OP_TOALTSTACK
${evalMaskPolyWholeBlobAsm(OPEN_MASK_DEGREE)}
OP_FROMALTSTACK
OP_FROMALTSTACK
OP_SWAP
OP_ROT
OP_TOALTSTACK
${evalMaskPolyWholeBlobAsm(OPEN_MASK_OFF_DEGREE)}
OP_FROMALTSTACK
OP_FROMALTSTACK
OP_ROT
${M31_MUL}
${M31_ADD}
`;
}

/**
 * Stack: packed i Z → packed R.
 * R = R_on(i) + Z · R_off(i), x = i+1.
 */
export function openingMaskAtPackedAsm(smulDef = 2): string {
  return `
OP_TOALTSTACK
OP_SWAP
OP_DUP
<${AIR_OFF_OPEN_MASK}> OP_SPLIT OP_NIP
<32> OP_SPLIT OP_DROP
${hexPush(VIEWING_TAG)} OP_SWAP OP_CAT
${hexPush(FRI_OPEN_MASK_TAG)} OP_CAT
${maskCoeffBlobAsm()}
OP_ROT
${pushFelt(G1024.x)}
${pushFelt(G1024.y)}
<${smulDef}> OP_INVOKE
OP_DROP
OP_2DUP
${evalMaskPolyFromBlobAsm(0, OPEN_MASK_DEGREE)}
OP_TOALTSTACK
${evalMaskPolyFromBlobAsm((OPEN_MASK_DEGREE + 1) * 4, OPEN_MASK_OFF_DEGREE)}
OP_FROMALTSTACK
OP_FROMALTSTACK
OP_ROT
${M31_MUL}
${M31_ADD}
`;
}

/**
 * Requires OP_DEFINE smulDef=fast, vanishDef=vanish.
 * Stack: packed i → packed i N Z
 * N = packed nTable[slot] = (q−R)·Z = booleanity C at the occupancy query.
 */
export function nAndZFromPackedIAsm(smulDef = 2, vanishDef = 3, slot = 0): string {
  const nOff = AIR_OFF_NTABLE + slot * 4;
  return `
OP_DUP
${pushFelt(G1024.x)}
${pushFelt(G1024.y)}
<${smulDef}> OP_INVOKE
OP_OVER
<${vanishDef}> OP_INVOKE
OP_TOALTSTACK
OP_2DROP
OP_OVER
<${nOff}> OP_SPLIT OP_NIP
<4> OP_SPLIT OP_DROP
OP_BIN2NUM
OP_FROMALTSTACK
`;
}

function slotDefines(): string {
  return `
${defineFn(SCALAR_MUL_FAST, 2, "fast")}
${defineFn(vanishingUnrolledAsm(VANISH_XS), 3, "vanish")}
`;
}

/**
 * One FS slot: (qTable[slot] − R(i)) · Z([i]G) equals packed nTable[slot]
 * (booleanity C at the occupancy query). The Bind-T kernel recomputes the
 * packed FS index table from the seed; slot kernels read the bound table.
 */
export function slotRCqzBodyAsm(slot = 0, smulDef = 2, vanishDef = 3): string {
  const qOff = AIR_OFF_QTABLE + slot * 4;
  return `
${fsIndexSlotAsm(slot)}
${nAndZFromPackedIAsm(smulDef, vanishDef, slot)}
OP_DUP
OP_TOALTSTACK
OP_SWAP
OP_TOALTSTACK
${openingMaskAtPackedAsm(smulDef)}
OP_FROMALTSTACK
OP_FROMALTSTACK
OP_3 OP_PICK
<${qOff}> OP_SPLIT OP_NIP
<4> OP_SPLIT OP_DROP
OP_BIN2NUM
OP_3 OP_PICK
${M31_SUB}
OP_1 OP_PICK
OP_0
OP_NUMEQUAL
OP_IF
  OP_DROP
  OP_1 OP_PICK
  OP_0
  OP_NUMEQUALVERIFY
  OP_2DROP
  OP_2DROP
OP_ELSE
  OP_1 OP_PICK
  ${M31_MUL}
  OP_2 OP_PICK
  OP_NUMEQUALVERIFY
  OP_2DROP
  OP_2DROP
OP_ENDIF
`;
}

/**
 * Mask blob from peeled pieces. Packed is already consumed by the fold peel.
 * Stack: commit q24 idx12 → blob q24 idx12.
 */
export function fusedRPrepAsm(): string {
  return `
OP_ROT
OP_SIZE
<32>
OP_NUMEQUALVERIFY
${hexPush(VIEWING_TAG)}
OP_SWAP
OP_CAT
${hexPush(FRI_OPEN_MASK_TAG)}
OP_CAT
${maskCoeffBlobAsm()}
OP_ROT
OP_ROT
`;
}

/** Stack: i → i N Z. N is 0; fused leftover product is vacuous. Booleanity C is the extra kernels. */
function nAndZFromIAsm(smulDef = 2, vanishDef = 3): string {
  return `
OP_DUP
${pushFelt(G1024.x)}
${pushFelt(G1024.y)}
<${smulDef}> OP_INVOKE
OP_OVER
<${vanishDef}> OP_INVOKE
OP_TOALTSTACK
OP_2DROP
<0>
OP_FROMALTSTACK
`;
}

/**
 * Fused R: blob qnBlob idx12 slot → blob qnBlob idx12.
 * qnBlob holds q[0..nFold] || nTable[0..nFold] (4 bytes LE each).
 * Enforces (q - R(i)) * Z([i]G) == nTable (and nTable == 0 when Z == 0),
 * reusing the single scalar multiplication for both Z and R = R_on + Z*R_off.
 */
export function slotRCqzBodyBlobAsm(
  smulDef = 2,
  vanishDef = 3,
  _queryIndex = 0,
  nFold = 6,
): string {
  return `
OP_DUP
OP_TOALTSTACK
<2>
OP_MUL
OP_1 OP_PICK
OP_SWAP
OP_SPLIT
OP_NIP
<2>
OP_SPLIT
OP_DROP
${BE16_UNSIGNED}
OP_FROMALTSTACK
<4>
OP_MUL
OP_DUP
OP_TOALTSTACK
OP_3 OP_PICK
OP_SWAP
OP_SPLIT
OP_NIP
<4>
OP_SPLIT
OP_DROP
OP_BIN2NUM
OP_FROMALTSTACK
<${nFold * 4}>
OP_ADD
OP_4 OP_PICK
OP_SWAP
OP_SPLIT
OP_NIP
<4>
OP_SPLIT
OP_DROP
OP_BIN2NUM
OP_TOALTSTACK
OP_TOALTSTACK
${pushFelt(G1024.x)}
${pushFelt(G1024.y)}
<${smulDef}> OP_INVOKE
OP_DROP
OP_DUP
<${vanishDef}> OP_INVOKE
OP_DUP
OP_0
OP_NUMEQUAL
OP_IF
  OP_DROP
  OP_DROP
  OP_FROMALTSTACK
  OP_DROP
  OP_FROMALTSTACK
  OP_0
  OP_NUMEQUALVERIFY
OP_ELSE
  OP_TOALTSTACK
  OP_3 OP_PICK
  <32> OP_SPLIT
  OP_TOALTSTACK
  OP_SWAP
  OP_DUP
  OP_TOALTSTACK
  ${evalMaskPolyWholeBlobAsm(OPEN_MASK_DEGREE)}
  OP_FROMALTSTACK
  OP_FROMALTSTACK
  OP_SWAP
  OP_ROT
  OP_TOALTSTACK
  ${evalMaskPolyWholeBlobAsm(OPEN_MASK_OFF_DEGREE)}
  OP_FROMALTSTACK
  OP_FROMALTSTACK
  OP_DUP
  OP_TOALTSTACK
  OP_ROT
  ${M31_MUL}
  ${M31_ADD}
  OP_FROMALTSTACK
  OP_FROMALTSTACK
  OP_ROT
  ${M31_SUB}
  ${M31_MUL}
  OP_FROMALTSTACK
  OP_NUMEQUALVERIFY
OP_ENDIF
`;
}

/**
 * Stack: packed slot → packed. Slot stays off the alt stack so mask Horner can use it.
 */
export function slotRCqzBodyStackAsm(smulDef = 2, vanishDef = 3): string {
  return `
OP_SWAP
OP_OVER
<4>
OP_MUL
<${AIR_OFF_QTABLE}>
OP_ADD
OP_ROT
OP_ROT
OP_SWAP
OP_OVER
<${AIR_OFF_IDX}>
OP_2 OP_PICK
<2>
OP_MUL
OP_ADD
OP_SPLIT
OP_NIP
<2>
OP_SPLIT
OP_DROP
${BE16_UNSIGNED}
OP_NIP
${nAndZFromPackedIAsm(smulDef, vanishDef)}
OP_DUP
OP_TOALTSTACK
OP_SWAP
OP_TOALTSTACK
${openingMaskAtPackedAsm(smulDef)}
OP_FROMALTSTACK
OP_FROMALTSTACK
OP_3 OP_PICK
OP_5 OP_PICK
OP_SPLIT
OP_NIP
<4>
OP_SPLIT
OP_DROP
OP_BIN2NUM
OP_3 OP_PICK
${M31_SUB}
OP_1 OP_PICK
OP_0
OP_NUMEQUAL
OP_IF
  OP_DROP
  OP_1 OP_PICK
  OP_0
  OP_NUMEQUALVERIFY
  OP_2DROP
  OP_2DROP
OP_ELSE
  OP_1 OP_PICK
  ${M31_MUL}
  OP_2 OP_PICK
  OP_NUMEQUALVERIFY
  OP_2DROP
  OP_2DROP
OP_ENDIF
OP_NIP
`;
}

export function slotRCqzAsm(slot = 0): string {
  return `
${slotDefines()}
${packedMagicAsm()}
${slotRCqzBodyAsm(slot)}
`;
}

function compileOrThrow(asm: string, name: string): Uint8Array {
  const bin = cashAssemblyToBin(asm);
  if (typeof bin === "string") throw new Error(`${name}: ${bin}`);
  return bin;
}

/** Isolated R at FS slot 0. Unlocking: packed. Leaves true iff R matches `expected`. */
export function compileRAtSlot0Lock(expected: bigint): Uint8Array {
  return compileOrThrow(
    `
${slotDefines()}
${packedMagicAsm()}
${fsIndexSlotAsm(0)}
OP_DUP
${pushFelt(G1024.x)}
${pushFelt(G1024.y)}
<2> OP_INVOKE
OP_OVER
<3> OP_INVOKE
OP_TOALTSTACK
OP_2DROP
OP_FROMALTSTACK
${openingMaskAtPackedAsm(2)}
OP_NIP
${pushFelt(expected)}
OP_NUMEQUAL
`,
    "r-slot0",
  );
}

/** Isolated N = C(z) at FS slot 0. Unlocking: packed. Honest C(z) = 0. */
export function compileNFromTSlot0Lock(expected: bigint): Uint8Array {
  return compileOrThrow(
    `
${slotDefines()}
${packedMagicAsm()}
${fsIndexSlotAsm(0)}
${nAndZFromPackedIAsm()}
OP_DROP
OP_NIP
OP_NIP
${pushFelt(expected)}
OP_NUMEQUAL
`,
    "n-slot0",
  );
}

export function compileSlotRCqzLock(slot = 0): Uint8Array {
  return compileOrThrow(`${slotRCqzAsm(slot)}\nOP_1`, `slot-${slot}-r-cqz`);
}
