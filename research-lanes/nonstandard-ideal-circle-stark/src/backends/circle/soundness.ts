import {
  assertSoundParams,
  BLOWUP,
  COMMITTED_LAYERS,
  CONJECTURAL_BITS,
  conjecturalBits,
  FRI_FINAL,
  FRI_N,
  FRI_QUERIES,
  GRIND_BITS,
  RATE,
  SOUNDNESS_FLOOR,
  SOUNDNESS_TARGET,
  SECURE_FIELD_BIT_LENGTH,
  TRACE_LEN,
  VK_ID,
  RULES_SHA256,
} from "./params.ts";

export type SoundnessWorksheet = {
  family: "circle-fri-m31-qm31";
  field: "QM31";
  baseField: "M31";
  domain: "circle x^2+y^2=1";
  traceLen: number;
  blowup: number;
  friN: number;
  queries: number;
  grind: number;
  finalLayer: number;
  committedLayers: number;
  rate: "1/B" | "2/B";
  conjecturalBits: number;
  floor: number;
  target: number;
  sound: boolean;
  vkId: string;
  rulesSha256: string;
  fieldBits: number;
  queryConjectureBits: number;
  minBits: number;
  /** Stwo/Starknet-style accounting: log2(1 / effective rate). */
  effectiveRateLog2: number;
  perQueryBits: number;
  queryAndGrindBits: number;
  fieldBitsQM31: number;
  hashBitsSha256Classical: number;
  hashBitsSha256QuantumCollision: number;
  stwoStyleSecurityBits: number;
  conjecturedClassicalBits: number;
  johnsonPerQueryBits: number;
  johnsonQueryAndGrindBits: number;
  note: string;
};

export function soundnessWorksheet(): SoundnessWorksheet {
  assertSoundParams();
  const bits = conjecturalBits({
    queries: FRI_QUERIES,
    blowup: BLOWUP,
    grind: GRIND_BITS,
    rate: RATE,
  });
  const queryBits = bits;
  const fieldBits = SECURE_FIELD_BIT_LENGTH;
  const minBits = Math.min(queryBits, fieldBits);
  const effectiveRateLog2 = Math.log2(BLOWUP) - 1;
  const perQueryBits = effectiveRateLog2;
  const queryAndGrindBits = perQueryBits * FRI_QUERIES + GRIND_BITS;
  const johnsonPerQueryBits = effectiveRateLog2 / 2;
  const johnsonQueryAndGrindBits = johnsonPerQueryBits * FRI_QUERIES + GRIND_BITS;
  const hashBitsSha256Classical = 128;
  const hashBitsSha256QuantumCollision = 85;
  const stwoStyleSecurityBits = queryAndGrindBits;
  const conjecturedClassicalBits = Math.min(queryAndGrindBits, fieldBits, hashBitsSha256Classical);
  return {
    family: "circle-fri-m31-qm31",
    field: "QM31",
    baseField: "M31",
    domain: "circle x^2+y^2=1",
    traceLen: TRACE_LEN,
    blowup: BLOWUP,
    friN: FRI_N,
    queries: FRI_QUERIES,
    grind: GRIND_BITS,
    finalLayer: FRI_FINAL,
    committedLayers: COMMITTED_LAYERS,
    rate: RATE,
    conjecturalBits: queryBits,
    floor: SOUNDNESS_FLOOR,
    target: SOUNDNESS_TARGET,
    sound: minBits >= SOUNDNESS_FLOOR,
    vkId: VK_ID,
    rulesSha256: RULES_SHA256,
    fieldBits,
    queryConjectureBits: queryBits,
    minBits,
    effectiveRateLog2,
    perQueryBits,
    queryAndGrindBits,
    fieldBitsQM31: fieldBits,
    hashBitsSha256Classical,
    hashBitsSha256QuantumCollision,
    stwoStyleSecurityBits,
    conjecturedClassicalBits,
    johnsonPerQueryBits,
    johnsonQueryAndGrindBits,
    note:
      "Parameter calculator only, not a verifier audit or formal proof. " +
      "Query worksheet 36×3+20=128 at effective rate 2/16=1/8 is ethSTARK-style conjectured (speculative, not Stwo-128; capped at ~124 by QM31 and 128 by classical SHA-256 collision; NOT conservative). " +
      "Under the Johnson bound (1.5 bits/query before commit-phase terms), 36×1.5+20=74 bits (< 100). " +
      "FRI_VERSION 12 folds P(z)=z^63 f(z) with hardcoded shift parity, exact next-pair half checks, fused (q-R)*Z==nTable, and a constant final layer (JS and on-chain). " +
      "Generic quantum SHA-256 collision search is about 85 bits and is outside this classical worksheet. " +
      "SHA-256 round-gate constraints stay JS-side in FRI v12; full in-Script SHA-256 AIR is in SILENT-SPEND.md.",
  };
}

export { CONJECTURAL_BITS, assertSoundParams };
