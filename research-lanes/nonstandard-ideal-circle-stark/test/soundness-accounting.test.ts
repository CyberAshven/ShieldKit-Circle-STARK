import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BLOWUP,
  FIELD_BIT_LENGTH,
  FRI_QUERIES,
  GRIND_BITS,
  SECURE_FIELD_BIT_LENGTH,
} from "../src/backends/circle/params.ts";
import { soundnessWorksheet } from "../src/backends/circle/soundness.ts";
import { DEFAULT_INTERNAL_HASH_ID } from "../src/backends/circle/internal-hash.ts";

describe("Stwo-style soundness accounting and SHA-256 default", () => {
  it("reports the same formula convention as Stwo FriConfig plus PCS pow_bits", () => {
    const w = soundnessWorksheet();
    assert.equal(FIELD_BIT_LENGTH, 31);
    assert.equal(SECURE_FIELD_BIT_LENGTH, 124);
    assert.equal(w.fieldBitsQM31, 124);
    assert.equal(w.family, "circle-fri-m31-qm31");
    assert.equal(w.field, "QM31");
    assert.equal(w.queries, FRI_QUERIES);
    assert.equal(w.grind, GRIND_BITS);
    assert.equal(Math.log2(BLOWUP), 4);
    assert.equal(w.effectiveRateLog2, 3, "effective rate 2/16 = 1/8");
    assert.equal(w.perQueryBits, 3);
    assert.equal(w.queryAndGrindBits, 36 * 3 + 20);
    assert.equal(w.stwoStyleSecurityBits, 128);
    assert.equal(w.conjecturalBits, 128);
    assert.equal(w.hashBitsSha256Classical, 128);
    assert.equal(w.hashBitsSha256QuantumCollision, 85);
    assert.equal(w.conjecturedClassicalBits, 124);
    assert.equal(w.johnsonPerQueryBits, 1.5);
    assert.equal(w.johnsonQueryAndGrindBits, 36 * 1.5 + 20);
    assert.equal(w.minBits, 124);
    assert.equal(w.sound, true);
  });

  it("uses SHA-256 as the default internal hash", () => {
    assert.equal(DEFAULT_INTERNAL_HASH_ID, "sha256");
  });
});
