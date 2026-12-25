# Soundness accounting (Stwo-compatible worksheet)

This lane uses the same QM31 SecureField and the same parameter-accounting shape as Stwo/Starknet `FriConfig::security_bits()` with `PcsConfig::pow_bits`:

```
security = pow_bits + log_blowup_factor * n_queries
```

Here the committed FRI polynomial has quotient degree `2T` over a `16T` LDE (blowup 16, effective rate `1/8`), so the effective `log_blowup_factor` is `3` (not the physical LDE exponent `4`). Using 4 would overstate the query term.

| Quantity | Value |
|---|---:|
| Base circle field | M31, 31 bits |
| Challenge and post-fold field | QM31, about 124 bits |
| Internal hash | SHA-256 via `OP_SHA256` |
| Trace length | 64 |
| Blowup | 16 (log2 = 4) |
| Effective rate | 1/8 (2/16), log2(1/rate) = 3 |
| FRI queries (unique first-fold orbits) | 36 |
| PoW grind | 20 bits |
| Query + grind bits (Stwo/ethSTARK conjecture) | `36 * 3 + 20 = 128` |
| QM31 field cap | 124 |
| SHA-256 collision (classical) | 128 |
| Conjectured classical total | `min(128, 124, 128) = 124` (conjectured, not conservative) |
| Johnson bound (1.5 bits/query, before commit-phase terms) | `36 * 1.5 + 20 = 74` (below 100) |
| Generic quantum SHA-256 collision search | about 85 (outside this classical worksheet) |

An earlier version of this document called 124 bits conservative. That was wrong: 124 bits is the conjectured figure under the Stwo/ethSTARK query formula, while the Johnson bound gives about 74 bits before commit-phase terms.

The old `n=32, q=8` configuration is refused. Parameters are unchanged from the FRI v12 repair: no query, grind, trace, blowup, or field reduction was used to reduce bytes. The single-tx size reduction came from fused folds, shared scalar multiplication, lazy field reduction, smaller CM31/QM31 kernels, removing unused work in the fused R slot, and density padding.

Code: `soundnessWorksheet()` in `src/backends/circle/soundness.ts` (a parameter calculator, not a verifier audit); test: `test/soundness-accounting.test.ts`. The default internal hash is SHA-256; Poseidon2-M31 remains optional prover-side only.

Audit hardening (2026-12-25): the FRI v12 fold kernel now hardcodes the shift parity flag (`1` for layers 1..5, `0` for layer 6), checks the exact `idx`-selected half in `nextPairCheckAsm` (matching `verifyFri`), restores `(q - R) * Z == nTable` inside Envelope B's fused R slot (`slotRCqzBodyBlobAsm`), and adds negative VM tests for `finalConstancyAsm`, shift parity, fused R, and swapped next-pair halves. Remaining limits in FRI v12: `booleanity-kernel.ts` T shards are not Merkle-bound to `hashBitRoot` inside the booleanity kernel, SHA-256 round-gate constraints (`assertHashTraceConstraints`) stay JS-side, spends reveal amount/rho/owner pubkey (anonymity set 1), and Script remains the authority (JS `verifyFri` is a lab oracle). Full in-Script SHA-256 AIR and silent spends live in [`SILENT-SPEND.md`](SILENT-SPEND.md).
