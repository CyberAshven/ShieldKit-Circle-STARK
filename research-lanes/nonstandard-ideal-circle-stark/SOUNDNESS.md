# Soundness accounting (Stwo-compatible worksheet)

This lane uses the same QM31 SecureField and the same parameter-accounting shape as Stwo/Starknet `FriConfig::security_bits()` with `PcsConfig::pow_bits`:

```
security = pow_bits + log_blowup_factor * n_queries
```

Here the committed FRI polynomial has quotient degree `2T` over a `16T` LDE (blowup 16, effective rate `1/8`), so the effective `log_blowup_factor` is `3` (not the physical LDE exponent `4`). That is the conservative choice; using 4 would overstate the query term.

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
| Query + grind bits | `36 * 3 + 20 = 128` |
| QM31 field cap | 124 |
| SHA-256 collision (classical) | 128 |
| Conservative classical total | `min(128, 124, 128) = 124` |
| Generic quantum SHA-256 collision search | about 85 (outside this classical worksheet) |

The old `n=32, q=8` configuration is refused. Parameters are unchanged from the FRI v12 repair: no query, grind, trace, blowup, or field reduction was used to reduce bytes. The single-tx size reduction came from fused folds, shared scalar multiplication, lazy field reduction, smaller CM31/QM31 kernels, removing unused work in the fused R slot, and density padding.

Code: `soundnessWorksheet()` in `src/backends/circle/soundness.ts`; test: `test/soundness-accounting.test.ts`. The default internal hash is SHA-256; Poseidon2-M31 remains optional prover-side only.

Limits: this is the common STARK parameter worksheet, not an independent proof. FRI query soundness remains subject to the written argument and independent review. Script remains the authority; JS `verifyFri` is a lab oracle.
