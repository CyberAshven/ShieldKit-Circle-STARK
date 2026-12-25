# Argument = vk (nonstandard QM31 family)

```
vk = circle-fri-m31-qm31-t64-b16-q36-g20-fri12-bc64c18b9b96e9cb9f692199d0513b7915167ca601f1621b7590a584e04f42fc
rulesSha256 = bc64c18b9b96e9cb9f692199d0513b7915167ca601f1621b7590a584e04f42fc
```

ethSTARK (ePrint 2021/582) query conjecture is named, speculative, not Stwo-128. JS-only `checkBatchSpends` extra notes are unfinished (RULES §3). SHA round-gates (`assertHashTraceConstraints`) are not miner-run.

FRI_VERSION 12 repairs the soundness gap in the earlier fold. Fold pair is now standard FRI on the shifted circle Laurent code `P(z)=z^63 f(z)` with `z^{-1}=x-iy` in CM31: layer 0 folds `(fP,f(-P))` as `even + λ·odd` with the Laurent shift, layers 1..6 use compile-time shift parity flags (`1` for layers 1..5, `0` for layer 6), `nextPairCheckAsm` checks the exact `idx`-selected half, fused R in Envelope B checks `(q - R) * Z == nTable`, and the final layer is constrained constant on both JS and the on-chain fold kernel (`finalConstancyAsm`). The witness mask is a polynomial in the circle x-coordinate with degree 30 outside (`OPEN_MASK_OFF_DEGREE=30`, 156-byte blob), and booleanity uses exact polynomial division `Q=(C_e/Z)(x)+y(C_o/Z)(x)`. Fold QM31 even/odd and CM31 arithmetic are lazy-reduced inside the kernel with canonical fold outputs; the six-query fold kernels are density-padded after the body push so FIRST_PUSH_BODY stays the body, and the kernel OP_SWAPs the dummy to the bottom. The 2026-12-22 Chipnet land of B (txid `816eeffc…`, 131,901 B, height 385941) and earlier `42526d1e…` (133,481 B, height 385751) predate the 2026-12-25 Script audit hardening.

**Starting artifact:** [`survey/artifacts/qm31-fri10/`](survey/artifacts/qm31-fri10/) ([`START.md`](START.md)). Chipnet `60d186de…` / 99043 B. FRI10, QM31 124-bit. Packed hex pins sibling RULES `de1f4dcf…`; live compiles pin this RULES. Not the named end (§6 / §7 open).

This family: **B = M31** (circle, Merkle, qTable, layer-0 pairs, inverses, AIR cells). **F_fri = QM31** (7 λ, post-fold layers 1–6, final). **H = SHA-256**. qTable / layer-0 are 4-byte. In FRI v12, live note-auth unlocking reveals the spent note's amount, rho and owner public key (anonymity set 1); only the owner secret stays off chain. Silent spends live in [`SILENT-SPEND.md`](SILENT-SPEND.md). Occupancy FRI mixes amountCommit booleanity Q (FRI_N LDE). Leftover `(q−R)·Z` equals packed booleanity C, not occupancy-zero. Three post-fold kernels EQUALVERIFY that C against `Σ α^c T(T−1)` at the 36 occupancy queries (12 per input; α from `hashBitRoot`); note that `booleanity-kernel.ts` does not Merkle-bind those T shards to `hashBitRoot` inside the booleanity kernel itself. Miner EQUALVERIFYs 32 bit-AIR path-walks of `A[0:4]‖L[0:4]‖N[0:4]‖T` (T from fold shards) against leftover `hashBitRoot`; grind carries the full sibling paths; leftover stays pair-bind. Note-auth walks membership and nullifier. Round-gates stay JS `assertHashTraceConstraints`. Thirty-six extra 576-column hash-AIR inputs remain a measured option.

See [SOUNDNESS.md](SOUNDNESS.md) for the parameter accounting and SHA-256 statement. Summary: effective rate 1/8, `36 * 3 + 20 = 128` query/grind bits, QM31 cap 124 (conjectured classical total, not conservative); Johnson bound `36 * 1.5 + 20 = 74` bits before commit-phase terms.

## Soundness worksheet

| knob | value | status |
|---|---|---|
| Field | QM31 \(\log_2 p^4 \approx 124\) | written |
| Query conjecture | \(36 \times 3 + 20 = 128\) at rate \(2/B\) | **speculative**, named; not Stwo-128 |
| SZ | TRACE 64 over QM31 | not tens of bits |
| Hash-RO | SHA-256 | |
| min | \(\min(128, 124, \ldots) \approx 124 \ge 100\) | floor |

n=32/q=8 is refused. d5 is not the fold alphabet.

## Starknet / StarkWare (worksheet, not a theorem)

| knob | this lab | public Stwo / Starknet |
|---|---|---|
| Field | QM31 ~124 | QM31 ~124 (Stwo) |
| Domain | circle \(x^2+y^2=1\) | circle (Stwo); Starknet historically PrimeField STARKs |
| Query bits | \(36\times 3+20=128\) at rate \(2/B\), ethSTARK toy | Stwo uses its own query/pow accounting, not this worksheet |
| On-chain verifier | BCH 2026 VM, chunked kernels, ≤10 KB unlocking | Cairo / Starknet OS |
| min | \(\min(128,124)\approx 124\ge 100\) | published Stwo 96/128 targets are a different proof system |

This is not Stwo-as-theorem and not a Starknet proof size claim. Floor is 100. Target is 128 query-conjecture bits.

## Sibling squeeze (evidence, different family)

`a598b1f` plus the depth-6 SHA-LDE revert in `research-lanes/ideal-bch-shielded-pool-stark`. 36 occupancy-query compact-merkle walks in fold leftover (bundle 16, depth 6, randomizer deg 600). Bundle 32 made value-SPLITS worse. 36-input SHA AIR extra **94788 B**; occupancy+AIR ≈ **194 kB** (100 KB miss, 1 MB fit). RULES §7 still open there too.

## Parent freeze (evidence, different family)

`survey/artifacts/argument-freeze/`, vk `circle-fri-m31-t64-b16-q36-g20-fri9`, Chipnet `58b7df7f…` 91598 B. M31 challenges. Not this product.

## Checks the miner must run

Numbered lock checks of the occupancy 18-input fused fold+R skeleton plus QM31 λ mix and QM31 post-fold pairs. Merkle leftover-binds layers 0–6; fold `EQUALVERIFY`s its pair shard against that leftover. Note-auth walks leaf/createdLeaf, chains nf, `OP_SHA256`-binds publics plus amountCommit, rebuilds `A[0:4]‖L[0:4]‖N[0:4]‖T` from unlocking publics and fold shards, and path-walks those leaves against leftover `hashBitRoot` — same loop as `verifyFri`. It does not push rho/owner/amount8. `verifyFri` is a lab oracle. Mixed leaf/nf/amount-auth, mixed SHA-LDE prefixes, and mutated λ or post-fold pair: JS-fail and VM-reject (P0). Occupancy-valid `swapShaBitAndRegrind` proofs re-open queries via `proveFromTLde` and re-open shaBit paths/shards; JS `verifyFri` of the encode/decode object fails `sha-bit walk`; fold kernels accept; note-auth rejects. 576-column SHA round-gates are not yet miner-run.

Stwo KATs: CM31 `(1+2i)(4+5i)=(p−6)+13i`; QM31 `(1,2,3,4)*(4,5,6,7)=(p−71,93,p−16,50)`; inverses.

No dummy pad / leftover-fill / packTo / KERNEL_UNLOCK_PAD. TRACE 64, q 36, grind 20, blowup 16. Tx ≤ 1_000_000 B. Unlocking/redeem ≤ 10_000 B.
