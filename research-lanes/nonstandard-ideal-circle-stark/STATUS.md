# Status (nonstandard ideal Circle STARK lane)

**Constitution:** [`RULES.md`](RULES.md). **vk:** `circle-fri-m31-qm31-t64-b16-q36-g20-fri12-bc64c18b9b96e9cb9f692199d0513b7915167ca601f1621b7590a584e04f42fc`.
See [`ARGUMENT.md`](ARGUMENT.md), [`SOUNDNESS.md`](SOUNDNESS.md), [`GOAL.md`](GOAL.md), and [`WORKFLOW.md`](WORKFLOW.md).

**Current code:** ShieldKit-Circle-STARK `main` at `8f79cf71` (PR #3 merged, head `dded32e`). The pool lock now runs the note check on chain: every spend opens its note in the note-auth kernel (or one step kernel per note in a batch), recomputes the amount commitment, leaf and nullifier with `OP_SHA256`, checks the leaf against the pool root, clears the spent leaf, requires a Schnorr signature from the note owner over the whole transaction, and ties deposit/withdraw amounts to the change in pool value. The owner secret never appears on chain; the note amount, rho and owner public key are public in the note-auth kernel unlocking. Round-function next-row gates (`assertHashTraceConstraints`) remain JS-side.

**Chipnet landings (2026-12-22, merged code FRI_VERSION 12; predate 2026-12-25 Script audit hardening):**
- Envelope A: `dacdfc60…` / **95,098 B**, standard Electrum relay, height 385918.
- Envelope B: `816eeffc37aa9c7c990bf5c992d15c7c87d3dda87059366f4b9dc0b1a607e26b` / **131,901 B**, Knuth 1.11.0 JSON-RPC, height 385941 (unlocking 9,378 B).
- Envelope C: 19 standard transactions, total **1,298,277 B**, heights 385943–385952; pay hop `b3426721ffda8e59590cc7a77df276e9809ea76a0e9648cb4a6f53394e2fcb19` / 82,647 B.

**Post-hardening local VM measurements (2026-12-25, not yet re-broadcast):**
- FRI v12 Envelope A (`padTarget = 7,550`, 10 random trials): **97,970–99,356 B** (withdraw `compileCovenantSuccessor` max **99,256 B**), fold max op-cost **6,024,207** (max density **0.9917**), 0 failures.
- FRI v12 Envelope B: **139,409 B**, max unlocking **9,378 B**, max op-cost **6,021,023** (max density **0.8851**), 0 failures.
- FRI v12 Envelope C: single 19 hops total **1,288,215 B** (max tape **73,445 B**, pay **78,993 B**); batch-3 19 hops total **1,273,470 B** (max tape **66,263 B**, pay **80,828 B**).
- Silent-spend `SLNT0001`: **854,788 B**, max unlocking **9,798 B**, total op-cost **403,284,152** (max density **0.9583**).

Soundness parameter estimate (FRI v12): about **124 bits conjectured** (`36 * 3 + 20 = 128`, capped by QM31), about **74 bits under the Johnson bound** (`36 * 1.5 + 20 = 74`, before commit-phase terms). Full silent-spend verifier and soundness estimate: [`SILENT-SPEND.md`](SILENT-SPEND.md).

## Three resume questions (honest)

| Ask | Shipped bar |
| --- | --- |
| On-chain Circle STARK verifier? | **Yes**, 2026 VM: Merkle (`OP_SHA256`) + foldPair + `C=Q·Z` + exact booleanity quotient, plus the on-chain note-auth opening/owner/nullifier check. Honest successor accepts; false statement / digest-only / cooked tables reject. Not a pairing SNARK. |
| Statistical ZK openings? | **On-chain R, not a Lean HVZK theorem.** Prove/verify and the slot lock use `R_on(i) + Z(i)·R_off(i)` (SHA-256 coefficients, Z FS-bound, off-domain mask). Openings are masked; the note-auth kernel still opens the spent note's amount, rho and owner public key, so a note walked on chain has anonymity set 1. Not a Lean HVZK theorem. |
| Confidential TX + aggregated pool? | **Notes + one set + unlinked fee + paying UTXO, with honest limits.** Withdraw is a distinct payout output; `feeUtxo−change` is not the withdraw. Pool sats = `STATE_BASE` dust + outstanding reserve (public TVL); PAA1 reserve bytes stay zero. Public net/reserve in `encodeStatement` are hiding tagged hashes. The chain reveals the note opening on spend (amount/rho/owner public key) and the pool input carries the leaf/nullifier hash cells, while the owner secret stays off chain. Not Maxwell / not Orchard; Pedersen is comparison-only. |

## Script limits and scope

- Consensus bounds: transaction ≤ **1 MB**; every unlocking and redeem ≤ **10 KB**. Standard relay envelope ≤ **100 KB**. Chipnet only, never mainnet.
- CashVM uses **`OP_SHA256`** for the internal hash. **Poseidon2-M31 is a prover-side InternalHash table entry** (Grain t=16 RF=8 RP=14), not a lock opcode. Monolith is not shipped.
- SHA-256 round-gate constraints (`assertHashTraceConstraints`) are JS-side; the note opening itself is checked on chain with `OP_SHA256`.
- The on-chain Script is the authority; JS `verifyFri` is a lab oracle.
- The proof is carried in the unlocking, not a fixed baked proof. Not independently audited.
