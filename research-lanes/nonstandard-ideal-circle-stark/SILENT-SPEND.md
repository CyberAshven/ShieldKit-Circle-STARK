# Silent spend: Circle STARK for the whole note relation, verified in one BCH transaction

Goal (RULES.md 5, 6): a spend reveals only the nullifier, the two new leaves, the public
withdrawal amount and the state change. Amounts of notes, rho, owner secret, spent leaf and
its position never appear on chain. Everything is enforced by Script, nothing by JS.

## 1. Field and group

- p = 2^31-1. K = GF(p)[u]/(u^4 - 4u^2 + 5), basis (1,u,u^2,u^3). i := u^2 - 2 (i^2 = -1), so K = QM31
  of Stwo (u^2 = 2 + i) written in the power basis of u. |K| is about 2^124.
- Encoding of a K element: 4 little-endian uint32 limbs (16 bytes), limb j is the coefficient of u^j.
- Circle group C = {x + i*y : x^2+y^2=1} in CM31*, cyclic of order 2^31, generator G = 2 + 1268011823 i.
  g_n := G^(2^31/n). Points are handled as elements zeta of CM31*, zeta^-1 = conj(zeta).
- Trace length T = 2^12. Row r is the point h_r = g_{2T}^(2r+1). On the trace domain zeta^T = -1.
- LDE size N = 2^18 (blowup 64). Position i is d_i = g_{2N}^(2i+1).
- A real column with T values extends to f(zeta) = sum_{k=-T/2..T/2} c_k zeta^k, c_{-k} = conj(c_k),
  the usual circle-code interpolant (the zeta^{-T/2} coefficient c is split into
  (c/2)(zeta^{-T/2} - zeta^{T/2})), so values on the LDE domain are again in GF(p).

## 2. Hash relation (all hashes are plain SHA-256 of 64-byte messages, as OP_SHA256 computes)

- ad    = SHA256(sk32 || rho28 || TAG_AD)          one-time address, made by the receiver
- leaf  = SHA256(ad32 || AMT32), AMT = BE32(a >> 28) || BE32(a & (2^28-1)) || 0^20 || TAG_CM
- node  = SHA256(left || right), depth 19, append only, empty leaf = 32 zero bytes
- nf    = SHA256(sk32 || rho28 || TAG_NF)
- Spend: knows (sk, rho, a_in, path) with leaf in the tree with root R; nf as above;
  cm1 = leaf(ad1, a1), cm2 = leaf(ad2, a2); a_in = a1 + a2 + w; all amounts in [0, 2^56).
- Public: R, nf, cm1, cm2, w. Everything else is witness.
- Tags (4 bytes ASCII): TAG_AD = "SAD1", TAG_NF = "SNF1", TAG_CM = "SCM1".

## 3. Trace layout, T = 4096 = 8 superblocks of P = 512 rows

- Each superblock has 3 jobs of 144 rows at offsets 0, 144, 288, then 80 idle rows (432..511).
- One job is one SHA-256 of a 64-byte message, local row u = 0..143:
  - u 0..3: initial state (IV): A(u) = H3,H2,H1,H0 and E(u) = H7,H6,H5,H4
  - u 4..67: rounds t = 0..63 of block 1, A(u) = new a, E(u) = new e, W(u) = W_t
  - u 68..71: feed forward, A(u) = A(u-4) + A(u-68), same for E (also the initial state of block 2)
  - u 72..135: rounds of block 2. Its message is the constant padding block, so K'_t = K_t + W'_t
  - u 136..139: feed forward again: digest, A = H3,H2,H1,H0 and E = H7,H6,H5,H4
  - u 140..143: unused by A, E, W
- Jobs 0..23 in order: J0 ad, J1 leaf, J2..J20 the 19 tree levels, J21 nf, J22 cm1, J23 cm2.
- Columns (118, all in GF(p)): A bits 32, E bits 32, W bits 32, limbs Alo Ahi Elo Ehi Wlo Whi,
  carries cElo[3] cEhi[3] cAlo[2] cAhi[2] cWlo[2] cWhi[2], ring Dlo Dhi.
- In message rows u 4..19 cW is not a carry: cWlo[0] = b (path bit), cWlo[1] = f_free,
  cWhi[0] = f_amt, cWhi[1] = f_nf. They are constant over u 4..19.
  f_free = 1 in J0,J21,J22,J23. f_amt = 1 in J1,J22,J23. f_nf = 1 in J21.
- Ring D: one 32-bit word per row (two 16-bit limbs), D(r) = D(r-8). It carries the digest of a job
  to the message rows of the next one. Word i sits at rows congruent to i+4 mod 8.
  Loaded at u 138..145 from E(-1),E(-3),A(-1),A(-3),A(-5),A(-7),E(-5),E(-7); held from u 146 to
  u 19 of the next job (across the idle rows for the third job).
- Random rows (zero knowledge): rows 432..511 of every superblock for all columns except D;
  rows u 20..137 of every job for D. No constraint reads a random cell with a non-zero selector.

## 4. Constraints (degree at most 3 in the trace times one selector)

Offsets are relative rows. x stands for the lo and hi limb.
1. booleanity of the 96 bits and 14 carry bits on all non-random rows
2. limb recomposition of A, E, W on all non-random rows
3. u 0..3: A, E limbs = IV
4. rounds, E: Elo + 2^16 cElo = Alo(-4)+Elo(-4)+S1lo(E-1)+Chlo(E-1,E-2,E-3)+Klo+s1*Wlo, hi with + cElo
   (s1 = 1 only in block 1)
5. rounds, A: Alo + Alo(-4) + 2^16 (cAlo-1) = Elo + S0lo(A-1) + Majlo(A-1,A-2,A-3), hi with + (cAlo-1)
6. feed forward of A and E limbs with carry bits cAlo[0], cAhi[0], cElo[0], cEhi[0]
7. message schedule for u 20..67 with carries cWlo, cWhi
8. flags constant over u 4..19; flags at u = 4 equal the table above (rows J0,J1,J21,J22,J23)
9. wiring: u 4..11: (1-f_free)(1-b)(Wx-Dx) = 0; u 12..19: (1-f_free) b (Wx-Dx) = 0;
   u 4: f_amt (1-f_free) b = 0
10. u 14..18: f_amt Wx = 0; u 19: tags; u 14,15: f_amt (W bits 28..31 at -2) = 0
11. u 4..18: f_nf (Wx - Wx(+512)) = 0  (J21 + 512 rows = J0)
12. J22, u 13: Win(+512) + 2^28 (b + b(+144)) = W + W(+144) + w0;
    u 12: Win(+512) = W + W(+144) + w1 + b + b(+144), where W = Wlo + 2^16 Whi, w = w1*2^28 + w0
13. ring load and hold
14. digests of J20..J23 (u 136..139) equal R, nf, cm1, cm2

Sampled offsets: 0,-1,-2,-3,-4,-5,-7,-8,-15,-16,-68,+144,+512.

## 5. Proof

- Commit 1: N = 2^18 LDE rows over d_i = g_{2N}^{2i+1}. Each row is 122 uint32 LE
  (118 M31 trace columns then 4 M31 limbs of the K-valued polynomial M), 488 bytes;
  leaf = SHA256(row bytes). M has Laurent support [-T/2, T/2-1] in K so zeta^{T/2} M
  has degree < T. Trace/quotient Merkle trees use natural domain-index leaf order:
  node = SHA256(l||r), single-leaf path depth log2(N), 32-byte caps.
- Fixed protocol tables: 55 static M31 tables in 173 logical column ids 118..172
  (34 selectors, 13 constant tables, 8 ring-load selectors, and 16 one-hot digest-row
  indicators). Their N LDE rows (55 uint32 LE = 220 bytes) form a static Merkle tree
  with constant root
  97ca9b1afa0a9b3f5670ad102861d7eb06612b2b02ecdca5c9c6da8ca4b6c6c5. The 16
  digest-row / public digest limbs are evaluated directly from the public inputs in
  the constraint formula, so all 55 tables are independent of pub.
- Transcript: seed is the 32-byte transaction/public-statement digest. Each K challenge
  is four big-endian u32 limbs of a SHA-256 hash reduced mod p (tags: silent/alpha,
  silent/z, silent/gamma, silent/delta, silent/lambda, silent/grind, silent/query).
  alpha after traceRoot; commit 2; z after traceRoot+quotientRoot; gamma and delta after
  z and the encoded samples (468 claim values in canonical order, then 4 qt_i(z)).
- alpha. Quotient Q = sum alpha^k C_k / Zt, Zt = zeta^{T/2} + zeta^{-T/2}.
  A real column has symmetric Laurent support [-T/2, T/2]; each C_k is degree <= 3 in
  columns times one selector, so C_k has support [-2T, 2T] and Q has support
  [-3T/2, 3T/2] (measured, src/silent/quotient.ts).
  Q = zeta^{-3T/2} sum_{i<4} zeta^{i*3T/4} q_i, where q_i are the four chunks of
  zeta^{3T/2} Q (chunks 0..2 degrees < 3T/4; chunk 3 degree <= 3T/4, 3T/4+1 coeffs).
  Blinded with q_i += zeta^{3T/4} t_i - t_{i-1}, t_{-1} = t_3 = 0, deg t_i < T/4
  (i = 0,1,2); the four shifted terms telescope to zero.
- Commit 2: qt_i = zeta^{-T/2} q_i, support [-T/2, T/2-1] in K (blinding keeps
  deg q_i < T). Each of the N rows is 4 K elements (16 uint32 LE, 64 bytes);
  leaf = SHA256(row bytes).
- z in K. Samples are K-valued. Required pairs are the 468 (column, offset) references
  of the 180 canonical constraints (413 trace-column references at offsets 0,-1,-2,-3,
  -4,-5,-7,-8,-15,-16,-68,+144,+512 plus the 55 fixed columns at offset 0), evaluated
  at z*g_T^offset, plus qt_i(z). AIR check at z:
  C(z) = sum alpha^k C_k(z) = Z_T(z) Q(z), with Q(z) = z^{-T} sum_i z^{i*3T/4} qt_i(z).
- gamma, delta. F(zeta) = M(zeta) + sum_j delta^j (G_j(zeta) - V_j)/(zeta - z_j),
  where groups are the 13 distinct points z*g_T^offset (qt_i join offset 0), G_j =
  sum_{k in group j} gamma^k f_k with f_k the committed column or qt_i polynomial,
  V_j the same combination of claimed values, and j indexed in the offset order above.
  zeta^{T/2} F(zeta) is a polynomial of degree < T exactly when all samples are right;
  F then has Laurent support [-T/2, T/2-1].
- FRI on F with three folds of arity 8 (2^18 -> 2^15 -> 2^12 -> 2^9). Fold coset:
  coset base i has points z_i omega_8^k (omega_8 = g_8) with values F[i+k*L/8];
  interpolate the degree<8 polynomial through those points and evaluate at lambda.
  Layer roots: commit F values (layer 0), layer 1 (2^15), layer 2 (2^12), each leaf =
  SHA256(16-byte LE K value). FRI leaves are stored in bit-reversed domain-index order,
  so each fold coset is an aligned 8-leaf subtree; an opening carries the 8 values plus
  log2(L)-3 sibling nodes (15, 12, 9). Layer 3 (512 values) is not committed: its values
  are a Laurent polynomial with 8 K coefficients, exponents -4..3, which are extracted
  and sent; a query folds layer 2's coset to a layer-3 value and checks it against that
  polynomial at the layer-3 domain point.
- 20-bit grind (top 20 bits of SHA-256 grind hash zero, tag silent/grind over roots,
  samples, final coefficients and u32 nonce), then 27 queries (tag silent/query; unique
  first-fold orbits i0 = q mod N/8). A query opens one trace row at q (488 B + 18-node
  path), one fixed-table row at q (220 B + 18-node path to the fixed root), one
  quotient row at q (64 B + 18-node path), and three FRI cosets at bases
  i0 = q mod N/8, i1 = i0 mod N/64, i2 = i1 mod N/512. The verifier recomputes
  F(d_q) from the opened trace/quotient rows and claims, checks the layer-0 coset
  contains it, checks each fold against the next layer's opened point, and checks the
  final folded value against the 8-coefficient polynomial.

## 6. Transaction

One consensus transaction (331 inputs, 2 outputs, < 1 MB). Input 0 is the pool NFT; inputs 1..330 carry the
proof data, verifier kernels, and carriers. No wallet input is needed in the spend.

- Input 0 (pool covenant): 128-byte PAA1 commitment with sequence, depositCount, withdrawalCount, instance,
  noteRoot and nullifierRoot. Unlocking carries cm1, cm2, nf and the two depth-19 note-tree sibling paths.
  The covenant pins every kernel/carrier input lock (chunked hashes of UTXOBYTECODE), requires exactly 331
  inputs and 2 outputs, checks input/output token identity, builds the expected new PAA1 commitment, verifies
  the seed preimage and pub carrier, verifies note-tree appends (cm1 at index depositCount, cm2 at +1) with
  two depth-19 walks, and enforces input0Value - output0Value = withdraw = output1Value with output1 paid to
  the pinned P2SH/P2PKH payout lock.
- Input 330 (NF kernel): verifies the depth-128 sparse nullifier-tree insert (old root = empty-leaf walk at
  nf's little-endian leaf key; output-0's nullifierRoot = nf-leaf walk with the same path).
- Seed digest preimage: "silent/seed" || pool outpoint txid (OP_OUTPOINTTXHASH order) || vout u32 LE ||
  oldCommitment || newCommitment || valueChange u64 LE || for each output: value u64 LE || lockingBytecode ||
  OP_OUTPUTTOKENCATEGORY bytes || tokenAmount u64 LE || tokenCommitment. The seed is its SHA-256, stored in
  the pub carrier (input 1) and checked by the pool covenant.
- Kernel inputs are consumed; fee comes from their UTXO values (one carrier carries the fee padding).

## 7. Implementation status (branch `feat/silent-script-kernels`)

Implemented and locally tested:
- `src/silent/field.ts`: power-basis K = GF(p)[u]/(u^4-4u^2+5), inverses, encoding, circle embedding.
- `src/silent/domain.ts`: trace T=2^12 and LDE N=2^18 circle domains.
- `src/silent/sha-trace.ts`: 4096-row 24-job SHA-256 trace, ring D, flags, random rows; digests
  cross-checked against Node SHA-256.
- `src/silent/air.ts`: C1..C14 checked on honest and mutated traces; idle/D random cells are free.
- `src/silent/fastfield.ts`: Number M31/CM31 arithmetic, radix-2 NTT, Laurent interpolation and
  full LDE evaluation (one 4096-row column ~0.3 s).
- `src/silent/quotient.ts`: 180 canonical constraints combined with alpha on a 4T domain; C
  vanishes on the trace domain; Q = C/Z_T support measured exactly [-3T/2, 3T/2]; chunk split.
- `src/silent/fastfield.ts` (K4 section): Number QM31 ops, K-valued Laurent LDE evaluation.
- `src/silent/merkle.ts`, `src/silent/commit.ts`: random M, blinded q_i chunks, qt_i LDE,
  streaming commit-1 (488-byte rows), static fixed-table tree (220-byte rows, root in
  src/silent/fixedRoot.ts), and commit-2 (64-byte rows) SHA-256 Merkle trees.
- Flags-constant constraint C8 uses row u=5..19 compared at offset -1, so the sampled offsets are
  exactly 0,-1,-2,-3,-4,-5,-7,-8,-15,-16,-68,+144,+512 (413 trace claim pairs), plus 55
  static fixed-table columns at offset 0; 468 claim pairs total.
- `src/silent/deep.ts`: point constraint evaluation in K (180 canonical constraints), sample
  claims, AIR identity at z, DEEP F evaluation and K Laurent coefficient extraction. Measured:
  F has exactly T=4096 nonzero coefficients on [-T/2,T/2-1] and zero outside.
- `src/silent/fri.ts`, `src/silent/transcript.ts`, `src/silent/proof.ts`, `src/silent/prover.ts`,
  `src/silent/verifier.ts`: full prover and JS verifier (commit 1/2, samples, DEEP, three arity-8
  FRI folds, bit-reversed FRI trees, 20-bit grind, 27 queries, final 8-coeff check). Honest full
  proof verifies (~90-105 s prove, ~0.2 s verify) and claim/qt/final/nonce/query/root mutations
  reject.
- `src/silent/encode.ts`: fixed wire format "SLNT0001", **116,932 bytes** (114.2 KiB)
  total (header 7,852 B + 27 queries x 4,040 B). Round-trips and the decoded full proof
  verifies.

Script verifier kernels (BCH 2026 CashVM, all checks run in Script):
- `src/silent/script.ts`: packed QM31 math (`PACK16`, `KRED`, `KMUL`, `KADD`, `KSUB`, `KSCALE`, `KINV`),
  fast DFT-8 FRI fold (`FOLD2`), CMPOW, Merkle helpers, `MERKLE_SINGLE`, `SUM_GROUP`, transcript `PACK4`.
- `src/silent/layout.ts`: fixed 331-input layout: pool(0), pub(1), Data A header(2), 15 claim chunks(3..17),
  qt chunk(18), header B(19), 13 weight/claims+V kernels(20..32), query index(33), 27 query record
  carriers(34..60), 27 DEEP partial carriers(61..87), 27 x 8 query kernels(88..303), transcript grind
  kernel(304), query-index kernels A..D(305..308), query counter carrier(309), AIR partials carrier(310),
  17 AIR shard kernels(311..327), AIR final kernel(328), derived header-B binding kernel(329), NF kernel(330).
- `src/silent/q1-kernel.ts`, `q2-kernel.ts`, `deep-partials.ts`: Q1 verifies the 3 row Merkle openings and
  index binding; QG0 binds the first 88 group-0 claims; QDA/QDB/QDD/QDE/QDC recompute alpha-weighted DEEP
  partial sums (M included in QDA) and bind the 216-byte partial carrier; Q2 verifies the three bit-reversed
  FRI coset openings, DFT-8 folds, layer-0 F(d_q) opening and the final 8-coefficient Laurent polynomial.
- `src/silent/transcript-kernel.ts` + `transcript.ts` (`deriveQueryCounters`): binds alpha, z, gamma, delta,
  lambdas in header B, 20-bit grind, and the 27 unique-orbit query indices across four kernels sharing the
  query-counter carrier.
- `src/silent/air-expr.ts`, `air-script.ts`, `air-final.ts`, `air-shards.ts`, `air-partials.ts`: symbolic
  transcription of the 180 canonical point constraints (DAG-optimized XOR3/Ch/Maj), split into 17 shards
  with alpha-Horner partials and a final `C(z) = Z_T(z) Q(z)` kernel.
- `src/silent/weight-kernel.ts`: the 13 weight carrier inputs verify gamma^k weights and V_j against the
  claims (each carrier pushes its weight blob and canonical claims blob, bound to Data A chunk carriers).
- `src/silent/derived-kernel.ts`: binds deltaPows, z_j and the canonical counts||descriptors hash.
- `src/silent/pool-covenant.ts`, `nf-kernel.ts`, `spend-tx.ts`: pool covenant, sparse nullifier kernel, and
  transaction assembly (prep -> PAA1 genesis with 330 kernel UTXOs -> spend).

## Chipnet broadcast and regtest confirmed landing (2026-12-22/23)

- Prep tx: `7648e2c31463bcb5945490f376bef3f687991b42a4cc74f331abb9d1855c2a2b` (185 B, 400 sats fee).
- Genesis pool NFT tx: `7ff4e30c403d0dcca832d2f19f7b531c22381c866101f2d6f51d2bd6991a1113` (14,914 B, 15,914 sats fee; pool value 4,000 sats; 330 kernel UTXOs; change 91,779 sats). Token category = prep txid.
- Silent-spend tx: `097fc353eb29f79b1bf9bfbda9c3cf89145349850d30119d0d8d65df8cfe0a53`, **829,559 B**, 331 inputs, 2 outputs, fee 839,559 sats (1.012 sat/B). Max unlocking 9,725 B (weight group-0 kernel), max redeem 3,770 B (QDC), pool unlocking 3,846 B / redeem 2,522 B. Accepted into the Knuth Chipnet JSON-RPC mempool (`sendrawtransaction`), but not mined: Chipnet's 1-minute block interval scales the static 2,000,000-byte maximum to 200,000 bytes and the current `getblocktemplate` `sizelimit` is 200,002 bytes, so no valid Chipnet block can include this transaction. An oversized block would only be a private fork and is rejected by public nodes; ABLA cannot grow the limit while blocks are capped below its growth threshold.
- Proof: `SLNT0001`, 116,932 B; Python-independent JS oracle `verifySilentProof` passed; local BCH 2026 VM accepted all 331 inputs with total operation cost 404,971,526 and max per-input density 0.9950 (group-0 weight/V kernel).
- Seed: `293d20ef2fc7804801580a37706744f6da730afffe020de5e6475b169ea665f3` (derived from the genesis outpoint, commitments, value change and two outputs; checked by both Script and `computeSpendSeed`).
- Public statement: old noteRoot `147503f567e7d3b4197cad529a80152458b5520feccdd4978abf5f3f7c9c031e`, nf `b222feb5e8f13d80c9620b0c216591946ad0f350bb04f998429412ca34e431a1`, new leaves cm1/cm2 from the witness, withdrawal 1,000 sats to the lab P2PKH; successor noteRoot appends cm1 and cm2 at indices 1 and 2 and nullifierRoot inserts nf into the depth-128 sparse tree. No sk/rho/amount/owner preimages appear on chain.

### Regtest consensus confirmation

BCHN 29.2.0 regtest node with May 2026 rules active (`-upgrade12activationheight=1`, block limit 32 MB):

- Prep: `7292d2dc64aa551c96b06bd591c9266fbacfcc1164ef173926cfc66105b75e99` (block 107).
- Pool genesis: `dba93c388569ead9b22159d466afc19ac638dc8141c1c0b797f5b6621ace2f0d` (block 108).
- Silent spend: `4944e080e576c15c8a48b81593cc73ba6bdf34b96a44cf9d65915a7899e93231` — **829,559 B**, seed `452c40f84f1aa8ff9ca59059d6384d58c41d776b8652bbc268e8b7f1a6685333` — included in block **110** `637079b0bff79d0dba6375c3d0f786b310c3878a7511d54a50bb7947e88f447d` (829,734 B block, 2 txs). `submitblock` accepted it and BCHN validated all 331 inputs under the May 2026 Script rules; the libauth VM also accepted all 331 inputs.

## 8. Soundness accounting (parameter estimate, not a proof)

| Quantity | Value |
|---|---:|
| Base circle field | M31, 31 bits |
| Challenge and post-fold field | K = QM31, about 124 bits |
| Internal hash | SHA-256 via `OP_SHA256` |
| Trace length T | 4,096 (`2^12`) |
| LDE size N | 262,144 (`2^18`), blowup 64 (`rho = 1/64`, `log2(1/rho) = 6`) |
| FRI folds | 3 arity-8 folds (`2^18 -> 2^15 -> 2^12 -> 2^9`), 8-coeff Laurent final polynomial (rate `8/512 = 1/64`) |
| FRI queries (unique first-fold orbits) | 27 |
| PoW grind | 20 bits |
| Query + grind (Stwo/ethSTARK conjecture) | `27 * 6 + 20 = 182`, capped at ~124 by QM31 (and 128 classical SHA-256 collision) |
| Johnson bound (before commit-phase terms) | `27 * 3 + 20 = 101` bits |

This is a parameter estimate, not a formal proof. Independent review is still required.

## 9. Audit hardening (2026-12-25)

Two critical Script verifier bugs were found and fixed after the 2026-12-22/23 landings:

1. **`QUERY_COUNTER_INPUT` handoff binding (`src/silent/transcript-kernel.ts`)**: Kernels B, C, and D (`bindFrom = 9, 16, 22`) read their starting counter from `QUERY_COUNTER_INPUT`, but Kernels A, B, and C did not verify their ending counter against `QUERY_COUNTER_INPUT`, allowing a prover to grind counter offsets for 18 of 27 queries post-commitment. Kernels A, B, and C now `OP_NUMEQUALVERIFY` `counter - 1` against `QUERY_COUNTER_INPUT[(acceptCount - 1) * 4]`.
2. **Strict `< p` canonicality in `PACK16_BODY` (`src/silent/script.ts`)**: `PACK16_BODY` unpacked 4 little-endian `uint32` words into base-`2^72` lanes without checking `< 2147483647`, letting non-canonical limbs cause lane borrow/overflow in `KSUB`/`KMUL`. `PACK16_BODY` now verifies `(x + (1 + X + X^2 + X^3)) & mask == 0` over 32 bytes, rejecting any limb `>= p`. To keep input 20 (group-0 weight/V kernel, 177 `PACK16` calls) well under the op-cost density limit, `src/silent/weight-kernel.ts` consumes loop frame items directly instead of copying and dropping them.

Post-fix local BCH 2026 VM measurements (against the saved regtest witness/proof; inputs 1..330 verify cleanly, only input 0 rejects the stale seed because `poolLock` changed with the hardened kernels):

- Serialized spend size: **854,788 B** (limit 1,000,000 B; +25,229 B vs 829,559 B).
- Max unlocking: **9,798 B** (input 20, limit 10,000 B); pool redeem: **2,522 B**.
- Total Script operation cost: **403,284,152** (down from 404,971,526).
- Max per-input density ratio: **0.9583** (input 151, Q2; input 20 dropped from 0.9951 to 0.9397).

The 2026-12-22/23 Chipnet (`097fc353…`) and regtest (`4944e080…`) landings predate these Script fixes and have not yet been re-broadcast or re-mined with the hardened kernels.
