# PLAQUE-256 v0.4 candidate evaluation (2026-12-24)

Branch `v0.4-dev` from `fbf5af4` (tag `v0.3.0`, the PR #3 merge; its tree equals `4503f14`).
Harness: `cryptanalysis/v04_redteam.c`. The definitions and thresholds were fixed in its header and committed in `807b669` before any attack run. The `idcheck` mode was added after the first `impdiff` run (see 1.3). Seed `0x20261224` for every test. Logs are in `cryptanalysis/v04_logs/` (ignored by `.gitignore`, not committed). Build: GCC 13.3.0 `-O3 -march=native -fopenmp`, 16 threads, AMD Ryzen 9 5900HX.

These are statistical and word-model tests at the stated sample sizes. **They are not a security proof and make no security claim.**

## 1. Errors and limitations (reported first)

### 1.1 Missing inputs

- **No earlier Red-Team code.** No code, log or report from the earlier Red-Team run exists in the repository, in `/mnt/c/Users/kaipl/Documents/plaque256-aead` or in `~/plaque256-aead`. The four `cryptanalysis/DEBATE_*.md` files are untracked and contain claims without data.
- **What was implemented instead.** All four attacks were implemented from the specification given on 2026-12-24. V03 (v0.3.0) is included as a control to check whether the claims reproduce.
- **No zero-sum pair.** The pair X1, X2 for the claimed 8R O(1) zero-sum was not available; the user reported that it was never saved to a file. The claim could therefore not be run against `ref/plaque256_ref.py`. The 8 inside-out cubes in section 3 do not reproduce it on V03. **This is not a refutation:** the cubes may not cover the claimed structure.
- **Not run.** The following were not defined and were not run (**EI AJETTU**):
  - SAC and byte-dependency tests, requested for V04_ADCS "as for V04_A". No such test was defined for V04_A.
  - The "random DDT" of ranking criterion 2.
- **No Z3.** Z3 is not installed. Attack 3 uses the allowed meet-in-the-middle check instead of SMT.

### 1.2 Interpretations fixed before the runs

The full list is in the harness header. The main choices:

- **Attack 1.**
  - Only exact inverse row equations are used, in a generic peel.
  - A known `a1` with unknown `d0` gives the exact relation `a0 op h(d0) = V`. It is read bitwise as the GF(2)-linear prediction `a0[t] ^ h(d0)[t] = V[t]`.
  - Relation bits count as recovered bits, as the "64 bits" of v0.3.0 do. The strict reading (single words of S_{R-2} only) is printed separately.
- **Attack 2.**
  - The limit `Pr > 2^-20` cannot be estimated directly from 10^5 pairs. The test is therefore a one-sided Poisson test against `N * 2^-20`, at a 1 % family-wise error rate with Bonferroni correction over 4,560 × 120 cells.
  - Nonce bit `b` is byte `b>>3`, mask `1 << (b&7)`. N[7]^=0x80, N[11]^=0x80 is the pair (63, 95).
- **Attack 3.**
  - A word-class model {0, exact, nonzero, any} is propagated forward t rounds and backward 6 − t rounds, for t = 1..5.
  - Inputs: the 136 MSB inputs.
  - Outputs: 136 MSB, 16 one-word nonzero and 120 two-word nonzero patterns.
  - Pr = 1 propagation is "the same difference in all 10^7 pairs".
- **Attack 4.**
  - The inside-out test uses 8 fixed cube designs (d = 20) with 2 base states each.
  - The 20D top-bit cube on the raw input is ranking-only.
  - PractRand uses the committed `perm` stream definition. Its V03 output is byte-identical to `practrand_stream.c` for the first 4 MiB.

### 1.3 Change after the first run

- **Why `idcheck` was added.** `run_impdiff` validated only the forward word classes against samples. A new `idcheck` mode was added after the first `impdiff` results to also validate the backward classes. It checks both sides of every contradiction with 10^5 pairs each. No criterion or threshold changed.
- **Source versions.** The `idcheck` log was produced with the committed source including this mode (sha256 `928f00a1…6b140e73b`). All other logs were produced with `807b669` (sha256 `03d135ba…6965391d`). The two differ only by the added function and its dispatch line.

### 1.4 V04_ADCS

- **Not a bijection.** The row is not injective: `lo32(x + y) + carry` is end-around-carry (ones' complement) addition. For `y = rev32(d0) ≠ 0`, the inputs `a0 = 0` and `a0 = 0xFFFFFFFF` give the same `a1`, and then `b1`, `c1` and `d1` are also equal. The same holds for `c0`.
- **Why the random test misses it.** The 100,000-row random test cannot see this, because a collision has probability about 2^-31 per row. A targeted test is included.
- **Backward steps.** Steps that run backwards use a canonical preimage. Its MITM backward rule is "any", so its 0 contradictions carry no evidence.

## 2. Bijectivity (AJETTU)

`v04_redteam bij all`, log `bij.txt`. For each variant:

- 100,000 random rows with random r in 0..11 and j in 0..3, checked both ways: `inv(fwd(x)) == x` and `fwd(inv(x)) == x`.
- 100,000 random states: `perm_inv(perm_fwd(s, 8), 8) == s`.
- 1,000 targeted pairs with `{0, 0xFFFFFFFF}` in `a0`, and 1,000 in `c0`.

| Variant | Random row and state mismatches | Targeted collisions a0 / c0 | Result |
|---|--:|--:|---|
| V03 | 0 | 0 / 0 | bijective |
| V04_A | 0 | 0 / 0 | bijective |
| V04_B | 0 | 0 / 0 | bijective |
| V04_C | 0 | 0 / 0 | bijective |
| V04_ADCS | 0 | 1000 / 1000 | **not bijective** |

The inverses of A, B and C are triangular. `d0` comes from `(a1, c1, d1)`, then `a0`, `b0` and `c0` follow by subtraction and the involutions `rev16` and `rev32`.

## 3. Red-team results (all AJETTU)

| Test (log) | Criterion | V03 | V04_A | V04_B | V04_C | V04_ADCS |
|---|---|---|---|---|---|---|
| 1 2R peel, tag and KS (`peel.txt`) | any bit > 0.5225 | **FAIL**: 64 bits, all 10,000/10,000 | **FAIL**: 10 bits | **FAIL**: 10 bits | **FAIL**: 10 bits | pass: 0 |
| 2 4R init, 4,560 nonce pairs × 10^5 (`init.txt`) | Poisson vs 2^-20 | **FAIL**: (63, 95) w1^w7 and w9^w15 100,000/100,000; 192 cells | pass: 8 hits (null 12.74) | pass: 8 | pass: 16 | pass: 12 |
| 3 6R impdiff, 136 × 10^7 (`impdiff.txt`, `idcheck.txt`) | any contradiction or Pr=1 at t ≥ 3 | **FAIL**: 228, Pr=1 items at t = 3, 4: 268, 16 | **FAIL**: 48; Pr=1 ends at t = 2 | **FAIL**: 192; Pr=1 at t = 3: 24 | **FAIL**: 48; Pr=1 ends at t = 2 | pass\*: 0 |
| 4a 8R inside-out, 8 cubes × 2 bases (`zerosum.txt`) | all-zero, or z ≥ 4.5 on both sides twice | pass, max \|z\| 2.74 | pass, 2.21 | pass, 2.47 | pass, 2.12 | pass, 2.39 |
| 4b PractRand R = 4, 4 GiB (`practrand_*_r4.txt`) | FAIL by 4 GiB | pass | pass (one "mildly suspicious", p = 3.6e-4, gone at 2 GiB) | pass | pass | pass |
| 4c DL MSB pair, 120 × 5·10^6 (`dl.txt`) | > 5.0 sd at R = 5 | pass, 4.90 | pass, 4.14 | pass, 4.59 | pass, 4.52 | pass, 4.16 |
| 4d 20D top-bit cube R = 3..5 (`cube20.txt`) | ranking only | R_noise 4 (R=3 z +17.15) | 3 (R=3 max 3.45) | 4 (R=3 z +13.44) | 3 (3.89) | 3 (1.77) |

\* V04_ADCS: see 1.4.

### Notes

- **Attack 1, peel structure.** The structure is the same for every variant. From the tag, S_{R-1} words w6 and w10 are known; from the KS, w2 and w14. One more round back, rows 0 and 1 (tag) or rows 2 and 3 (KS) give an exact a-relation.
  - V03: the XOR relation gives all 32 bits per relation.
  - A, B, C: modular addition leaves bit 0 exact and bits 1..4 above the threshold. Measured bit 0..4 frequencies are about 1.00, 0.75, 0.63, 0.57 and 0.53, the carry-chain linear approximation.
  - G and h are linear (REV, REV16, ROR) and can be undone, so they do not change this.
  - In the strict reading, no single word of S_{R-2} is recovered for any variant.
- **Attack 3, contradictions.**
  - Every contradiction held in all samples in `idcheck`: 10^5 forward and 10^5 backward pairs, 0 violations, for V03 228/228, V04_A 48/48, V04_B 192/192 and V04_C 48/48.
  - Example present in all four bijective variants: input MSB in w9, output MSB in w0 only, split 3 + 3.
    - V03: forward w14 = `0x80000000`.
    - A, B, C: forward w14 nonzero.
    - All four: backward w14 = 0.
  - The backward zero comes from the routing and row dependencies, not from the two XOR equations.
- **Attack 4.** No tested cube shows a zero sum on V03 (see 1.1).
- **V03 claims reproduced.** The 2R peel (64 bits) and the 4R init distinguisher (N[7], N[11]) reproduce on V03 with Pr = 1. The 6R impossible differentials reproduce in the word model, checked by samples. The 8R zero-sum does not reproduce with these cubes.

## 4. Winner selection (AJETTU on the results above)

- **Criterion 1** (bijective and all four attacks passed): **no candidate passes.**
  - A, B and C fail attacks 1 and 3.
  - ADCS fails bijectivity.
- **Criteria 2 and 3:** not applied, because no candidate passed criterion 1.

## 5. Step 4, ARMv6-M and Cortex-M4 optimisation (EI AJETTU)

Not started, because no winner exists. Nothing in `src/` was changed.

- **Register clearing.** Measured on the v0.3.0 sources: no return path clears `ip` and `r1..r3`. The return paths are:
  - `plaque256_m0.S:15`
  - `plaque256_fast.inc:157`
  - `plaque256_m4.S:146,148`
  - five `bx lr` in `plaque256_ops.S`.

  This fix does not depend on the candidate.
- **Cost estimate (not measured).** An ISA estimate for V04_A is +3 Thumb-1 instructions per row: a-update 4 instead of 2, c-update 2 instead of 1. That is +96 single-cycle instructions per R = 8 permutation, about 9 % of the measured 1,015-instruction Compact `map119`, if no spill is needed. It is unmeasured.

## 6. Proposed follow-up (date 2026-12-24, reason: no candidate passed)

Changing criteria is not proposed. New candidates would need to address the following, and their criteria should be fixed before they are run:

- **Attack 1.** Every a-update of the form `G(a0 ⊞ h(d0))` with linear G and h leaks the carry-free low bits. A bijective fix needs a nonlinear function of `d0` inside the a-update, for example a data-dependent rotation as in the b-update. This is untested.
- **Attack 3.** The 6R contradictions survive the row change in A and C. They point to routing or row-order diffusion rather than the XOR equations. This is untested.
