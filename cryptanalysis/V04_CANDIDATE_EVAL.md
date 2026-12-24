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

## 7. Second round: V04_Y1 and V04_Y2 (2026-12-24)

### 7.1 Candidates and set-up

Added at the user's request with the **same locked criteria, thresholds and seed `0x20261224`**. The harness change is commit `6eaf65e` (sha256 `760b7654…0466714064`). The Y-specific definitions were fixed in its header before any Y run. For the five earlier variants, the output of peel, zerosum, cube20 and bij was compared and is unchanged.

- **V04_Y1:** `u = rev32(d0) + c0 + q`; `a1 = a0 + rev32(u * PHI)`.
- **V04_Y2:** `u = d0 + c0 + q`; `a1 = a0 + ROR32(k + d0 + c0, (u * PHI) >> 27)`.
- **Both:** b and d updates are unchanged; `c1 = c0 + rev32(b1) + a1`.
- **Inverse:** `d0` comes from `(a1, c1, d1)`, then `c0 = c1 - rev32(b1) - a1`, then `b0`, then `a0 = a1 - F(c0, d0)`. The row is triangular.

The logs are `cryptanalysis/v04_logs/y_<test>_<variant>.txt` and `practrand_V04_Y{1,2}_r4.txt`.

### 7.2 Results (all AJETTU)

| Test | Criterion | V04_Y1 | V04_Y2 |
|---|---|---|---|
| Bijectivity: 10^5 rows both ways, 10^5 states, 1,000 + 1,000 targeted | 0 mismatches, 0 collisions | pass | pass |
| 1 2R peel, tag and KS | any bit > 0.5225 | pass: 0 S_{R-1} words known, no relation | pass: same |
| 2 4R init, 4,560 × 10^5 | Poisson vs 2^-20 | pass: 15 hits (null 12.74), (63, 95) 0 | pass: 9 hits, (63, 95) 0 |
| 3 6R impdiff, 136 × 10^7, plus idcheck | contradiction or Pr=1 at t ≥ 3 | pass: 0 contradictions; Pr=1 items t = 1..6: 8186, 114, 0, 0, 0, 0 | pass: 0; 8238, 174, 0, 0, 0, 0 |
| 4a 8R inside-out, 8 cubes × 2 bases | all-zero, or z ≥ 4.5 on both sides twice | pass, max \|z\| 3.18 | pass, 3.01 |
| 4b PractRand R = 4, 4 GiB | FAIL by 4 GiB | pass (one "unusual" at 4 GiB: `[Low16/64]Gap-16:B`, p = 3.5e-4) | pass, no anomaly |
| 4c DL MSB pair, R = 4 / 5 | > 5.0 sd at R = 5 | pass, 4.23 / 4.20 | pass, 4.37 / 3.99 |
| 4d 20D top-bit cube R = 3..5 | ranking | R_noise 3 (R = 3 max \|z\| 1.41) | R_noise 3 (1.50) |

**Criterion 1: both V04_Y1 and V04_Y2 pass completely.**

### 7.3 Limitations of this round

- **Peel passes structurally.** In the Y rows, `c0` needs `a1`, so nothing of S_{R-1} is known from the tag or the KS half alone. No S_{R-2} relation therefore arises, and the six linear read-outs are never used. The pass reflects the peel definition; it is not a measured margin. Exact relations at the S_{R-1} level exist by construction, for example `a1 = a0 + F(c0, d0)` for known `a1`, but the locked definition does not count them.
- **Zero contradictions are not proof.** The word model is conservative. The Y2 rotation source and the multiply give "nonzero" or "any". The 0 contradictions show that this model finds no impossible differential; they do not show that none exists. The forward model check had 0 mismatches (Y1 1,480 classes, Y2 1,504).
- **8R zero-sum still unchecked.** It remains unchecked against the original pair (section 1.1).
- **Not run (EI AJETTU):** SAC, byte-dependency and random-DDT tests, as in round 1.

### 7.4 Criteria 2 and 3

- **Criterion 2 does not separate them.** Both have the lowest tested R_noise, 3, on the 20D cube. DL at R = 5 is in the noise for both: 4.20 vs 3.99 sd against a null median maximum of 4.39. PractRand passes for both; Y1 has one "unusual" result at 4 GiB, Y2 none. The random DDT was not run. Reading the PractRand anomaly or the DL difference as a margin would be an interpretation the locked criterion does not define, so it is not applied here.
- **Criterion 3** needs measured ARMv6-M cycles, code size and register use. Not measured (EI AJETTU).
  - Compiler probe (`cryptanalysis/v04_rowcost.c`, commit `6eaf65e`; arm-none-eabi-gcc 13.2.1 `-O2 -mcpu=cortex-m0plus`, PHI in a register), instructions per row including call overhead:

    | V03 | V04_A | V04_Y1 | V04_Y2 |
    |--:|--:|--:|--:|
    | 34 | 50 | 46 | 46 |

    All four use 0 stack spills. Y1 and Y2 use 3 MULS per row against 2 for V03. V04_A is inflated because GCC lowers `rev16` to masks.
  - ISA estimate for hand-written Thumb-1 (not measured):

    | | Extra instructions per row | Per R = 8 permutation | Of the 1,015-instruction Compact `map119` | Registers |
    |---|--:|--:|--:|---|
    | Y1 | +6 | +192 | about +19 % | one temporary |
    | Y2 | +7 | +224 | about +22 % | two temporaries and `k` in a register |

**Status:** two candidates pass criterion 1; the winner is open. Step 4 (assembly) was not started.

## 8. Compact Cortex-M0 implementations of V04_Y1 and V04_Y2 (2026-12-24)

### 8.1 Method

Command: `.venv/bin/python cryptanalysis/v04_m0/measure.py [--clear] V03 V04_Y1 V04_Y2`. Generated code goes to `build/v04_m0/`. Not linked into the library and not measured on a Pico.

- **Generator.** `cryptanalysis/v04_m0/gen_compact.py` emits a one-round-per-loop Compact `map119` in the frame of `src/plaque256_m0.S`: dest-store routing, saves into `ip`, `lr` or consumed slots, and public-only addresses and branches.
- **Fairness check.** For V03 the generator reproduces the committed hand-tuned Compact exactly: 1,015 instructions at R = 8, 1,519 at R = 12, 316 B.
- **What `measure.py` checks:**
  - It checks its Python reference against `v04_redteam stream`.
  - It runs `map119` in Unicorn (Cortex-M0) on 4 random states for R = 8 and 12 and compares the output with the reference.
  - It counts instructions and applies the cycle model of the v0.3 measurements: `ldr`/`str` 2, `push`/`pop` 1 + n, taken branch 2, other 1.
  - It reports the size of `.text.map119` and the peak stack.
  - It requires identical PC and memory-address traces for different inputs.
- **`--clear`** also zeroes `r1..r3` and `ip` before the return and checks this.

### 8.2 Results (AJETTU)

| Variant | `.text.map119` | R = 8 instructions | R = 8 cycle model | R = 12 instructions | Stack | Saves per round | Output, trace |
|---|--:|--:|--:|--:|--:|--:|---|
| V03 | 316 B | 1,015 | 1,355 | 1,519 | 20 B | 8 | OK, identical |
| V04_Y1 | 380 B | 1,243 (+22.5 %) | 1,569 (+15.8 %) | 1,859 | 24 B | 6 | OK, identical |
| V04_Y2 | 388 B | 1,275 (+25.6 %) | 1,601 (+18.2 %) | 1,907 | 24 B | 6 | OK, identical |
| V03 `--clear` | 324 B | 1,019 | 1,359 | 1,523 | 20 B | 8 | OK, cleared |
| V04_Y1 `--clear` | 388 B | 1,247 | 1,573 | 1,863 | 24 B | 6 | OK, cleared |
| V04_Y2 `--clear` | 396 B | 1,279 | 1,605 | 1,911 | 24 B | 6 | OK, cleared |

- **Row cost.** Per row, the Y rows need 26 (Y1) or 27 (Y2) ALU instructions against 18 for V03.
- **Where the cost comes from.** The v0.3 shortcut `a' ^ q = a ^ d` disappears, which costs `movs` plus `eors`. The extra multiply and the `rev`/`add` terms add more. Keeping `c + a'` in `r8` costs one `mov`.
- **Fewer saves.** Loading `c` early lowers the saves from 8 to 6 per round. Moving the a' store inside its live range did not lower them further.
- **Register clearing** costs 4 instructions and 8 B per call for every variant.

### 8.3 Derived packet estimate (not measured on hardware)

The estimate adds the Unicorn cycle-model difference per permutation to the measured v0.3.0 Compact normal minima. Packets use 3 + floor(n/32) permutations.

| | Change per permutation | 0 B packet (5,149 cycles) | 1,024 B packet (52,498 cycles) |
|---|--:|--:|--:|
| Y1 | +214 | +642 (≈ +12 %) | +7,490 (≈ +14 %) |
| Y2 | +246 | +738 (≈ +14 %) | +8,610 (≈ +16 %) |

The Compact image would grow by 64 B (Y1) or 72 B (Y2): 3,804 → about 3,868 or 3,876 B, under the 4,150 B limit. This is derived and was not built.

**Not done (EI AJETTU):** Fast (`plaque256_fast.inc`), Cortex-M4 and Pico measurements.

### 8.4 Shortcuts that would change the candidates (proposal, 2026-12-24, untested)

Within the specified Y1 and Y2, no further implementation shortcut was found. Two changes to the candidates would save instructions. Each would be a new candidate and would need the full criterion-1 run first:

- **Drop `+ a'` from `c1`** (`c1 = c0 + rev32(b1)`).
  - Saving: −2 instructions per row, or −64 per permutation, and `r8` is no longer needed.
  - Cost: `c0` again follows from `(b1, c1)` alone, so the peel gets S_{R-1} words back.
- **Y1 without `+ q` in `u`.**
  - Saving: −1 instruction per row, or −32 per permutation.
  - Cost: it removes the row and round dependence of the a-term.

## 9. Fast, Cortex-M4 and Pico measurements, criterion 3 (2026-12-24)

The 8.4 shortcuts were **not** adopted, at the user's decision, so the structural S_{R-1} peel protection of 7.3 is kept. Y1 and Y2 are implemented exactly as defined in 7.1.

### 9.1 Errors and limitations (reported first)

- **First Pico run EPÄONNISTUI.** The board was not connected (no BOOTSEL drive within 20 min, 15:51–16:11). Nothing was flashed. The second run below (18:22–18:29) is the only Pico measurement.
- **Cortex-M4: no hardware measurement (EI AJETTU).** Only Unicorn instruction counts and checks exist.
- **Firmware banner.** It still prints `PLAQUE-256 v0.3.0` for the V04 images; the variant is identified by the appended `V04_Y1`/`V04_Y2` and by the image sizes. No version string was changed.
- **Same harness, different limit.** V04 images are checked against 4,150 / 6,700 B; V03 keeps 4,095 / 6,580 B. Neither the V03 limits nor the V03 code changed (V03 regression in 9.3).
- **Stack at the limit.** Y Compact and Y Fast peak at 168 B, equal to the 168 B limit (V03 Compact 164 B).
- **Not changed.** The five `bx lr` return paths in `src/plaque256_ops.S` do not clear `r1..r3`/`ip`. Only the permutation cores were changed.
- **Additions beyond the request:**
  - The cores also clear `lr` before `pop {…, pc}`.
  - `examples/pico/main.c` waits up to 3 s for `'B'` on serial and then reboots into BOOTSEL (`reset_usb_boot`), so the script can reflash without a button press. Timing code is unchanged.
- **Fast is restructured.** The Y Fast core (`src/v04/plaque256_fast_v04.inc`) has two memory-to-memory 4-round quartets with an R = 12 half swap. It is not the unrolled 8-round layout of `src/plaque256_fast.inc`. Round keys are loaded with `adr` relative to a table copy, so there are no absolute relocations.
- **Test-harness artefact, fixed in the test only.** `check_v04.py` zeroes argument registers that a test does not set. Without this, an empty-packet test that passes 2 arguments to `plaque256_init` saw stale `r2:r3`. No library change.
- **Run counts.** One capture contains 18 (Y) or 19 (V03) complete PASS runs in 70 s. Every warm minimum below has min = max over the runs.

### 9.2 Commands, code and logs

- **Code.**
  - `d8ef484`: `src/v04/`, `Makefile`, `examples/pico/`, `cryptanalysis/v04_m0/check_v04.py`, `ref_v04.py`.
  - `51778eb`: `cryptanalysis/v04_m0/pico_measure.sh`, `pico_table.py`.
- **Logs** are in `cryptanalysis/v04_logs/` (not committed). Seed `0x20261224` for the reference streams.
- **Checks.** `make -B m0 | m0-fast | check-m4 PLAQUE256_V04=1|2`, logs `check_{m0,m0fast,m4}_y{1,2}.txt`. These run `check_v04.py`, which checks:
  - the reference vs `v04_redteam stream`;
  - 1,024 random states at R = 8 and 12, bit-exact against the reference;
  - PC and memory-address traces identical over 16 inputs at R = 8 and 12;
  - `r1, r2, r3, ip, lr = 0` at return;
  - the packet, empty-packet, boundary and stack tests of `test_m0`.
- **V03 regression.** `make -B m0 | m0-fast | check-m4`, logs `regress_*_v03.txt`.
- **Pico.** Images built with `make pico PLAQUE256_V04={,1,2} PLAQUE256_M0_FAST={OFF,ON} PICO_PROFILE=normal` (`pico_build.txt`). Measured with:

  ```
  cryptanalysis/v04_m0/pico_measure.sh cryptanalysis/v04_logs/pico v03_compact=build/pico/pico_160.uf2 v03_fast=build/pico-fast/pico_160.uf2 y1_compact=build/pico-v04y1/pico_160.uf2 y1_fast=build/pico-fast-v04y1/pico_160.uf2 y2_compact=build/pico-v04y2/pico_160.uf2 y2_fast=build/pico-fast-v04y2/pico_160.uf2
  ```

  Logs `pico_run.txt` and `pico/<name>.txt`, with UF2 sha256 in `pico/<name>.uf2.sha256`. The table comes from `python3 cryptanalysis/v04_m0/pico_table.py cryptanalysis/v04_logs/pico v03_compact v03_fast y1_compact y1_fast y2_compact y2_fast` → `pico_table.txt`.
- **Board.** RP2040 at 125 MHz, normal profile, AAD 16 B, tag 32 B, SysTick cycles, init excluded.

### 9.3 Correctness and constant time (all AJETTU, all PASS)

| Build | Bit-exact vs reference | Trace identical | r1..r3, ip, lr cleared | Packet / stack tests | Pico VERIFY (6 functions) |
|---|---|---|---|---|---|
| Y1 Compact | PASS | PASS | PASS | PASS | PASS |
| Y2 Compact | PASS | PASS | PASS | PASS | PASS |
| Y1 Fast | PASS | PASS | PASS | PASS | PASS |
| Y2 Fast | PASS | PASS | PASS | PASS | PASS |
| Y1 M4 | PASS | PASS | PASS | PASS (frame 36 B, as V03 M4) | EI AJETTU |
| Y2 M4 | PASS | PASS | PASS | PASS | EI AJETTU |
| V03 (regression) | PASS | PASS | (not added) | PASS | PASS |

- **V03 unchanged.** The V03 regression images are the same as v0.3.0: Compact 3,804 B, Fast 6,340 B. `kernels.h` is byte-identical to the HEAD build.
- **Timing.** Pico timing is data-independent within this harness: warm min = warm avg in every row of every log. **This is not a side-channel claim.**

### 9.4 Final comparison table

Unicorn numbers per `map119` permutation. The cycle model is the one in 8.1, and M0 numbers include register clearing.

| Build | R = 8 instructions | R = 8 cycle model | R = 12 instructions | `perm.o` | Image | Spills | Peak packet stack |
|---|--:|--:|--:|--:|--:|--:|--:|
| V03 Compact | 1,015 | 1,355 | 1,519 | 316 B | 3,804 B | 0 | 164 B |
| **Y1 Compact** | 1,248 | 1,574 | 1,864 | 388 B | 3,876 B | 0 | 168 B |
| Y2 Compact | 1,280 | 1,606 | 1,912 | 396 B | 3,884 B | 0 | 168 B |
| V03 Fast | 805 | 1,005 | 1,235 | 2,524 B | 6,340 B | 0 | 168 B |
| **Y1 Fast** | 1,106 | 1,336 | 1,683 | 2,480 B | 6,296 B | 0 | 168 B |
| Y2 Fast | 1,138 | 1,368 | 1,731 | 2,544 B | 6,360 B | 0 | 168 B |
| V03 M4 | 719 | – | 1,096 | 4,252 B | – | 0 | – |
| **Y1 M4** | 948 | – | 1,437 | 5,220 B | – | 0 | – |
| Y2 M4 | 980 | – | 1,485 | 5,412 B | – | 0 | – |

"Spills" means no state word is spilled beyond the fixed map119 frame (Compact 24 B, Fast 32 B, M4 36 B).

Pico RP2040, normal profile, warm minimum in cycles (RAM = XIP in every row). Percentages are against V03 of the same layout.

| Build | open 0 B | work 0 B | private 0 B | open 1,024 B | work 1,024 B | private 1,024 B |
|---|--:|--:|--:|--:|--:|--:|
| V03 Compact | 5,093 | 5,125 | 5,149 | 102,156 | 57,500 | 52,498 |
| **Y1 Compact** | 5,750 (+12.9 %) | 5,782 (+12.8 %) | 5,806 (+12.8 %) | 117,267 (+14.8 %) | 65,165 (+13.3 %) | 60,163 (+14.6 %) |
| Y2 Compact | 5,846 (+14.8 %) | 5,878 (+14.7 %) | 5,902 (+14.6 %) | 119,475 (+17.0 %) | 66,285 (+15.3 %) | 61,283 (+16.7 %) |
| V03 Fast | 3,750 | 3,784 | 3,829 | 77,012 | 41,242 | 39,607 |
| **Y1 Fast** | 4,743 (+26.5 %) | 4,777 (+26.2 %) | 4,822 (+25.9 %) | 99,851 (+29.7 %) | 52,827 (+28.1 %) | 51,192 (+29.2 %) |
| Y2 Fast | 4,839 (+29.0 %) | 4,873 (+28.8 %) | 4,918 (+28.4 %) | 102,059 (+32.5 %) | 53,947 (+30.8 %) | 52,312 (+32.1 %) |

**Cross-check.** The Pico difference for 0 B packets (3 permutations) equals 3× the Unicorn cycle-model difference in every case:

| Comparison | Pico, 0 B | Unicorn model per permutation |
|---|--:|--:|
| Y1 vs V03 Compact | +657 | +219 |
| Y2 vs V03 Compact | +753 | +251 |
| Y1 vs V03 Fast | +993 | +331 |
| Y2 vs V03 Fast | +1,089 | +363 |

The derived estimate of 8.3 (+642 / +738 at 0 B) was 15 cycles too low, because it predates register clearing (+4 instructions per call) and the final Compact schedule.

Fast loses more relative speed than Compact: the extra Y row cost is the same in absolute terms, but V03 Fast relied on the `a' ^ q` shortcut and on full unrolling, which the Y rows do not allow.

### 9.5 Criterion 3 (AJETTU on the numbers above)

**V04_Y1 wins criterion 3.** On criterion 3 (ARMv6-M cycles, code size, 0 spills, register clearing), Y1 is ahead of Y2 in every measured quantity:

- **Pico cycles.** Y2 is 1.7–1.9 % slower than Y1 in Compact and 2.0–2.2 % slower in Fast, for all six functions at both 0 B and 1,024 B.
- **Unicorn.** Y1 needs 32 fewer instructions per R = 8 permutation in Compact, Fast and M4.
- **Code size.** Y1 Compact image is 3,876 B against 3,884 B; Y1 Fast is 6,296 B against 6,360 B; Y1 M4 `perm.o` is 5,220 B against 5,412 B.
- **Spills, clearing, constant-time trace, limits.** These are equal, and both pass.

Criterion 2 was a tie (7.4), so the criterion-3 result decides. **The v0.4 candidate is V04_Y1.** This is a selection under the locked criteria and makes no security claim.

**Cost of the choice against v0.3.0.** Y1 costs +12.8…14.8 % cycles in Compact and +25.9…29.7 % in Fast. The Compact image grows by 72 B; the Fast image shrinks by 44 B.

### 9.6 Same-firmware comparison with Ascon, ChaCha20-Poly1305 and AES-256-GCM (2026-12-24)

**Limitations first.**

- **Competitor binaries come from outside the repository.** They are the byte-identical XIP kernels of experiment 168, from `/mnt/c/Users/kaipl/Documents/Codex/2026-12-15/ku/outputs/kevyt_salaus_168` (its `SHA256SUMS` were checked: `images/{ASCON,CHACHA,AES,expected}.bin` OK). They are not rebuilt or committed. `build_image.py --rivals` refuses them if a hash differs.
- **Expected packets.** The competitors' expected packets come from that experiment's `expected.bin`. `cryptography` is not installed here, so the packets were not recomputed. On the board, every seal output equals them and every open recovers the plaintext. A tampered tag is rejected.
- **Not the same protocol.** Competitors use a 16 B tag; PLAQUE uses 32 B. Ascon uses a 16 B key and nonce; the others use a 32 B key and 12 B nonce. Ascon and ChaCha process the key inside the timed call. AES and PLAQUE use a context prepared outside the timing. Competitors are measured only from XIP.
- **Different operations.** PLAQUE `open_private` needs exclusive access to the destination until the tag is verified. The competitors have no such variant. The comparable row is plain `open`.
- **First attempt EPÄONNISTUI.** All Ascon VERIFY checks failed (logs in `v04_logs/pico_rivals_fail1/`). The cause: the harness copied only the 12 B PLAQUE nonce, while Ascon reads 16 B. The fix is a separate 16 B `rival_iv` (29 i + 3, as in experiment 168). No competitor code or expected value changed.
- **Run count.** Each capture shows 11 PASS lines but only 10 complete blocks; the serial port opened in the middle of the first one. Only the 10 complete blocks are counted.
- **No security claim.** These figures are speed and size only. The competitors are standardised or widely analysed designs; V04_Y1 has only the tests in this file.

**Method.**

- **Code** (commit with this section): `examples/pico/build_image.py --rivals DIR`, `main.c` `#ifdef RIVALS`, `CMakeLists.txt` `PICO_RIVALS`, Makefile suffix `-rivals`.
- **What is shared.** The competitors run in the same firmware and the same run as PLAQUE, with the same `series()`, SysTick calibration, `probe()` stack watermark and fixtures. Their XIP-only rows follow the PLAQUE rows.
- **Default builds unchanged.** They are byte-identical without `PICO_RIVALS`: `build/pico/pico_160.uf2` keeps sha256 `d1a81b93…`, and `pico-fast` keeps `49969d0d…`.
- **Build:**

  ```
  make pico PICO_RIVALS=<exp168 dir> PLAQUE256_V04={,1} PLAQUE256_M0_FAST={OFF,ON}
  ```

  Log `pico_rivals_build.txt`.
- **Run:**

  ```
  PICO_READ=90 cryptanalysis/v04_m0/pico_measure.sh cryptanalysis/v04_logs/pico_rivals v03_compact=build/pico-rivals/pico_160.uf2 v03_fast=build/pico-fast-rivals/pico_160.uf2 y1_compact=build/pico-v04y1-rivals/pico_160.uf2 y1_fast=build/pico-fast-v04y1-rivals/pico_160.uf2
  ```

  Log `pico_rivals_run.txt`.
- **Table:**

  ```
  python3 cryptanalysis/v04_m0/pico_table.py cryptanalysis/v04_logs/pico_rivals v03_compact v03_fast y1_compact y1_fast
  ```

  Output `pico_rivals_table.txt`.
- **UF2 sha256:**
  - V03 Compact `9cb67f09…`
  - V03 Fast `76860130…`
  - Y1 Compact `4e1f98d1…`
  - Y1 Fast `e022e64e…`

**Repeatability (AJETTU).**

- **Competitors.** In all four images, every competitor warm minimum is identical: 3 × 7 lengths × seal/open, min = max over 10 runs. Each equals the experiment 168 value in `benchmarks/rp2040_168.csv`.
- **PLAQUE.** Every PLAQUE warm minimum equals the 9.4 run: same functions, lengths and values.

RP2040 at 125 MHz, warm XIP minimum in cycles, same firmware and same run. AAD is 16 B.

| Implementation | open 0 B | open 1,024 B | seal 0 B | seal 1,024 B | Code | Stack (open) |
|---|--:|--:|--:|--:|--:|--:|
| **V04_Y1 Fast** `open_private` | 4,822 | 51,192 | – | – | 6,296 B | 168 B |
| **V04_Y1 Fast** `open` | 4,743 | 99,851 | – | – | 6,296 B | 160 B |
| **V04_Y1 Compact** `open_private` | 5,806 | 60,163 | – | – | 3,876 B | 168 B |
| **V04_Y1 Compact** `open` | 5,750 | 117,267 | – | – | 3,876 B | 160 B |
| V03 Fast `open_private` | 3,829 | 39,607 | – | – | 6,340 B | 168 B |
| V03 Compact `open` | 5,093 | 102,156 | – | – | 3,804 B | 156 B |
| Ascon-AEAD128 (ascon-c ARMv6-M) | 7,551 | 111,921 | 7,523 | 111,065 | 2,732 B | 172 B |
| ChaCha20-Poly1305 (Monocypher IETF) | 10,300 | 154,690 | 10,105 | 154,495 | 3,276 B | 716 B |
| AES-256-GCM (BearSSL aes_ct + ghash_ctmul32) | 18,936 | 578,683 | 18,681 | 578,423 | 4,880 B | 628 B |

PLAQUE seal is not timed by this harness (EI AJETTU).

Speed ratios: competitor cycles divided by V04_Y1 cycles, open at 0 B / 1,024 B.

| V04_Y1 | Ascon | ChaCha-Poly | AES-GCM |
|---|--:|--:|--:|
| Fast `open_private` | 1.57 / 2.19 | 2.14 / 3.02 | 3.93 / 11.30 |
| Fast `open` | 1.59 / 1.12 | 2.17 / 1.55 | 3.99 / 5.80 |
| Compact `open_private` | 1.30 / 1.86 | 1.77 / 2.57 | 3.26 / 9.62 |
| Compact `open` | 1.31 / **0.95** | 1.79 / 1.32 | 3.29 / 4.93 |

**Reading (no security claim).**

- **Against Ascon.** V04_Y1 is faster than Ascon-AEAD128 in every measured open row except one: Compact plain `open` at 1,024 B, which is 5 % slower (117,267 vs 111,921). V03 Compact was faster there (102,156).
- **Against ChaCha and AES.** V04_Y1 is faster than ChaCha20-Poly1305 and AES-256-GCM in every row.
- **Code size.** Y1 Compact is larger than Ascon and ChaCha, and smaller than AES-GCM.
- **Stack.** Y1 uses less stack than all three competitors. The comparison excludes interrupt frames, as in the README.

## 10. V04_Y2_XOR: criterion 1, 3R SAC, 4R DL and Pico (2026-12-24)

**Candidate (user request).** V04_Y2 with the c-update `c1 = (c0 + rev32(b1)) ^ a1`. The inverse is `c0 = (c1 ^ a1) - rev32(b1)`; everything else is V04_Y2.

### 10.1 Errors and limitations (reported first)

- **"0 extra cycles" does not hold in these implementations.**
  - Compact: the Y2 code adds `a'` into `c` early and parks `c + a'` in `r8`. With XOR, `c` and `a'` must be kept apart. The cheapest found form computes `a' = (k + a') - k` again: **+1 instruction per row**, +32 per R = 8 permutation.
  - Fast: +1 in rows 0 and 1, +0 in rows 2 and 3 (row 3 of an out round uses the dead `r2`). That is **+16 per R = 8 permutation**.
  - Measured on the Pico, Y2_XOR is slower than Y2 by exactly these amounts (10.5).
- **One run before the commit.** The `bij` check of V04_Y2_XOR was run once before the harness commit `444f8e2`, as a sanity check with no log. All logged runs below come from the committed harness (sha256 `a3e6e7fd…34b85280`).
- **The locked thresholds are not the exact Bonferroni values.** They are applied as given. The program also prints the exact 1 % two-sided Bonferroni z:
  - sac3: locked |z| ≤ 5.6; exact value 5.50 for 262,144 cells.
  - dl4: locked |z| ≤ 5.0; exact value 4.11 for 256 cells. V04_Y2 (4.17) exceeds the exact value but stays under the locked limit.
- **sac3 and dl4 are new tests.** They were added with their definitions committed before any run, at the user's request on 2026-12-24. They are not part of criteria 1–3. How they enter the selection is not defined (decision for the user).
- **PractRand.** One "mildly suspicious" result at 4 GiB: `[Low16/64]DC6-9x1Bytes-1`, p = 1 − 2.2e-4. This is not a FAIL.
- **Not run (EI AJETTU):**
  - V04_Y2_XOR Cortex-M4: no core. `src/v04/plaque256_m4_v04.S` accepts 1 and 2 only.
  - The SAC and byte-dependency tests of section 1.1, and the random DDT.
- **Build timing.** The Pico images were built from the working tree just before the implementation commit `90f37ef`. The tracked files were identical, and `git status` showed no tracked change after the commit.
- **No security claim.**

### 10.2 Commands, code and logs

- **Harness** (`444f8e2`): `cryptanalysis/v04_redteam.c`, with V04_Y2_XOR, `sac3` and `dl4`.
  - Before any logged run, V03, V04_A, V04_ADCS, V04_Y1 and V04_Y2 were checked against the previous version (HEAD~). They give byte-identical 1 MiB `stream` output, and identical `bij`, `peel`, `zerosum` and `cube20` output.
- **Series.** For V04_Y2_XOR:

  ```
  v04_redteam {bij,peel,init,impdiff,idcheck,zerosum,cube20,dl,sac3,dl4} V04_Y2_XOR
  ```

  For V03, V04_Y1 and V04_Y2:

  ```
  v04_redteam {sac3,dl4} {V03,V04_Y1,V04_Y2}
  ```

  PractRand:

  ```
  v04_redteam stream V04_Y2_XOR 4 5368709120 | RNG_test stdin64 -tlmin 256MB -tlmax 4GB
  ```

  Logs: `y2x_<test>_<variant>.txt`, `practrand_V04_Y2_XOR_r4.txt`, `y2x_series.txt` (all rc 0). Seed `0x20261224`.
- **Implementation** (`90f37ef`), selected with `PLAQUE256_V04=3`:
  - `gen_compact.py V04_Y2_XOR` → `src/v04/plaque256_compact_y3.inc`;
  - `src/v04/plaque256_fast_v04.inc`;
  - `ref_v04.py`, `measure.py`, `check_v04.py`, `build_image.py`, `CMakeLists.txt`, `Makefile`.
- **Unicorn checks.** `make -B m0 | m0-fast PLAQUE256_V04=3`, logs `check_m0_y2x.txt`, `check_m0fast_y2x.txt`.
- **Regression.** `PLAQUE256_V04=2` and V03 give the same images as before. Y2: Compact `1ae9b40d…`, Fast `0f32e2c9…`. V03: Compact `3ffe327c…`, Fast `26d926a9…`. Logs `regress2_*.txt`.
- **Pico build** (`pico_y2x_build.txt`):

  ```
  make pico PLAQUE256_V04={,3} PLAQUE256_M0_FAST={OFF,ON} PICO_PROFILE={normal,extra_safe}
  ```

- **Pico run:**

  ```
  cryptanalysis/v04_m0/pico_measure.sh cryptanalysis/v04_logs/pico_y2x <8 images>
  ```

  Logs `pico_y2x_run.txt`, `pico_y2x/`. Table: `pico_table.py` → `pico_y2x_table.txt`.

### 10.3 Criterion 1 and the new tests (all AJETTU)

| Test | Criterion | V04_Y2_XOR |
|---|---|---|
| Bijectivity: 10^5 rows both ways, 10^5 states, 1,000 + 1,000 targeted | 0 | pass, 0 / 0 / 0, targeted 0 / 0 |
| 1 2R peel, tag and KS | > 0.5225 | pass: 0 S_{R-1} words, no relation (structural, as in 7.3) |
| 2 4R init, 4,560 × 10^5 | Poisson vs 2^-20 | pass: 14 hits (null 12.74), (63, 95) 0 |
| 3 6R impdiff + idcheck | contradiction / Pr=1 at t ≥ 3 | pass: 0 contradictions; Pr=1 t = 1..6: 8238, 174, 0, 0, 0, 0 (as Y2); model check 1,504 classes, 0 mismatches |
| 4a 8R inside-out | see header | pass, max \|z\| 2.21 |
| 4b PractRand R = 4, 4 GiB | FAIL by 4 GiB | pass (one "mildly suspicious" at 4 GiB) |
| 4c DL MSB pair R = 4 / 5 | > 5.0 sd at R = 5 | pass, 4.50 / 4.49 (null median max 4.39) |
| 4d 20D cube | ranking | R_noise 3 (R = 3 max \|z\| 1.06) |

**Criterion 1: V04_Y2_XOR passes.**

3R SAC and 4R DL, run on all four variants for comparison:

| Variant | sac3 max \|z\| | sac3 cells > 5.6 | sac3 cells p ∈ {0, 1} | sac3 | dl4 max \|z\| | dl4 |
|---|--:|--:|--:|---|--:|---|
| V03 | 256.00 | 8,237 | 4,948 | **FAIL** | 3.74 | PASS |
| V04_Y1 | 237.01 | 3,630 | 0 | **FAIL** | 2.89 | PASS |
| V04_Y2 | 4.66 | 0 | 0 | PASS | 4.17 | PASS |
| **V04_Y2_XOR** | 5.05 | 0 | 0 | **PASS** | 2.89 | **PASS** |

- **sac3 location.** The largest V04_Y1 cell is input w13 bit 3 → output w2 bit 28.
- **Y1 now fails a test.** V04_Y1 is the criterion-3 winner of 9.5, and it fails the new 3R SAC. Under the locked criteria 1–3 the selection of 9.5 is unchanged. Whether sac3 should become a criterion is the user's decision (not done here).

### 10.4 Implementation checks (AJETTU, ALL PASS)

All of these passed for both Compact and Fast:

- `ref_v04` equals `v04_redteam stream` at R = 8 and 12.
- The Compact `.inc` equals the generator output.
- 1,024 states at R = 8 and 12 are bit-exact against the reference.
- PC and memory-address traces are identical over 16 inputs at R = 8 and 12.
- `r1..r3, ip, lr` are 0 at return.
- The packet, empty-packet, boundary and stack tests pass, with stack [160, 168, 168] B.

| Build | R = 8 instructions | R = 8 cycle model | R = 12 instructions | R = 12 cycle model | Image |
|---|--:|--:|--:|--:|--:|
| Y2 Compact | 1,280 | 1,606 | 1,912 | 2,394 | 3,884 B |
| **Y2_XOR Compact** | 1,312 | 1,638 | 1,960 | 2,442 | 3,892 B |
| Y2 Fast | 1,138 | 1,368 | 1,731 | 2,100 | 6,360 B |
| **Y2_XOR Fast** | 1,154 | 1,384 | 1,755 | 2,124 | 6,392 B |

### 10.5 Pico RP2040 (AJETTU, 8 images, 17–19 complete PASS runs each, warm min = max, RAM = XIP)

Warm minimum in cycles, with the change against V03 of the same layout and profile.

| Build | open 0 B | work 0 B | private 0 B | open 1,024 B | work 1,024 B | private 1,024 B |
|---|--:|--:|--:|--:|--:|--:|
| V03 Compact normal | 5,093 | 5,125 | 5,149 | 102,156 | 57,500 | 52,498 |
| **Y2_XOR Compact normal** | 5,942 (+16.7 %) | 5,974 (+16.6 %) | 5,998 (+16.5 %) | 121,683 (+19.1 %) | 67,405 (+17.2 %) | 62,403 (+18.9 %) |
| V03 Compact extra_safe | 7,085 | 7,117 | 7,141 | 147,972 | 80,740 | 75,738 |
| **Y2_XOR Compact extra_safe** | 8,342 (+17.7 %) | 8,374 (+17.7 %) | 8,398 (+17.6 %) | 176,883 (+19.5 %) | 95,405 (+18.2 %) | 90,403 (+19.4 %) |
| V03 Fast normal | 3,750 | 3,784 | 3,829 | 77,012 | 41,242 | 39,607 |
| **Y2_XOR Fast normal** | 4,887 (+30.3 %) | 4,921 (+30.0 %) | 4,966 (+29.7 %) | 103,163 (+34.0 %) | 54,507 (+32.2 %) | 52,872 (+33.5 %) |
| V03 Fast extra_safe | 5,426 | 5,460 | 5,505 | 115,581 | 60,806 | 59,171 |
| **Y2_XOR Fast extra_safe** | 7,106 (+31.0 %) | 7,140 (+30.8 %) | 7,185 (+30.5 %) | 154,221 (+33.4 %) | 80,406 (+32.2 %) | 78,771 (+33.1 %) |

**Cross-checks.**

- **Against the Unicorn model.** Normal profile, 0 B private, 3 permutations: the Pico difference equals 3 × the Unicorn cycle-model difference. Compact +849 = 3 × (1,638 − 1,355); Fast +1,137 = 3 × (1,384 − 1,005).
- **Against Y2 (9.4).** Normal profile, 0 B private:
  - Compact: 5,902 → 5,998 = +96 = 3 × 32;
  - Fast: 4,918 → 4,966 = +48 = 3 × 16;
  - at 1,024 B private, Compact is +1.8 % and Fast +1.1 % against Y2.
- **Against Y1 (9.4).** Normal profile, private: Y2_XOR is 3.3 % (Compact) and 3.0 % (Fast) slower at 0 B, and 3.7 % and 3.3 % slower at 1,024 B.
- **Images.** Y2_XOR images are 3,892 B (Compact) and 6,392 B (Fast), under the 4,150 / 6,700 B limits. Peak stack is 168 B, at the limit.
- **UF2 sha256.** In `pico_y2x/*.uf2.sha256`. V03 normal is unchanged: `d1a81b93…`, `49969d0d…`.

### 10.6 dl4 through the final routing: dl4r (AJETTU, 2026-12-24)

**Why the first dl4 missed the second round's result.** `dl4` (10.3) took the output triples (w4j, w4j+1, w4j+2). After the final routing `new[i] = old[ORDER[i]]`, those words come from different rows. Row j's (a, b, c) of the last round are output words (w INV[4j], w INV[4j+1], w INV[4j+2]):

| Row | (a, b, c) |
|--:|---|
| 0 | (w10, w7, w1) |
| 1 | (w6, w11, w13) |
| 2 | (w2, w15, w9) |
| 3 | (w14, w3, w5) |

The user's mapping is confirmed against `ORDER` in the harness.

**Method.**

- **Test.** `dl4r` was added in commit `7ef655b` (sha256 `b613e89f…9e4a9`), with its definition committed before the first run. It uses dw1 = 0x00000001, N = 2^22 and R = 4, with two masks per row:
  - M1, the dl4 shape: `c[t] ^ b[(t+24)&31] ^ a[t]`;
  - M2: `c[t] ^ b[t] ^ a[t]`.

  The wording "w13 ^ w11 ^ w6" allowed both readings, so both were fixed before running.
- **Limit.** The dl4 limit |z| ≤ 5.0 is reported; the exact 1 % Bonferroni value is 4.11. dl4r is not a criterion.
- **Command:**

  ```
  v04_redteam dl4r {V03,V04_Y1,V04_Y2,V04_Y2_XOR}
  ```

  Logs `dl4r_<variant>.txt`, seed `0x20261224`.

| Variant | M1 max \|z\| (row, bit) | M1 cells > 5.0 | M2 max \|z\| | M2 cells > 5.0 | dl4r |
|---|--:|--:|--:|--:|---|
| V03 | 2.81 (1, 26) | 0 / 128 | 2.86 | 0 / 128 | PASS |
| V04_Y1 | **753.56** (1, 0) | **16 / 128** | 2.56 | 0 / 128 | **FAIL** |
| V04_Y2 | 2.37 (2, 27) | 0 / 128 | 2.81 | 0 / 128 | PASS |
| V04_Y2_XOR | 3.10 (2, 16) | 0 / 128 | 3.64 | 0 / 128 | PASS |

**Agreement with the second red-team round.** V04_Y1 M1 row 1 bit 0 is the mask w13[0] ^ w11[24] ^ w6[0]. Its z = 753.56 at N = 2^22 is a correlation of 2 z / sqrt(N) = 0.368. The second red-team round reported |corr| 0.3673 (z 1,063.8 at N = 2^23 = 0.3673 × sqrt(2^23)), so the two agree. The difference from dl4 in 10.3 is only the word mapping: dl4's mask mixed words of different rows.

## 11. Criterion change and winner (2026-12-24)

### 11.1 Criterion change (dated record)

- **Date:** 2026-12-24.
- **Decided by:** the user.
- **Change:** `sac3` (definition in the `v04_redteam.c` header, commit `444f8e2`: 512 × 512 cells, 2^16 states per bit, FAIL if any |z| > 5.6) becomes part of **criterion 1**.
- **Reason:** V04_Y1 fails the 3R SAC. It has max |z| 237.01, and 3,630 / 262,144 cells are over the limit (10.3).
- **Order of events:** the change was made after the results were seen. Criteria 2 and 3, their thresholds, the constants (rc base 65, T_TAB, PHI) and the seed are unchanged.
- **Not changed:** `dl4` and `dl4r` stay reporting tests and are not criteria. V04_Y1 also fails dl4r; this does not change the outcome, because V04_Y1 already fails criterion 1 on sac3.
- **Untested candidates:** V04_A, V04_B, V04_C and V04_ADCS failed criterion 1 earlier and were not run on sac3.
- **Control:** V03 (v0.3.0) also fails sac3, with 8,237 cells over the limit and 4,948 cells with p in {0, 1}. V03 is the control and is not a candidate.

### 11.2 Selection under the changed criteria

- **Criterion 1** (bijectivity, attacks 1–4 and sac3) has two passes:
  - V04_Y2 (7.2 and 10.3);
  - V04_Y2_XOR (10.3).

  V04_Y1 fails (sac3).
- **Criterion 2** is a tie: both have the 20D cube R_noise 3 (7.2, 10.3).
- **Criterion 3** (ARMv6-M cycles, code size, 0 spills, register clearing) goes to **V04_Y2**. Spills, register clearing, the constant-time trace and the limits are equal for both. V04_Y2 is faster and smaller in every measured quantity:

  | Measure | V04_Y2 | V04_Y2_XOR | V04_Y2_XOR vs Y2 | Source |
  |---|--:|--:|--:|---|
  | Pico Compact normal, private 0 B | 5,902 | 5,998 | +1.6 % | 9.4, 10.5 |
  | Pico Compact normal, private 1,024 B | 61,283 | 62,403 | +1.8 % | 9.4, 10.5 |
  | Pico Fast normal, private 0 B | 4,918 | 4,966 | +1.0 % | 9.4, 10.5 |
  | Pico Fast normal, private 1,024 B | 52,312 | 52,872 | +1.1 % | 9.4, 10.5 |
  | Unicorn cycle model per R = 8 permutation, Compact | 1,606 | 1,638 | +32 | 10.4 |
  | Unicorn cycle model per R = 8 permutation, Fast | 1,368 | 1,384 | +16 | 10.4 |
  | Image, Compact | 3,884 B | 3,892 B | +8 B | 10.4 |
  | Image, Fast | 6,360 B | 6,392 B | +32 B | 10.4 |

  Pico cycles in the table are warm minima.

**The winner under the locked criteria, as changed in 11.1, is V04_Y2.** This supersedes the V04_Y1 selection of 9.5.

- **PractRand is not a criterion.** V04_Y2 shows no PractRand anomaly by 4 GiB, while V04_Y2_XOR shows one "mildly suspicious" result at 4 GiB. This is an observation only: as in 7.4, the locked criteria do not define reading a PractRand anomaly as a margin.
- **No security claim.** This is a selection under the stated tests.

**Status.** V04_Y2 has Compact and Fast M0 cores and an M4 core (`src/v04`, `PLAQUE256_V04=2`). All were checked in Unicorn, and the M0 cores were measured on the Pico (9.3–9.4). Integration into `src/` and `ref/` has not started.

**Update (2026-12-24).** V04_Y2 was integrated as the v0.4.0 row in `c53f773` (`src/v04` removed). Board measurements of the final images are in `benchmarks/rp2040_v040.csv` (`3243ac4`). The tests on the final permutation are in [CRYPTANALYSIS.md section 9](../CRYPTANALYSIS.md#9-v040-final-permutation-v04_y2).
