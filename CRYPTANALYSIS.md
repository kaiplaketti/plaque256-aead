# PLAQUE-256 cryptanalysis · Experiment 159

[Specification](SPEC.md) · [Build and measurement guide](README.md) · [License](LICENSE)

**v0.4.0:** see [section 9](#9-v040-final-permutation-v04_y2) for the row selection and the tests on the final v0.4.0 permutation. **v0.3.0:** see [section 8](#8-v030-routing-final-and-initialization-experiments) for the routing, final and initialization experiments behind the v0.3.0 parameters. Sections 1–7 cover v0.1.0 and v0.2.0.

Experiment 159 evaluates the algebraic degree, differential and parity
diffusion, and wordwise boomerang behavior of the eight-round `map119`
permutation used in PLAQUE-256 `v0.1.0`. The same 696-byte Thumb-1 core
and packet format remain in `v0.1.1` after Experiments 160–167, so these
permutation measurements still apply. Later work changes Cortex-M0
calling, state reuse and context layout; it does not change `map119`,
the KAT vectors or the claims below. The project uses its own
statistical and algebraic test harnesses for these measurements.
These results do not constitute an independent security audit or establish
suitability for production use. PLAQUE-256 remains experimental research
software. See the status notice in [README.md](README.md).

## 1. Scope and test setup

The standalone C harnesses in `cryptanalysis/` test the exact 512-bit
`map119` round function and routing defined in [SPEC.md, section 2](SPEC.md#2-the-512-bit-v2_c-countdown-permutation).
Both programs use fixed SplitMix64 seeds, 16-byte aligned 32-bit words and
OpenMP for parallel execution. No external cryptographic libraries or
temporary file paths are required.

| Program | Purpose | Sample budget |
|---|---|---:|
| `cryptanalysis/koe159_verify.c` | Cube control (`d = 24`), exact `phi^-1` lattice and parity test, wordwise boomerang and random control | 16 cubes per round count; 500M pairs per round count; 1B pairs per boomerang mode |
| `cryptanalysis/koe159_overnight.c` | Extended cube (`d = 28`), 2B-pair differential lattice and 2B-pair boomerang run | 16 cubes of size `2^28` per round count; 2B pairs per configuration |

For differential bias measurements, the reported statistic is the maximum
absolute deviation from `0.5` across all 512 output bits (or the 32 word
parities). The decision threshold is four and a half standard deviations,
`4.5 / (2 * sqrt(N))`. For the wordwise boomerang test, an input MSB
difference (`0x80000000` in word `w0`) is propagated forward `r` rounds,
flipped again in `w0`, and inverted `r` rounds. A hit at word `w0` requires
the returned difference to equal `0x80000000`; at words `w1..w15` a hit is a
zero difference after inversion. Under a uniform random permutation the
probability of a single 32-bit word hit is `2^-32`, giving an expected count
of `N / 2^32 = 0.2328` per word (`3.725` across all 16 words) at `N = 10^9`.

## 2. Build and run

On Linux or WSL with GCC and OpenMP, from the repository root:

```sh
gcc -O3 -march=native -fopenmp cryptanalysis/koe159_verify.c -lm -o cryptanalysis/koe159_verify
./cryptanalysis/koe159_verify
```

The extended run uses the same flags:

```sh
gcc -O3 -march=native -fopenmp cryptanalysis/koe159_overnight.c -lm -o cryptanalysis/koe159_overnight
./cryptanalysis/koe159_overnight
```

The original recorded runs used 16 OpenMP threads on x86-64 (GCC 13.3.0).
The extended overnight run completed in 1,158.6 s. Because thread-local
seeds depend on `omp_get_thread_num()`, reproducing identical sample counts
requires the same OpenMP thread count and static loop schedule. Compiled
binaries and `cryptanalysis/*.log` files are excluded by `.gitignore`.

## 3. Algebraic degree: cube summation tests

For a cube of dimension `d`, the test XORs the 512-bit permutation outputs
over all `2^d` input assignments and counts how many of the 16 random
cubes per round count produce an all-zero 64-byte sum. A zero sum indicates
that the cube's output polynomial has degree below `d` in all 512 bits.

### Positive control (`koe159_verify`, `d = 24`, `2^24` inputs per cube)

| Rounds | Zero sums | Interpretation |
|---:|---:|---|
| 1 | 16 / 16 | Low algebraic degree (< 24) |
| 2 | 16 / 16 | Degree still below 24 |
| 3 | 0 / 16 | Algebraic degree exceeds 24 |
| 4 | 0 / 16 | Algebraic degree exceeds 24 |
| 5 | 0 / 16 | Algebraic degree exceeds 24 |

### Extended run (`koe159_overnight`, `d = 28`, `2^28` inputs per cube)

| Rounds | Zero sums | Elapsed | Lower bound |
|---:|---:|---:|---|
| 5 | 0 / 16 | 46.4 s | Degree > 28 |
| 6 | 0 / 16 | 83.3 s | Degree > 28 |
| 7 | 0 / 16 | 84.2 s | Degree > 28 |
| 8 | 0 / 16 | 52.1 s | Degree > 28 |

No zero-sum cube was observed at rounds 5 through 8 for `d = 28`. This is a
lower-bound observation over 16 random cubes per round count, not an exact
algebraic-degree proof.

## 4. Differential and parity diffusion (exact `phi^-1`)

`koe159_verify` adds the exact modular inverse of the multiplier modulo
`2^32` (`phi^-1 = 0x144cbc89`, verified by `0x9E3779B9 * 0x144CBC89 = 1`)
to input word `w0` of the second state in each pair. With `N = 500,000,000`
pairs, the `4.5σ` threshold is `0.000101`.

| Rounds | `max_bit` | Bits over threshold | `max_par55` | `max_parAA` | Parities over threshold |
|---:|---:|---:|---:|---:|---:|
| 5 | 0.000431 | 25 / 512 | 0.000993 | 0.000996 | 4 / 32 |
| 6 | 0.000089 | 0 / 512 | 0.000036 | 0.000049 | 0 / 32 |
| 7 | 0.000065 | 0 / 512 | 0.000045 | 0.000049 | 0 / 32 |
| 8 | 0.000079 | 0 / 512 | 0.000048 | 0.000064 | 0 / 32 |

At five rounds, single-bit biases reach roughly four times the threshold and
the alternating output masks (`0x55555555` and `0xAAAAAAAA`) show residual
parity bias. By six rounds all 512 bit biases and all 32 parity biases fall
below the `4.5σ` threshold and remain there through round 8.

In the extended 2-billion-pair run (`4.5σ` threshold `0.0000503`), none of
the four tested input differences — MSB XOR (`0x80000000`), two approximate
`phi^-1` additive differences (`0x144113d9` for `e = 1` and `0x04220181`
for `e = 6`), or alternating mask XOR (`0x55555555`) — exceeded the
threshold at rounds 6–8 (0 / 512 bits for every case; worst bias `0.0000470`
at round 6).

## 5. Wordwise boomerang and random control

The table reports per-word hit counts from `koe159_verify` at `N = 10^9`
pairs (expected count `0.2328` per 32-bit word). Only nonzero words are
listed; all omitted words had zero hits.

| Configuration | Nonzero word counts | Total hits | Observation |
|---|---|---:|---|
| `r = 6` | `w11 = 31,261,685`, `w9 = 180,346`, `w3 = 8,436`, `w8 = 1,648`, `w13 = 1,531` (and smaller residuals in remaining words) | > 31.45M | Strong structural signal concentrated in `w11` and `w9` |
| `r = 7` | `w0 = 1`, `w3 = 1`, `w9 = 2`, `w11 = 1`, `w12 = 1`, `w15 = 3` | 9 | Attenuated to the random noise floor |
| `r = 8` | `w7 = 1`, `w10 = 2`, `w11 = 1`, `w12 = 1`, `w15 = 1` | 6 | Indistinguishable from the random control |
| Random control | `w3 = 1`, `w4 = 1` | 2 | Independent random 32-bit state words |

The random control replaces the forward/inverted pair with independent
random words before the inverse rounds. Its total of 2 hits against an
expectation of 3.73 across 16 words illustrates the sampling noise at
`N = 10^9`. Round 6 exhibits a large boomerang return in `w11`
(approximately 134 million times the random expectation), whereas round 7
shows no such pattern and round 8 matches the random
control.

The 2-billion-pair extended run (`koe159_overnight`, expected `0.4657` per
word, `7.45` across 16 words) corroborates this sharp transition: round 6
returned 46 hits in `w0` and 62,929,529 hits across `w1..w15`, while round 7
returned 0 in `w0` and 20 across `w1..w15`, and round 8 returned 1 in `w0`
and 7 across `w1..w15`.

## 6. Conclusions and `v0.2.0` direction

In the eight-round `map119` permutation of PLAQUE-256 `v0.1.0`, the
six-round wordwise boomerang distinguisher attenuates to the statistical
noise floor by round seven, and differential/parity biases fall below the
`4.5σ` threshold from round six onward in these tests. Full eight-round
`map119` retains a two-round margin over the observed round-6 boomerang
signal, but the margin is narrow and these negative statistical results do
not rule out other cryptanalytic techniques or key/nonce-recovery attacks
against the full AEAD construction.

This narrow margin directly informs the planned PLAQUE-256 `v0.2.0`
profile, which increases the permutation to 12 rounds in three four-round
passes (`4+4+4`). The additional four-round pass is intended to widen
the gap between the reduced-round distinguishers observed here and the
full permutation before any production security claims are considered.

## 7. Experiment 164: v0.2.0 full audit (summary)

The released v0.2.0 dual profile (`normal` = 8 rounds, `extra_safe` =
12 rounds) was audited end to end; see
[`cryptanalysis/EXP164_V020_AUDIT.md`](cryptanalysis/EXP164_V020_AUDIT.md)
for methods and full tables.

- **Boomerang:** 60 chunks, `N = 2×10^9` per configuration
  (R8/R12 × MSB/LSB/`0xdeadbeef`): zero full-state returns, per-word
  maximum 2 against expectation 0.4657/word (99 % Poisson `[0, 3]`).
  No signal at either profile, consistent with the round-6 signal
  above attenuating by round 7.
- **Diffusion:** `N = 10^9`; max bit bias 0.0000477 (R8) /
  0.0000533 (R12), 0/512 bits and 0/32 parities over the `4.5σ`
  threshold.
- **SAC / integral:** SAC means 0.500004 (R8) / 0.500002 (R12) with
  over-threshold counts matching the null expectation; integral
  `d = 16` zero-sum bits 239–263/512 (null ≈ 256).
- **PractRand:** AEAD ciphertext clean to 4 GiB for both profiles
  (one non-persisting "mildly suspicious" result for R8 at 1 GiB).
- **dudect:** `N = 10^6`/class, three runs; no reproducible
  `|t| > 4.5` cell.
- **Cortex-M0 RAM (Unicorn):** static RAM 0; Compact stack max
  160 bytes and Fast library max 168 bytes on GCC 15.2.1, but the
  Fast LTO packet image reaches 176 bytes on `open_private`,
  exceeding the 168-byte budget by 8 bytes with that compiler. The
  bound is toolchain-sensitive and should be re-verified per
  deployment compiler.

## 8. v0.3.0 routing, final and initialization experiments

This section summarizes the committed results of
[`cryptanalysis/v03_routing/HANDOFF_REPORT_2026-12-23.md`](cryptanalysis/v03_routing/HANDOFF_REPORT_2026-12-23.md)
(cited as §n below), which gives every command, seed, commit and log. The
raw logs under `cryptanalysis/v03_routing/logs/` were removed from the
release tree; they remain in the git history at commit `d3470bc`. The
experiments use the project's own GPU and CPU harnesses on the raw
permutation or the v0.3 initialization pipeline. They are statistical
tests at the stated sample sizes. **They are not a security proof, do not
establish a security margin and do not replace independent review.**
Sections 1–7 above concern v0.1.0 and v0.2.0 and still describe those
formats.

### 8.1 Phase 1: routing `g2_best`

The owner locked the v0.3.0 routing on 2026-12-23 (§15):
`ORDER = (7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9)`. The report itself
gives raw criterion inputs only and takes no gate decision (§10).
Boomerang aggregates count wordwise returns over 16 × 16 (wd, wn)
difference pairs; the ideal aggregate at `N = 2e7` is about 19.1 (§4).

| Input | `g2_best` | Source |
|---|---|---|
| P1: r5, `N = 2e7`, MSB aggregate, seeds 201 / 202 / 203 | 13 / 18 / 22 | §4 (T5) |
| P1: r5, `N = 2e7`, random-bit aggregate | 21 / 19 / 19 | §4 |
| P2: PractRand 0.96, r4, 4 GiB (new koe164 `perm` stream definition) | 2 × "unusual" (256 and 512 MiB), no anomaly at 1–4 GiB; the control routing failed at 256 MiB | §13 |
| P3: r4 / r5 mean output weight; MSB words | 256.0009 / 256.0014; 6 / 0 | §9 |
| P4: clusters of ≥ 8 words, r5, `N = 2e7` | 0 / 0 / 0 | §4 |
| P5: anchors | pass with the new repository anchor (§1.1.3) | §3 |
| J1: r4 MSB median / random-bit median | 474 / 65 | §4 |
| J2: clusters of ≥ 8 words, r4, MSB and random bit | 0 / 0 / 0 and 0 / 0 / 0 | §4 |
| J3: orbit max/min of medians, original constants, `N = 2e6` | 3.0 | §5 (T1) |
| J3 (restricted): one member × 8 constant cases, max/min; ≥ 8 clusters | 1.47; 0 | §12 |

J3 was run only partly: the whole orbit with the original constants and
all eight constant cases for a single member (§10).

**Pre-registered T3 test `i2 = 0` (H1–H3, §14).** The hypotheses and
decision rules were committed before any run (commit 61d0363); runs used
r4, MSB, seeds 401–403.

| Hypothesis | Result | Decision |
|---|---|---|
| H1: ≥ 95 % of new ≥ 8-word clusters have `i2 = 0` | g4 114/114, cand1 118/118 (100 %) | SUPPORTED |
| H2: conditioned / unconditioned cluster rate 16–64, 0 clusters with `i2 ≠ 0` | ratios 31.4 (g4) and 33.9 (cand1); 0 clusters with `i2 ≠ 0` | SUPPORTED |
| H3: `g2_best` has 0 clusters on every seed, conditioned on `i2 = 0` | 0 / 0 / 0 | SUPPORTED |

Not pre-registered: conditioning on `i2 = 0` raises the `g2_best`
aggregate to 827–874 (ideal about 1.9) with 108–123 four-word quartets
per seed. The report records this as an observation, not a tested
hypothesis.

### 8.2 Phase 2: final permutation and the 256-bit tag

F1 (zero returns, `N = 2^32` per difference, seed 501) and F2 (bit bias,
`N = 1e8`, seed 511) measure differences in the tag words `w8..w15` of
the raw permutation after a one-bit difference in the rate words
`w0..w7`; the key cancels (§16). The rules were committed before any run
(commit 9b62fea). `k = 1..7` are prefixes of `map119_8` (rounds
`r = 7..8−k`), not `map119_k`.

| Routing | R_noise (monotone / non-monotone) | Exact confirmation (F1 seed 503, F2 seed 513) | Option A (memo 4.2) |
|---|---|---|---|
| `g2_best` | 4 / 4 | `map119_4`: 0 F1 cells ≥ 12, 0 F2 bits over 5.5σ; CONFIRMED | not refuted |
| current (v0.2 routing, control) | 5 / 5 | `map119_5`: 0 / 0; CONFIRMED | not refuted |

Exact `map119_8` (option A) and `map119_12` (option C) are in the noise
for both routings. "Not refuted" is not evidence for option A, and
R_noise is the noise boundary of these two tests with the chosen
differences, not a security margin. Option D, Hamming-weight-2
differences and `k = 9..11` were not run. v0.3.0 uses option A, a single
`step(0x76)`, by owner decision.

### 8.3 Phase 3: initialization ablation

K1 nonce cubes (seed 601), K2 nonce differentials (`N = 1e7`, seed 611)
and diagnostic K3 related-key differences (`N = 1e7`, seed 621) were run
for 61 configurations per routing (§17, rules committed in 00cf8ed).
Initialization `a` is the number of rounds in `step(0x71)`; `b` is the
number of rounds in `step(0x74)`.

| Gate (evaluated on `g2_best`) | Result | Consequence for v0.3.0 |
|---|---|---|
| 4.3 combined initialization (V0, b = 8, a = 2..8) | PASS | single `step(0x71)` (tested for a = 2..8; a = 12 was not run) |
| 4.4 pre-mix (V0 vs. V1) | difference at a = 1, b = 2 | pre-mix kept |
| 4.5 zero words (V0 vs. NUMS words V2) | ablation part FAIL (one degradation at a = 2, b = 1); cycle cost not run | zero words (V0) kept |

- **Noise boundary.** For `g2_best` every variant is in the noise in all
  K1 and K2 tests when `a + b ≥ 4`. The control routing needs
  `a + b ≥ 5`.
- **Fragility.** The 4.4 and 4.5 outcomes for `g2_best` each rest on a
  single cube in the region `a + b = 3`: 91 zero-sum bits against a lower
  limit of 92 for 4.4, and 88 for 4.5. In the same configurations V0 is
  already outside the noise on random cube positions, and K2 is outside
  the noise for every variant. The outcomes follow the pre-registered
  rules and were not changed.
- **K3** is diagnostic only. `g2_best` is outside the noise only when
  `a + b ≤ 3`, the control routing when `a + b ≤ 4`.

### 8.4 Word-level MILP lower bound {0, M, G}

The corrected three-class model (commit faea226, §18) tracks words as 0
(no difference), M (`0x80000000`) or G (any other difference). It reports
active non-MSB rows (`rows`) and word cancellations (`cancels`). The
numbers are exact **only within this word-level abstraction**. Bit-level
conditions inside G are relaxed, cancellations carry no bit cost or
probability, and no bit-level claim is made. The run used HiGHS with a
120 s limit per call; all 48 calls ended OPT or INFEAS. It is
deterministic and uses no seed.

| R | `g2_best` gen(A) | `g2_best` fin(A) | `g2_best` fin(B) | current fin(B) |
|--:|--:|--:|--:|--:|
| 2 | 1 | INFEAS | 1 + 1c | 2 + 1c |
| 4 | 8 | INFEAS | 3 + 4c | 10 + 4c |
| 8 | 24 | INFEAS | 24 + 4c | 22 + 5c |

- **fin modes.** fin restricts the input difference to `w0..w7` and
  requires zero difference in `w8..w15` at input and output. In mode A
  cancellations are forbidden; in mode B they are allowed and minimized
  first.
- **fin(A)** is infeasible for both routings at every R = 2..8.
- **fin(B) at R = 8.** `g2_best` needs 24 rows and 4 cancellations, all
  in the last round.
- **gen(A)** is 0, 1, 4, 8, 12, 16, 20 and 24 for R = 1..8 for both
  routings.
- **Full table and paths.** §18 has the full R = 1..8 table and both
  R = 8 paths.
- **Not run.** A bit-level probability model was not run.

## 9. v0.4.0 final permutation (V04_Y2)

The v0.4.0 row update (SPEC.md section 2) is candidate `V04_Y2` of
[`cryptanalysis/V04_CANDIDATE_EVAL.md`](cryptanalysis/V04_CANDIDATE_EVAL.md)
(cited as E§n), which records every command, seed, commit and log of the
selection. Section 9.1 summarizes it; sections 9.2–9.4 are the runs on the
final permutation after integration. All runs used GCC 13.3.0
`-O3 -march=native -fopenmp`, 16 threads, on an AMD Ryzen 9 5900HX under
WSL2. Logs are not committed (`cryptanalysis/v04_logs/`,
`cryptanalysis/v040_logs/` and `build/logs040/` are ignored). These are
statistical and word-model tests at the stated sample sizes. **They are
not a security proof, do not establish a security margin and do not
replace independent review.**

### 9.0 Errors and limitations (reported first)

- **v0.3.0 overnight run.** `v030_overnight.c` and its 1/10 run (N = 2·10^8)
  exist only on branch `v0.3-dev` (`9adf43c`); the full v0.3.0 run was never
  made. The v0.4.0 port below therefore has no full-size v0.3.0 control.
- **Candidate tests ran on the research harness.** Selection tests, sac3,
  dl4r and PractRand used the `V04_Y2` path of `cryptanalysis/v04_redteam.c`,
  not `src/`. That path was checked against `src/plaque256_perm.c` at R = 8 and
  12 and against `ref/plaque256_ref.py` at R = 4 and 5 (first 128 bytes of the
  PractRand stream).
- **Criterion change after results.** sac3 was added to criterion 1 after
  the results were seen (E§11.1, dated 2026-12-24, decided by the user).
  The constants, seeds, criteria 2–3 and all thresholds are unchanged.
- **Structural passes.** The 2R peel passes for V04_Y2 because of the peel
  definition, not a measured margin. Zero impossible-differential
  contradictions in the word model do not show that none exist (E§7.3).
  The claimed 8R zero-sum pair was never available, so that claim was not
  checked (E§1.1).
- **Timing disagreement.** The overnight program reports 2,741.3 s
  (`omp_get_wtime`); the shell wrapper measured 2,555 s (`date +%s`). The
  cause was not investigated. The two PractRand jobs ran at the same time as
  the overnight run.
- **dudect** ran on the x86-64 host C build only, not on Cortex-M0. The
  Cortex-M constant-time evidence is the Unicorn trace equality below.
- **Not run.** The random DDT of criterion 2 and a bit-level probability
  model were not run.

### 9.1 Selection results for V04_Y2 (from E§2–E§11, all AJETTU)

Harness `cryptanalysis/v04_redteam.c`, seed `0x20261224`, logs in
`cryptanalysis/v04_logs/` (names below). Criteria and thresholds are in the
harness header, committed before the runs.

| Test (log) | Criterion | V04_Y2 | V03 control |
|---|---|---|---|
| Bijectivity (`y_bij_V04_Y2.txt`) | 0 mismatches / collisions | pass, 0 | pass, 0 |
| 1 2R peel (`y_peel_V04_Y2.txt`) | any bit > 0.5225 | pass (structural, 9.0) | **FAIL**, 64 bits |
| 2 4R init, 4,560 nonce pairs × 10^5 (`y_init_V04_Y2.txt`) | Poisson vs 2^-20 | pass, 9 hits (null 12.74) | **FAIL**, 192 cells |
| 3 6R impdiff, 136 × 10^7, idcheck (`y_impdiff_*`, `y_idcheck_*`) | contradiction or Pr = 1 at t ≥ 3 | pass, 0 contradictions | **FAIL**, 228 |
| 4a 8R inside-out, 8 cubes × 2 bases (`y_zerosum_V04_Y2.txt`) | see harness | pass, max \|z\| 3.01 | pass, 2.74 |
| 4b PractRand R = 4, 4 GiB (`practrand_V04_Y2_r4.txt`) | FAIL by 4 GiB | pass, no anomaly | pass |
| 4c DL MSB pair R = 4 / 5 (`y_dl_V04_Y2.txt`) | > 5.0 sd at R = 5 | pass, 4.37 / 3.99 | pass, 4.90 at R = 5 |
| 4d 20D top-bit cube (`y_cube20_V04_Y2.txt`) | ranking | R_noise 3 | R_noise 4 |
| sac3, 512 × 512 cells, 2^16 states (`y2x_sac3_V04_Y2.txt`) | any \|z\| > 5.6 | pass, max 4.66, 0 cells | **FAIL**, max 256.00, 8,237 cells |
| dl4, R = 4, N = 2^22 (`y2x_dl4_V04_Y2.txt`) | reporting, \|z\| ≤ 5.0 | 4.17 | 3.74 |
| dl4r M1 / M2, routed rows (`dl4r_V04_Y2.txt`) | reporting, \|z\| ≤ 5.0 | 2.37 / 2.81, 0 / 128 cells | 2.81 / 2.86 |

- **Rejected candidates.** V04_A, V04_B and V04_C fail attacks 1 and 3,
  and V04_ADCS is not bijective (E§3–4). V04_Y1 fails sac3 (max \|z\| 237.01)
  and dl4r M1 (753.56, correlation 0.368, matching the second red-team
  round's 0.3673; E§10.6). V04_Y2_XOR passes criterion 1 but loses
  criterion 3 to V04_Y2 (E§11.2).
- **Winner.** Under the criteria as changed in E§11.1, the winner is V04_Y2.

### 9.2 `v040_overnight.c`: cube, lattice and boomerang on the v0.4.0 permutation (AJETTU)

`cryptanalysis/v040_overnight.c` is the port of `v030_overnight.c` (same
tests, statistics and counter-based SplitMix64 inputs) to the V04_Y2 row,
with its inverse for the boomerang. Round counts are 4..8; a reduced
R-round permutation is the last R rounds of the full one.

- **Harness commit.** It was committed in `08c5d29` before the run, with
  source sha256 `4b8f608d…bcb10`.
- **Self-test.** `perm_fwd` equals `ref/plaque256_ref.py` at R = 4, 5 and 8.
  `perm_inv(perm_fwd(s, 8), 8) == s` holds for 10^6 states (PASS).
- **Thread count.** A 3·10^6-pair run with seed `0x1` gave identical
  numbers with 16 and 5 threads.

```sh
gcc -O3 -march=native -fopenmp cryptanalysis/v040_overnight.c -lm -o cryptanalysis/v040_overnight
./cryptanalysis/v040_overnight        # --pairs 2000000000 --cubes 16 --seed 0x7630343000000159
```

The run used N = 2·10^9 pairs and quartets and 16 cubes of 2^28 inputs per
round count, with the fixed default seed `0x7630343000000159`. The log is
`cryptanalysis/v040_logs/overnight_full.txt` (rc 0, 2,741.3 s).

**Cube sums** (d = 28; null zero sum bits ~ Bin(8192, 0.5), mean 4,096, sd 45.25):

| r | All-zero cubes | Zero sum bits | z |
|--:|--:|--:|--:|
| 4 | 0 / 16 | 4,126 / 8,192 | +0.66 |
| 5 | 0 / 16 | 4,041 / 8,192 | −1.22 |
| 6 | 0 / 16 | 4,073 / 8,192 | −0.51 |
| 7 | 0 / 16 | 4,152 / 8,192 | +1.24 |
| 8 | 0 / 16 | 4,115 / 8,192 | +0.42 |

**Lattice and mask differentials on w0** (N = 2·10^9). The table gives the
max \|p − 0.5\| over 512 output bits in sd units.

- The per-bit sd is 1.12·10^-5, and the 4.5 sd threshold is 5.03·10^-5.
- The null median of the maximum is 3.58·10^-5 (3.20 sd).
- The null expectation over the threshold is 0.0035 bits per cell.

| Delta | r = 4 | r = 5 | r = 6 | r = 7 | r = 8 | Bits over 4.5 sd |
|---|--:|--:|--:|--:|--:|--:|
| MSB XOR `0x80000000` | 2.83 | 2.75 | 3.28 | 3.96 | 3.43 | 0 in every r |
| `phi^-1` ADD e=1 `0x144113d9` | 2.87 | 3.34 | 3.90 | 3.26 | 3.02 | 0 in every r |
| `phi^-1` ADD e=6 `0x04220181` | 3.13 | 3.23 | 2.86 | 3.06 | 2.91 | 0 in every r |
| XOR `0x55555555` | 3.00 | 3.35 | 3.17 | 3.31 | 3.17 | 0 in every r |

**MSB boomerang** (delta = nabla = `0x80000000` in w0, N = 2·10^9
quartets). The null expectation is 0.4657 for w0 returns and 6.985 for
zero hits in w1..w15 in total. The p-values are Poisson P(X ≥ observed).

| r | w0 returns (p) | Zero hits w1..w15 (p) | Max word (p) | Full returns |
|--:|--:|--:|--:|--:|
| 4 | 1 (0.372) | 7 (0.548) | w13: 2 (0.08) | 0 |
| 5 | 1 (0.372) | 5 (0.826) | w3: 1 (0.372) | 0 |
| 6 | 1 (0.372) | 9 (0.269) | w2: 1 (0.372) | 0 |
| 7 | 1 (0.372) | 8 (0.399) | w10: 2 (0.08) | 0 |
| 8 | 0 (1) | 7 (0.548) | w10: 2 (0.08) | 0 |

**Positive control.** The control is a separate build,
`-DR_MIN=1 -DR_MAX=3`, run with `--pairs 1000000 --cubes 1
--seed 0x123456789abcdef0`. Its log is `overnight_ctrl_r1-3.txt` (rc 0).

- **Cube.** All sum bits are zero at r = 1 and 2; at r = 3, z = +0.62.
- **Lattice.** 414–443 bits are over the threshold at r = 1 and 32–121 at
  r = 2, with 0 at r = 3.
- **Boomerang.** All quartets return at r = 1; there are 500,852 w0
  returns at r = 2 and 1,016,148 zero hits at r = 3.

**Reading.** At these sample sizes no test at r = 4..8 departs from its
null expectation. The control detects structure at r ≤ 3 (boomerang) and
r ≤ 2 (cube and lattice). This is not a security claim.

### 9.3 PractRand 16 GiB, R = 4 and R = 5 (AJETTU)

The stream is the `perm` mode of `v04_redteam.c`, from source sha256
`b613e89f…9e4a9`, commit `7ef655b`. Each 64-byte block is
`permute(state, R)`, where the state is `w[i] = 0x9e3779b9·(i+1) + 0x1234567`
with a 64-bit counter in w0, w1. The stream is deterministic and has no
seed. PractRand 0.96 used test set core with standard 64-bit folding.

```sh
v04_redteam stream V04_Y2 R 19327352832 | RNG_test stdin64 -tlmin 256MB -tlmax 16GB
```

| R | Result at 1, 2, 4, 8, 16 GiB | Tests at 16 GiB | Log |
|--:|---|--:|---|
| 4 | no anomalies at any length | 283 | `cryptanalysis/v040_logs/practrand_v040_r4.txt` |
| 5 | no anomalies at any length | 283 | `cryptanalysis/v040_logs/practrand_v040_r5.txt` |

RNG_test exited with 0 at 16 GiB. The generator then ended with 141
(SIGPIPE), which is expected when the reader stops.

### 9.4 Implementation and timing checks on v0.4.0 (AJETTU)

- **Unicorn traces and register clearing.** These ran from commit `c53f773`
  (`make -B m0`, `make -B m0-fast`, `make -B check-m4`); the logs are in
  `build/logs040/final/`.
  - `map119` has identical PC and memory-address traces for 16 inputs at
    R = 8 and 12, in M0 Compact, M0 Fast and M4.
  - Every assembly return clears `r1`–`r3` and `ip`, and also `lr` after
    `pop {pc}`.
- **dudect on the x86-64 host.** The harness `cryptanalysis/koe164_dudect.c`
  (Welch t, 5,000 batches of 200 per class) ran with the fixed xorshift seed
  `0x9e3779b97f4a7c15` and is linked against `src/` at `c53f773`. The log is
  `build/logs040/final/dudect.txt` (rc 0). The commonly used limit is
  \|t\| > 4.5.

| Test | n = 64: t / cropped t | n = 1,024: t / cropped t |
|---|--:|--:|
| seal, fixed vs random key and plaintext | −0.59 / −0.91 | −2.33 / −3.78 |
| open valid, fixed vs random | 1.11 / 0.81 | 1.41 / 2.90 |
| open invalid tag, byte 0 vs byte 15 | −0.80 / −1.34 | 0.40 / 0.43 |

**Reading.** No value exceeds 4.5. A single host run is not evidence of
constant time on any other platform.


### 9.5 Extended 5–8 round permutation and AEAD checks on v0.4.0

Two preregistered batteries on the keyless V04_Y2 permutation with the
`g2_best` routing. The reports are in Finnish; each states its rules in
`PREREG.md`, which was committed together with the harnesses before the
full runs.

| Battery | Report | Commits | Seed |
|---|---|---|---|
| round 5–6 | [`cryptanalysis/v04_round56/REPORT.md`](cryptanalysis/v04_round56/REPORT.md) | `7942697` (prereg + harnesses, runs), `3616bf8` (results), `91b7007` (report fix) | `0x20261224` |
| round 5–6, part 2 | [`cryptanalysis/v04_round56_part2/REPORT.md`](cryptanalysis/v04_round56_part2/REPORT.md) | `2b84306` (prereg + harnesses, runs), `3c46f21` (results) | `0x20261225` |

Unlike sections 9.1–9.4, the logs of both batteries are committed, with
checksums in `cryptanalysis/v04_round56/logs/SHA256SUMS` and
`cryptanalysis/v04_round56_part2/logs/SHA256SUMS`
(`sha256sum -c SHA256SUMS` in each directory). Before the runs, every C
harness matched `ref/plaque256_ref.py` bit-exactly for the permutation and
the inverse at R = 1..12 (48 + 48 vectors, 3,072 round trips, 0 mismatches).

**(a) Word-level impossible differentials (keyless permutation).** A pair
is impossible when the forward state after t rounds and the backward state
after R − t inverse rounds contradict. Two conservative models were used:
the class model of `v04_round56/model.py` (per-word classes Z / E(v) / N /
A plus bit 0 as an affine GF(2) expression) and, in part 2, an
activity-set model with an intra-row dependency table (exact relational
propagation of the set of reachable 16-bit activity masks).

- **R = 5.** Every contradiction is at split 2 + 3 (2 forward, 3 inverse
  rounds) and has the form Z (forward) against nonzero (backward) in one of
  the row c-words w2, w6, w10, w14.
  - With an N difference (any nonzero XOR) in every active word: 180
    (input, output) pairs for 1–2 active input words and 1 active output
    word. Of these, 60 have single-word and 120 two-word inputs, from
    54 input patterns. Output words are {0, 4, 8, 12} with 30 pairs each and
    {3, 7, 11, 15} with 15 pairs each.
  - When the difference classes N, M = 0x80000000 and L = 0x00000001 are
    distinguished on both sides: 1,692 pairs for the same word counts.
  - Inputs with 3–5 active words (part 2, N inputs) add 576 contradictions,
    which is 192 N → N pairs × 3 output classes. The output is again one
    word. Inputs with 6–8 words give none.
  - The activity-set model gives the same 372 N → N pairs (180 + 192) as
    the class model and no others.
  - Every intermediate state used by a contradiction was checked on the
    real permutation with 10^6 pairs (part 1: 1,836 states; part 2: 254 +
    78 states), with 0 exceptions. The mutation control (a falsified Z
    prediction) was flagged in 20 / 20 cases in each run.
  - Post-hoc cross-check: the 180 N → N pairs
    (`cryptanalysis/v04_round56_part2/R5_NN_pairs_posthoc.txt`) agree line
    by line with the list of an independent word-level model built from
    SPEC.md outside this repository: 180 common, 0 only in either list,
    and the same split and contradiction word on every line.
- **R = 6, 7, 8.** No impossible differential found: 0 in the class model
  (R = 5..7, 39,474 input × 39,730 output patterns, 1–8 active words
  including full rows) and 0 in the activity-set model (R = 5..8,
  39,202 inputs with 1–8 active words × all outputs). In the
  activity-set model every input reaches all 65,535 nonzero activity masks
  by 6 rounds. The bit-0 parity relation
  c′[0] = c[0] ⊕ b′[24] ⊕ a′[0] adds contradictions only at R = 3 and 4.
- **Rate/capacity interface.** This is a keyless permutation property and
  not an AEAD attack. With input and output differences both inside the
  rate words w0..w7 and capacity difference 0 at both ends, R = 5 has
  360 such contradictions in the class model (315 of the 1,692). When the
  capacity words w8..w15 are left unconstrained at the output, as an AEAD
  observer sees them, 0 rate-difference patterns are impossible at R = 5,
  in both models. The AEAD mode uses 8 rounds.

**(b) Fixed-rotation differentials.** 216 RC5/RC6-style input differences
that keep first-round rotation indices fixed: 128 single-bit XOR
differences in bits 0..7 of each word, and 88 two-word modular
differences (`cd±`, `ab±`) that cancel in d + c. N = 2^23 pairs per
difference and R; confirmation at N = 2^26.

- R = 4..6: no confirmed signal. 0 / 15 bit candidates confirmed
  (\|z′\| ≤ 1.71 against the limit 3.403), and the only R = 4 zero-word
  cell gave 0 hits at N = 2^26.
- The equality rate of each rotation index between the two members of a
  pair falls to 1/32 (the random value) by round 3 for every difference
  type.

**(c) Inside-out zero-sum.** A cube of d bits in row 0 of a middle state,
with Rb inverse rounds to the input side and Rf forward rounds to the
output side (Rb + Rf = R, output = P_R(input)). T = 32 random constants;
the placement per d was chosen by a pilot. d = 16 with split 3 + 3
replicates an earlier unpublished run with a different placement; d = 20
and 24 and the splits 3 + 4 and 4 + 4 are new.

| Split | d = 16 in / out | d = 20 in / out | d = 24 in / out |
|---|---|---|---|
| 2 + 2 (control) | 250 / 32 | 184 / 32 | 325 / 183 |
| 3 + 3 (R = 6) | 32 / 0 | 14 / 0 | 46 / 0 |
| 3 + 4 (R = 7) | 32 / 0 | 14 / 0 | 48 / 0 |
| 4 + 4 (R = 8) | 0 / 0 | 0 / 0 | 0 / 0 |

Bits with a zero sum on all 32 constants (input side / output side, of 512).
The 2 + 2 control passes on both sides. Splits 3 + 3 and 3 + 4 show
balanced bits only on the 3-round inverse side. With Rf ≥ 3 the output side
has 0 balanced bits, 0 zero words and 0 bit-0 parity relations, so no
two-sided zero-sum distinguisher was found at 6–8 rounds. A one-sided zero
sum is not a distinguisher. 4 + 4 shows 0 balanced bits on both sides.

**Reading / Limitations.** No distinguisher was found within these models
and samples. Both impossible-differential models are conservative
word-level models: information is lost whenever a word becomes A or a
rotation index may change. Their 0 at R = 6–8 does not exclude bit-level,
modular-difference or SAT/MILP-based impossible differentials, nor other
attacks on 6–8 rounds. The R = 5 property covers 5 of the 8 rounds of the
mode, is keyless, and is not observable through the AEAD interface in
these models. The zero-sum test covers only row-0 cubes with d ≤ 24 at one
pilot-selected placement per d. These results do not establish a security
margin.

### 9.6 Bit-level SAT/SMT differential analysis on v0.4.0

One preregistered battery on the keyless V04_Y2 permutation with the
`g2_best` routing. The report is in Finnish and states its rules in
`PREREG.md`, which was committed together with the harnesses before the
full runs.

| Battery | Report | Commits | Seed |
|---|---|---|---|
| bit-level SAT/SMT | [`cryptanalysis/v04_smt_bit/REPORT.md`](cryptanalysis/v04_smt_bit/REPORT.md) | `efd68d5` (prereg + harnesses, runs), `5ba5f1b` (results) | `0x20261226` |

Solvers: Z3 5.5.0, Bitwuzla 0.11.1, PySAT 1.9 with CaDiCaL 1.9.5 and
Kissat 4.0.4. Every SAT query runs in a child process that is killed at
the time limit. TIMEOUT is never counted as a proof. The logs are
committed, with checksums in `cryptanalysis/v04_smt_bit/logs/SHA256SUMS`.

Before the searches, all models were checked against `ref/plaque256_ref.py`
(`logs/V_models.txt`, 0 mismatches):
- the concrete trace, the exact Bitwuzla bit-vector model and the exact
  bit-blasted CNF each match `ref.permute` on 100 random states for every
  R = 1..4 (q1 ⊕ q2 = 0);
- the Lipmaa–Moriai CNF matches the xdp+ formula on 3,000 triples, and the
  formula matches brute-force xdp+ exhaustively at word size 5;
- the difference CNFs accept 100 real pairs per R = 1..4.

The V04_Y2 row has three data-dependent rotations, i1, i2 and i3. The
rotation index sources are d + c + rc, a′ ⊕ rc and c′ ⊕ rc.

**(a) Bit-level impossible differentials (D3, `relaxed` model).** This
model is a sound relaxation: no real pair is excluded. Additions use the
Lipmaa–Moriai conditions, with the round constant k treated as a word with
difference 0. When an index source has difference 0, the rotation amount
is free. When it has a nonzero difference, the rotated difference is
unconstrained. A UNSAT result therefore holds for every constant and every
rotation. Each query has a 60 s limit on CaDiCaL, and every target UNSAT
was re-proved with Kissat. The targets are 1 M/L bit → 1 M/L bit, where
M = 0x80000000 and L = 0x00000001, in one word each, and the word-level
model of section 9.5 finds no contradiction for them.

- **R = 4.** 10 of 16 targets are impossible: 10 / 10 UNSAT under Kissat,
  6 SAT and 0 TIMEOUT. The 10 pairs are `L[w0]→M[w2]`, `L[w3]→M[w3]`,
  `M[w2]→L[w3]`, `M[w7]→L[w13]`, `M[w4]→L[w13]`, `L[w8]→L[w13]`,
  `L[w11]→M[w1]`, `M[w8]→L[w11]`, `L[w12]→M[w15]` and `M[w15]→L[w9]`.
  - Controls: 4 / 4 word-level IDs (R = 3, 4, 5, 5) are UNSAT, and 2 / 2
    real R = 3 pairs with their observed output differences are SAT.
  - Post-hoc check: 23,000 real pairs with the target input differences
    were all accepted by the relaxed CNF (0 rejections).
  - This is a property of the keyless permutation over 4 of 8 rounds, not
    an AEAD attack.
- **R = 5.** No new bit-level impossible differential was found: 8 / 8
  targets are SAT.
- **R = 3.** There were no uncovered targets: the word-level model already
  covers all 1,024 single-word M/L → M/L pairs.
- **Exact model (D3, `exact`).** Bitwuzla on the exact V04_Y2, with two
  copies and data-dependent rotations, timed out on 30 / 30 queries at
  60 s, including the controls.

**(b) Bit-level Lipmaa–Moriai ARX differential model (D2a / D2b,
R = 1..5).** The model covers the full 512-bit state, with 10 modular
additions per row and exact rev32 and XOR.

- **Free rotations.** The model gives no non-trivial bound.
  - Weight-0 trails exist for every R = 1..5 (exact minimum 0) with
    differences only in the MSB of each word.
  - On the actual V04_Y2 these trails give 0 / 2^24 hits (D2b), and in no
    pair did all rotation indices stay equal.
  - The reason is that PHI is odd, so (x ⊕ 0x80000000) · PHI =
    x · PHI + 0x80000000 (mod 2^32). This flips the top bit of the rotation
    index with probability 1 and breaks the zero-cost MSB trails.
- **Fixed typical rotations (diagnostic only).** The rotation amounts are
  the indices of one reference state.
  - R = 2: exact minimum w = 7 (UNSAT at w ≤ 6, confirmed with Kissat). The
    fixed-rotation control measures 2^-5.00 for this trail.
  - Lower bounds proved within the solver time limits: R = 3 ≥ 12 (best
    trail found 22), R = 4 ≥ 12 (best found 52) and R = 5 ≥ 22 (no trail
    found).
  - On the actual V04_Y2 every fixed-rotation trail gives 0 / 2^24 hits.

**(c) Single-row exact constant-rotation search (D1).** The row is exact
and bit-blasted to CNF (r = 0, j = 0..3). The search minimises
HW(D) + HW(Δ output) under the condition that all three rotation indices
are equal for x and x ⊕ D.

- A weight-4 pair with all three row rotation indices equal was found and
  verified with `ref.permute`: bit 16 in c and d gives Δb′ = 0x100 and
  Δd′ = 0x10000.
- The best weights found for rows 0–3 are 4, 7, 21 and 9. These are upper
  bounds on the minimum.
- The exact single-row UNSAT lower-bound proofs timed out at w ≤ 1 on every
  row except row j = 2. There, w ≤ 1 was UNSAT (33 s), so the proved bound
  is w ≥ 2.

**Deviations from the preregistration.**
- R = 3 had no D3 targets. This was found before the preregistration and is
  recorded in `PREREG.md`.
- D1 uses an in-house exact CNF (`BB`, checked against ref) with CaDiCaL
  instead of Bitwuzla, which was too slow in the development run. This
  change was made and recorded before the preregistration.
- D1's control, min_any ≤ min_fixed, holds for the model, but the values
  found do not satisfy it on rows 0–2 because the searches timed out.
- The 23,000-pair soundness check for D3 was post-hoc and not
  preregistered.

**Reading / Limitations.** At R = 4, a sound bit-level relaxation
(SMT/SAT; confirmed with a second solver) found 10 impossible single-bit
M/L differentials that the word-level model does not. At R = 5 it found
nothing beyond the word-level result. These are properties of the keyless
permutation, not attacks on the AEAD. Fixed-rotation weight bounds do not
apply to V04_Y2, whose data-dependent rotations the fixed-rotation model
does not capture. Lower bounds for R >= 3 are valid but not tight; exact
minima were not obtained. Within these models and samples, no
distinguisher for 5 or more rounds was found. These results do not
establish a security margin.

### 9.7 Overnight battery `v04_night`: PractRand to 256 GiB, inverse direction, rotational and GPU linear scans (AJETTU)

Preregistration `cryptanalysis/v04_night/PREREG.md` (commit `c307c34`, before
the full runs); results `cryptanalysis/v04_night/REPORT.md`; logs in
`cryptanalysis/v04_night/logs/` (not in git, sha256 prefixes in REPORT 4).

**Errors and limitations (first).** The `inv` R = 6 stream was added after a
pre-lock smoke test showed `inv` R = 4 "very suspicious" at 2 GiB. PractRand
inputs are the structured counter states of 9.3. The inverse permutation is
not used by the AEAD mode, so the `inv` results are properties of the keyless
permutation, not attacks. PractRand stops at the first FAIL. The rotational
test uses one rotation for all words and no constant compensation (not RX).
The linear scan covers single-bit masks only. An orphaned `find` process
started earlier by this session used ~8.7 GB during the first minutes and was
stopped; no run failed.

| Test | R | Result |
|---|---|---|
| PractRand `fwd` P, 16 GB | 3 (control) | FAIL at 2 GiB (BRank, p ≈ 2.3e-13) |
| PractRand `fwd` P, 256 GB | 4 | no anomalies 256 MiB – 256 GiB (332 tests) |
| PractRand `fwd` P, 128 GB | 5 | no anomalies 256 MiB – 128 GiB (320 tests) |
| PractRand `inv` P^-1, 16 GB | 3 (control) | FAIL at 256 MiB (112 FAIL results) |
| PractRand `inv` P^-1, 64 GB | 4 | **FAIL at 4 GiB** (mod3n(5):(2,9-0), p = 6.2e-16; 2 GiB p = 4.5e-8) |
| PractRand `inv` P^-1, 64 GB | 5, 6 | no FAIL to 64 GiB; one "unusual" each |
| PractRand `aead` seal, 8 rounds, 64 GB | 8 | no anomalies 256 MiB – 64 GiB (308 tests) |
| Rotational, N = 2^32, 6 rotations × 512 bits, \|z\| > 4.654 | 0 / 1 / 2–6 | 3,072 / 844 / 0 cells flagged (max \|z\| at R ≥ 2: 4.137) |
| GPU single-bit linear, 262,144 cells, \|z\| > 5.499 | 1–3 (N = 2^32), 4–5 (N = 2^34) | 0 flagged; max \|z\| 4.39–5.06; top 5 per R not reproduced with a fresh seed (\|z\| ≤ 2.78) |

**Reading / Limitations.** In the forward direction PractRand separates
R = 3 but not R = 4 up to 256 GiB on these inputs; in the inverse direction
the boundary is one round later (R = 4 separated at 4 GiB, R = 5 and 6 not to
64 GiB). This agrees with the slower inverse diffusion (inverse SAC
closing at R = 4) recorded in `V04_INV_ZEROSUM_REBOUND.md`, an unpublished,
untracked working file at the time of writing; its program was later re-run
with a log and committed, see 9.10. The committed inverse-direction results are those of 9.5
(inverse rounds in the impossible-differential models, inside-out
zero-sum). The link was not tested. The rotational
relation is not visible from R = 2 on at N = 2^32. No single-bit linear
correlation with |corr| ≥ 4.2e-5 at R = 4, 5 (≥ 8.4e-5 at R = 1–3) was found,
about 30× below the earlier N = 2^24 scan. These results do not establish a
security margin.

### 9.8 GPU battery `v04_gpu2`: multi-bit linear and differential-linear scans (AJETTU)

Preregistration `cryptanalysis/v04_gpu2/PREREG.md` (commit `3dfdb30`, before
the full runs); results `cryptanalysis/v04_gpu2/REPORT.md`; log
`cryptanalysis/v04_gpu2/logs/gpu_multi.txt` (not in git, sha256 `549b494c…`).
Mask family F (1,012 masks, both sides): 512 single bits, 496 adjacent bit
pairs within a word, and 4 row parities a⊕b⊕c of bit 0. Linear: all
1,024,144 pairs (u, v), flagged if max |z| > 5.735. Differential-linear:
32 input differences (MSB and LSB of each word) × F, flagged if max |z| > 5.118
(both two-sided Bonferroni, α = 0.01). Top 5 cells per R re-measured with a
fresh key.

**Errors and limitations (first).** No run failed; all self-tests passed.
DL R = 3 is FLAGGED under the preregistered rule (one cell,
dw1.b31 → w8.b12, |z| 5.523); it was not reproduced with a fresh key
(z +0.465); the preregistration gives no decision rule for the fresh z, so the
classification stands. The linear R = 1 control flagged 4 cells, all from the
row-parity masks (row j parity → one output bit 0, z 15.2–16.2, reproduced
with fresh z 14.4–17.2); their structure was not analysed. Only the stated
mask family and differences were tested; detectable |corr| ≈ 8.7e-5 (linear,
N = 2^32) and ≈ 3.1e-4 (DL, N = 2^28).

| Test | R | N | Result |
|---|---|---|---|
| Linear, 1,024,144 cells | 0 (control) | 2^20 | 1,012 flagged (identity diagonal) |
| Linear | 1 (control) | 2^28 | 4 flagged (row parity → single bit), max \|z\| 16.164 |
| Linear | 4 / 5 / 6 | 2^32 | 0 flagged; max \|z\| 5.499 / 5.202 / 5.182; top 5 not reproduced (\|fresh z\| ≤ 2.18) |
| Differential-linear, 32,384 cells | 2 (control) | 2^20 | 5,263 flagged |
| Differential-linear | 3 | 2^28 | **1 flagged** (max \|z\| 5.523), not reproduced (fresh z +0.465) |
| Differential-linear | 4 / 5 | 2^28 | 0 flagged; max \|z\| 4.369 / 4.363; \|fresh z\| ≤ 1.85 |

**Reading.** Within this mask family no linear correlation with
|corr| ≥ 8.7e-5 was found at R = 4–6, and no differential-linear correlation
with |corr| ≥ 3.1e-4 at R = 4, 5. These results do not establish a security
margin.

### 9.9 R = 1 row-parity correlation `v04_rowparity` (AJETTU)

Preregistration `cryptanalysis/v04_rowparity/PREREG.md` (commit `29959be`,
before the full run); results `cryptanalysis/v04_rowparity/REPORT.md`; log
`logs/rowpar.txt` (not in git, sha256 `f73177d1…344a`). Explains the 4 cells
flagged by the linear R = 1 control in 9.8 (row parity a0⊕b0⊕c0 → b'0 of the
same row, output words w7, w11, w15, w3).

**Errors and limitations (first).** Only R = 1 and only this mask were
measured; propagation to R ≥ 2 was not studied. Rows 2 and 3 give the same
corr to five digits; their agreement counts differ by 43 (independent keys).

With n1 = ((d + c + rc)·PHI) >> 27 and n2 = ((a' ^ rc)·PHI) >> 27 the two
data-dependent rotation counts of the row, n1 = n2 = 0 gives
b'0 = a0 ⊕ b0 ⊕ c0 exactly (bit 0 of a sum is the XOR of the bits 0; k and d
cancel). Measured with N = 2^36 per row:

| Row j | corr | P(n1 = 0, n2 = 0) | mismatches when n1 = n2 = 0 | z of corr − P |
|---|---|---|---|---|
| 0 | +9.7336e-04 | 9.7647e-04 | 0 | −0.816 |
| 1 | +9.7512e-04 | 9.7649e-04 | 0 | −0.359 |
| 2 | +9.7789e-04 | 9.7654e-04 | 0 | +0.354 |
| 3 | +9.7789e-04 | 9.7664e-04 | 0 | +0.328 |

**Reading.** The deterministic case holds in all samples, and the remaining
cases add no measurable correlation (|z| ≤ 0.816 < 3.023), so the R = 1 signal
is the 2^-10 event of both rotations being 0. This does not establish a
security margin.

### 9.10 Inverse direction, inside-out zero-sum and middle-start rebound `v04_inv_rebound` (AJETTU, exploratory)

Program `cryptanalysis/v04_inv_rebound/v04_inv_zerosum_rebound.c` (written
2026-12-24, unchanged), committed with a reference-vector check and run script
(commit `a89c975`) before a logged re-run; results
`cryptanalysis/v04_inv_rebound/REPORT.md`; log `logs/rebound.txt` (not in git,
sha256 `11238ec5…82b0`).

**Errors and limitations (first).** Exploratory: not preregistered; the first
numbers were in an untracked working note without a log, and are replaced by
this re-run. The rebound counts depend on `OMP_NUM_THREADS` (per-thread
seeding); the re-run uses 16 threads and is reproducible with them; the
working note's 4R–7R rebound values were not reproduced with 8, 16 or 32
threads. The inverse permutation is not used by the AEAD mode. Thresholds were
not derived from one family-wise α.

| Test | Result |
|---|---|
| Inverse SAC, 262,144 cells, \|z\| > 5.5 | R = 2: 110,195; R = 3: 16,378; R = 4 (N = 8,192): 0, max \|z\| 5.10 |
| Inverse GF(2) rank, Pr = 1 relations | R = 3: 128 / 4 / 4 (single bit / MSB / LSB subsets); R = 4, 5: 0 |
| Inside-out zero-sum, d = 16 | 3 + 2 rounds, T = 32: 36 input and 32 output bits balanced; 3 + 3 and 4 + 2: one side 0; 4 + 3: both 0 |
| Middle-start rebound, N = 2^20 | forward side clean from Rf = 2 (max \|z\| ≤ 3.95); inverse side clean from Rb = 3 (max \|z\| ≤ 4.75) |

**Reading.** The inverse direction closes these tests one round later than the
forward direction (consistent with 9.7). A partial zero-sum property is
measured on 5 rounds (3 + 2) of the keyless permutation, and not on 7 rounds
(4 + 3). This does not establish a security margin.

### 9.11 Bit-level linear-trail weight search `v04_lintrail` (AJETTU, model estimate)

Preregistration `cryptanalysis/v04_lintrail/PREREG.md` and code (commit
`488fc49`, before the full run); results
`cryptanalysis/v04_lintrail/REPORT.md`; logs `logs/` (not in git, sha256 in
the report). Linear counterpart of 8.4, at bit level, under the independence
assumption chosen on 2026-12-26.

**Errors and limitations (first).** The weights are exact only within a model:
A1 each data-dependent rotation is uniform and independent (cost 5 when
active), A2 constant addition as XOR; single trails, no hulls. They are not
proven bounds on the permutation. R = 6–8 stopped at a solver TIMEOUT (lower
bounds only; R = 6's last query got only the remaining job budget). R = 5's
minimum rests on CaDiCaL alone (Kissat re-proof TIMEOUT). The R = 7, 8 lower
bounds are below R = 6's because their searches timed out earlier; no trail
was found for R = 7, 8.

| R | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| Min model weight | 0 | 5 | 20 | 46 | 72 | ≥ 84 (trail 168) | ≥ 73 | ≥ 63 |
| Kissat confirmation | – | UNSAT | UNSAT | UNSAT | TIMEOUT | – | – | – |
| Measured \|corr\|, N = 2^36 | 1.000 | 2^−5.000 | – | – | – | – | – | – |

**Reading.** The R = 1 weight-0 trail is the exact one-round row relation
c0 = c'0 ⊕ a'0 ⊕ b'24; on R = 1 and R = 2 the measured correlations equal the
model's 2^−W. For R ≥ 3 the model was not compared with the permutation. These
are model estimates; they do not establish a security margin.

### 9.12 Follow-up of the `inv` R = 4 PractRand FAIL `v04_invpr` (AJETTU)

Preregistration `cryptanalysis/v04_invpr/PREREG.md` and code (commit
`4363d1a`, before the full run); results `cryptanalysis/v04_invpr/REPORT.md`;
logs `logs/` (not in git, sha256 in the report).

**Errors and limitations (first).** R = 4 only, counter inputs only (one
32-bit counter word, other words fixed); the inverse is not used by the AEAD
mode. PractRand stops at the first FAIL. The per-word streams fold word k of
two consecutive blocks, so they do not test structure spread over several
words of one block. No family-wise correction.

| Test | Result |
|---|---|
| Reproduction, `orig` base, counter w0 | FAIL at 4 GiB, `mod3n(5):(2,9-0)`, p = 6.2e-16; test lines identical to 9.7 |
| 12 layouts: bases `orig`, `s1`, `s2` × counter word w0, w4, w8, w12, to 16 GiB | 12 / 12 FAIL, all with `mod3n(5):(2,9-0)`, at 4–16 GiB |
| 192 per-output-word streams (each layout × 16 words), to 4 GiB | 0 FAIL; `mod3n(5):(2,9-0)` not marked; strongest "mildly suspicious" |

**Reading.** The 9.7 FAIL does not depend on the fixed base constants or on
the counter word (preregistered classification (b)). It is not seen in any
single output word to 4 GiB; within these tests it appears only in the full
64-byte output. It is a property of 4 inverse rounds on low-entropy counter
inputs; R = 5 and 6 did not FAIL to 64 GiB in 9.7. No security claim is made.

### 9.13 R = 3 calibration of the 9.11 linear-trail model `v04_lin_r3_calib` (AJETTU)

Preregistration `cryptanalysis/v04_lin_r3_calib/PREREG.md` and GPU code
(commit `445fc45`, before the locked run); results
`cryptanalysis/v04_lin_r3_calib/REPORT.md`; log `logs/run.txt` (not in git,
sha256 `3fd79963…f44d`).

**Errors and limitations (first).** One mask pair (the 9.11 R = 3 minimum
trail, W = 20), no hull. N = 2^44 (2^45 did not fit the time limit), so a
correlation of exactly 2^−20 has expected |z| = 4.00, at the threshold: the
measurement has about 50 % power at the model size. Self-tests PASS (GPU
permutation bit-exact against C99 and Python at R = 1–5, 8; R = 2 positive
control 2^−4.9998; null control z −0.44).

| Part | N | corr | z |
|---|---|---|---|
| Half A, seed `0x7630346300000001` | 2^43 | −9.448349e-07 | −2.802 |
| Half B, seed `0x7630346300000002` | 2^43 | −5.188765e-07 | −1.539 |
| Combined | 2^44 | −7.318557e-07 (95 % [−1.199e-06, −2.646e-07]) | −3.070 |

**Reading.** |z| = 3.07 < 4.0: below the preregistered detection limit
(class 1), so the model is not confirmed at R = 3. Both halves are negative;
the point estimate is 0.77 · 2^−20 and the interval contains −2^−20; no
correlation much larger than 2^−20 (hull gain) is seen for this mask pair.
No security claim is made.

### 9.14 Decomposition of the 9.11 trail correlations by rotation events `v04_lin_decomp` (AJETTU)

Preregistration `cryptanalysis/v04_lin_decomp/PREREG.md` and code (commit
`fd22b35`, before the locked run); post-run report fix `5beaf12`; results
`cryptanalysis/v04_lin_decomp/REPORT.md`; logs `logs/` (not in git, sha256 in
the report).

**Errors and limitations (first).** The R = 2 forced job crashed in its report
step after logging its counters (division by zero); fixed in `5beaf12`, re-run
with identical counters. The combination of halves and the "rest within E0"
line were coded after the run. Two trails only (9.11 R = 2, R = 3); the R = 4
trail only in the model hull enumeration (within A1, A2, no signs).

For a trail with active rotation events E0 … E(k−1) and H = all of them:
corr = P(H) · E[f | H] + rest. Model: P(H) = 32^−k, E[f | H] = ±1, rest ≈ 0.

| Quantity | R = 2 (N = 2^40) | R = 3 (N = 2^43) |
|---|---|---|
| Model hull (9.11 masks) | 1 trail to weight 13 | 1 trail to weight 26 |
| P(H) / 32^−k | 1.00000 (z +0.46) | 1.00033 (z +0.97) |
| E[f \| H] | −1, no exception in 3.4e10 samples | −1, no exception in 8.4e6 (+1.3e8 forced) samples |
| rest | z +0.67 | z +0.99 |
| Forced n1 = 0 vs unforced, E[f \| E0] | identical | z_diff −0.41; forced −3.105e-05 vs model −3.052e-05 |

R = 4 (model): 13 trails of weight 46–50 with the 9.11 masks, all through the
same 8 rotations. **Reading.** For these two trails the model holds term by
term at the measured precision; the R = 3 total correlation is about −2^−20,
consistent with 9.13. That f is constant on H is a sampled observation, not a
proof. No security claim is made.

### 9.15 Duplex linear-trail model for a nonce-misuse sealing attacker `v04_duplex_lin` (AJETTU, model estimate)

Preregistration `cryptanalysis/v04_duplex_lin/PREREG.md` and code (commit
`5419de0`, before the locked run); post-run fix `65c1a09`; results
`cryptanalysis/v04_duplex_lin/REPORT.md`; logs `logs/` (not in git, sha256 in
the report).

**Errors and limitations (first).** The search never requested the step-1
row 1/2 KNOWN_L words from the solver, so every log shows KNOWN_L = 0 (the
trails and weights are not affected). The locked measurement therefore
omitted the w·L term for D1 R=2 rate, D1 R=3 all and D1 R=4 all; those three
results are invalid. After the fix `65c1a09` they were re-measured with the
same rules, seeds and sample sizes. Kissat proof TIMEOUT for D1 R=6, D2 R=6
and D2 R=7 (CaDiCaL UNSAT only); lower bounds only for D1 R=7, 8 and D2 R=8.
A2 at the step-1 constant additions is exact only for bit-0 masks. Single
trails, no hulls.

Attacker: chosen rate, fixed unknown capacity; round 1 free, step-1 n1 lines
free under A2; regime D1 with all 8 rate words free, regime D2 with Y0, Y1,
Y4, Y5 fixed. Minimum model weight, output mask on any word (`all`):

| R | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|
| D1 | 0 | 0 | 12 | 36 | 64 | ≥ 81 | ≥ 77 |
| D2 | 0 | 0 | 10 | 25 | 50 | 75 | ≥ 78 |
| 9.11 at R − 1 | 0 | 5 | 20 | 46 | 72 | ≥ 84 | ≥ 73 |

With the output mask on one side only, the minima are higher: D1 rate / cap
16 / 16 (R = 3), 39 / 39 (R = 4), 62 / 62 (R = 5); D2 5 / 5, 29 / 27, 56 / 56.

GPU measurement (4 constant sets each, |z| ≥ 4 detected, |log2|corr| + W| ≤ 1
consistent): all 7 regime-2 trails (R = 2, 3, 4; W = 0, 5, 10) and the
regime-1 trails D1 R=2 all / cap and D1 R=3 all (W = 0, corr ±1) are
consistent at all four sets. D1 R=4 all (W = 12) is detected at log2|corr|
−14.28 to −14.03, not consistent. D1 R=2 rate (W = 0, full-word masks at the
step-1 constant additions) is not detected. Null controls: max |z| 1.820.

**Reading.** In this nonce-misuse model the free first round lowers the
model minimum below the 9.11 value at R − 1 for R = 3 .. 6; the lowest
weights need output masks on rate and capacity together. Model estimates and
single-trail measurements; they do not establish a security margin. No
security claim is made.
