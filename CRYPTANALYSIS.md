# PLAQUE-256 cryptanalysis · Experiment 159

[Specification](SPEC.md) · [Build and measurement guide](README.md) · [License](LICENSE)

**v0.3.0:** see [section 8](#8-v030-routing-final-and-initialization-experiments) for the routing, final and initialization experiments behind the v0.3.0 parameters. Sections 1–7 cover v0.1.0 and v0.2.0.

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
`map119` round function and routing defined in [SPEC.md, section 2](SPEC.md#2-the-512-bit-map119-permutation).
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
