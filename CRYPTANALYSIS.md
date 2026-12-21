# PLAQUE-256 cryptanalysis · Experiment 159

[Specification](SPEC.md) · [Build and measurement guide](README.md) · [License](LICENSE)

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
