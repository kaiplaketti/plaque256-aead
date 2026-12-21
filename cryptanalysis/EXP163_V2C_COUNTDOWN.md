# Experiment 163 · V2_C Countdown Round Index

Branch: `v0.2.0-dev` · Target: verify Experiment 162 **V2_C** when the round index runs downward, \(r = R-1, R-2, \dots, 0\).
Reproducible artifact: `cryptanalysis/koe163_v2c_countdown.c`.

> **Research status.** All measurements below are the author's own structural and statistical tests on the 512-bit V2_C permutation. They inform design choices for `v0.2.0` and do not constitute an independent security certification.

This cryptanalysis note is independent of the earlier Cortex-M0 performance commits that also used the label Experiment 163.

## 1. Permutation under test

V2_C keeps Experiment 162's construction:

1. Init pre-mix: \(w_k \gets w_k + \mathrm{ROR}_{32}(w_{k+8}, 13)\) for \(k = 0..7\).
2. Experiment 161 V2 row update, with \(\mathrm{rc}_{r,j} = 65 + 4r + j\) and \(k_{r,j} = C_{\mathrm{dB}}[r \bmod 8] + \varphi\cdot\mathrm{rc}_{r,j}\).
3. Routing \(P(j,h) = ((j+h)\bmod 4,\,(h+1)\bmod 4)\) after each round.

The only change is the round schedule:

| Profile | Rounds | Countdown order |
|---|---:|---|
| `normal` | 8 | \(r = 7,6,5,4,3,2,1,0\) |
| `extra_safe` | 12 | \(r = 11,10,9,8,7,6,5,4,3,2,1,0\) |

The inverse undoes routing and the V2 row in the opposite order \(r = 0,1,\dots,R-1\), then subtracts the pre-mix: \(w_k \gets w_k - \mathrm{ROR}_{32}(w_{k+8}, 13)\).

- **Hardware / compiler:** 16-thread OpenMP x86-64 host, GCC 13.3.0, `-O3 -march=native -fopenmp -Wall -Wextra -lm`.
- **PractRand:** official 0.96 sources, `RNG_test stdin64 -tlmax 4GB`.
- **Reproduction:**
  ```sh
  gcc -O3 -march=native -fopenmp cryptanalysis/koe163_v2c_countdown.c -lm -o cryptanalysis/koe163_v2c_countdown
  ./cryptanalysis/koe163_v2c_countdown
  ./cryptanalysis/koe163_v2c_countdown --stream 8  | RNG_test stdin64 -tlmax 4GB
  ./cryptanalysis/koe163_v2c_countdown --stream 12 | RNG_test stdin64 -tlmax 4GB
  ```
  Host tests completed in 3.2 s. Each 4 GB PractRand run took about 55–70 s.

## 2. Round-trip invertibility

Each profile was tested on **1,000,000** random 512-bit states (`v2c_inv(v2c_fwd(S, R), R) == S`):

| Profile | Mismatches / 1,000,000 |
|---|---:|
| R = 8 countdown | 0 |
| R = 12 countdown | 0 |

Both forward/inverse pairs, including the inverted pre-mix, are exact.

## 3. Per-bit cube zero-sum test

For \(d = 20\) and \(d = 22\), 16 cubes were summed over the full \(2^d\) outputs. Cubes 0–7 include all 16 word MSB bits; every cube includes at least one word MSB. The recorded statistic is the number of zero bits in the 512-bit XOR, with random expectation \(256 \pm 11\) (\(\mathrm{sd} = \sqrt{128} \approx 11.31\)).

A fully unsaturated cube would score near 512. Saturation here means: no 512-zero cube, every cube inside \([223, 289]\) (\(\approx 3\sigma\)), and the 16-cube mean inside \([245, 267]\) (\(\approx 256 \pm 11\)).

| Profile | d | Mean zeros / 512 | Min | Max | Cubes in [245, 267] | Cubes in [223, 289] | Full-zero cubes | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| R = 8 | 20 | 261.19 | 242 | 285 | 8/16 | 16/16 | 0 | Saturated |
| R = 12 | 20 | 249.31 | 223 | 265 | 11/16 | 16/16 | 0 | Saturated |
| R = 8 | 22 | 255.31 | 239 | 270 | 14/16 | 16/16 | 0 | Saturated |
| R = 12 | 22 | 251.62 | 224 | 273 | 11/16 | 16/16 | 0 | Saturated |

Per-cube zero-bit counts:

- **R=8, d=20:** 250 285 263 250 267 268 268 257 253 243 277 269 277 248 262 242
- **R=12, d=20:** 239 257 257 258 258 254 258 265 242 234 245 223 257 238 259 245
- **R=8, d=22:** 270 239 256 254 251 251 264 249 250 250 256 262 258 263 256 256
- **R=12, d=22:** 252 242 248 258 250 249 273 263 258 252 224 251 266 258 238 244

Both profiles are fully saturated to the random level at \(d=20\) and \(d=22\). Individual cubes scatter around 256 as expected; none remains near a structured zero-sum.

## 4. Domain separation, R=8 vs R=12

On **1,000,000** random states, `V2_C(S, R=8)` and `V2_C(S, R=12)` were compared directly:

| Metric | Result |
|---|---|
| Collisions | 0 / 1,000,000 |
| Mean Hamming distance | 256.0113 bits |
| Min / max Hamming distance | 203 / 311 bits |

The two countdown profiles produce uncorrelated 512-bit outputs. The observed Hamming distances match a random 256-bit expectation; the 203–311 range is consistent with the tails of \(\mathrm{Binomial}(512, 1/2)\) over \(10^6\) trials.

## 5. PractRand 4 GB on the raw permutation

The generator zeros the 512-bit state, sets `w[0] = counter++` and `w[8] = counter++`, applies countdown V2_C, and writes the 64-byte state to `RNG_test stdin64 -tlmax 4GB`. Each profile was run twice; the PractRand tables reproduced exactly.

| Profile | 256 MB–2 GB | 4 GB result | Gap-16 at 4 GB |
|---|---|---|---|
| R = 8 | `no anomalies` through 2 GB | `[Low16/64]Gap-16:A  R=-4.3  p=1-4.6e-4  unusual` | **Present** |
| R = 12 | `no anomalies` at 128–512 MB; DC6 `unusual` at 1 GB; `[Low4/64]DC6-9x1Bytes-1` `mildly suspicious` at 2 GB | `[Low4/64]DC6-9x1Bytes-1 unusual` and `[Low1/64]DC6-9x1Bytes-1 unusual` | None reported |

R=8 4 GB excerpt:

```
length= 4 gigabytes (2^32 bytes), time= 55.5 seconds
  [Low16/64]Gap-16:A                R=  -4.3  p =1-4.6e-4   unusual
  ...and 255 test result(s) without anomalies
```

R=12 4 GB excerpt:

```
length= 4 gigabytes (2^32 bytes), time= 64.8 seconds
  [Low4/64]DC6-9x1Bytes-1           R=  +6.2  p =  2.6e-3   unusual
  [Low1/64]DC6-9x1Bytes-1           R=  +6.7  p =  1.2e-3   unusual
  ...and 254 test result(s) without anomalies
```

PractRand ranks `unusual` below `suspicious` / `FAIL`, and `RNG_test` still exited 0. The requested 4 GB criterion was a clean `no anomalies` line with no Gap-16 flag. That criterion is **not met**:

- **R=8** repeats a Gap-16 `unusual` result at 4 GB.
- **R=12** has no Gap-16 flag at 4 GB, but still reports two DC6 `unusual` results rather than `no anomalies`.

## 6. Conclusions

1. Countdown V2_C is invertible for both \(R=8\) and \(R=12\): \(10^6\) random states, 0 round-trip errors.
2. Per-bit cubes at \(d=20\) and \(d=22\) are saturated to the random \(256 \pm 11\) level on both profiles, including cubes that flip word MSB bits.
3. \(R=8\) and \(R=12\) are domain-separated: 0 collisions in \(10^6\) states and mean Hamming distance \(256.0113\).
4. PractRand 4 GB does **not** give a clean `no anomalies` pass. The 8-round countdown stream repeats `[Low16/64]Gap-16:A unusual`. The 12-round stream avoids Gap-16 at 4 GB but retains DC6 `unusual` flags. Treat the raw-permutation PractRand check as incomplete pending a longer run or a revised counter schedule.
