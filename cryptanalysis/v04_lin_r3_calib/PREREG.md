# PLAQUE-256 v0.4.0 (V04_Y2): R = 3 calibration of the 9.11 linear-trail model `v04_lin_r3_calib` – preregistration

Date 2026-12-26, branch `v0.4-lin-r3-calib` (from main `817c044`; `v0.4-lin-milp`
is merged there as `9347ac1`). This file, `lincal.py`, `refvec.c` and
`run_all.sh` are committed before the locked run; results go to `REPORT.md`.
Constants (rc base 65, T_TAB, PHI), seeds, the mask pair, N and the rules
below are not changed after the results. ROADMAP_v0.4.md item 1 (check of the
9.11 model against the permutation at R = 3).

## 0. Question

CRYPTANALYSIS.md 9.11 found, within the independence model (A1, A2), an exact
minimum linear-trail weight W = 20 at R = 3, i.e. an estimated trail
correlation 2^−20 ≈ 9.54e-07. Does one measurement of this mask pair on the
real permutation show a correlation of that order, a clearly larger one (for
example from a linear hull), or nothing above the detection limit? No
security claim is made.

## 1. Mask pair (from `cryptanalysis/v04_lintrail/logs/search_R3.txt`, line `TRAIL R=3`)

Words w0 … w15 (hex); bit b of word k is bit 32k + b of the state.

- alpha (input of `perm_fwd`): `w4 = w6 = w7 = 00000001`, all others 0.
- beta (output after R = 3 rounds): `w2 = w3 = w5 = w6 = w8 = w9 = w13 = 00000001`,
  `w4 = w11 = 01000000`, all others 0.

The model gives no sign for the trail; the sign is measured, not predicted.

## 2. Measurement (`lincal.py`, GPU, CuPy 14.2.0, CUDA runtime 12.9)

corr = E[(−1)^(alpha·x ⊕ beta·P_3(x))]; sample i of a run with key K is
x[2k] ‖ x[2k+1] = mix64(K + (8i + k)·GOLDEN), k = 0..7 (the generator of
`v04_lintrail/lincheck.c`, with K given directly). agree = number of samples
with parity 0; corr = (2·agree − N)/N; z = corr·√N.

- **N = 2^44**, in two independent halves of N/2 = 2^43:
  seed_A = `0x7630346300000001`, seed_B = `0x7630346300000002`.
- Combined: agree_A + agree_B over N; 95 % interval corr ± 1.96/√N.
- Choice of N (rule given before the speed test: 2^45 if it fits in about
  6 h, else 2^44): logged speed test `logs/prelock_speed.txt` 1.466e9
  samples/s, i.e. 2^45 ≈ 6.67 h and 2^44 ≈ 3.33 h, so N = 2^44. If
  |corr| = 2^−20 exactly, the expected |z| at 2^44 is 4.00, at the detection
  threshold: the run detects such a correlation only about half the time.

## 3. Self-tests (`lincal.py selftest`, all must PASS; run again at the start of the locked run)

- S1: GPU `perm_fwd` bit-exact against the C99 `perm_fwd` (`refvec.c`, using
  `../v04_night/common.h`, which passes REF4/REF5/REF8) and against
  `ref/plaque256_ref.py`, R = 1, 2, 3 (and 4, 5, 8), 64 states each
  (bytes(range(64)) and 63 SplitMix64 states, seed `0x7630346300000003`).
- S2: GPU sampler equal to the Python sampler on 4,096 samples, and the GPU
  agreement count for the R = 3 mask pair equal to the Python count with
  `ref.permute` on those samples.
- S3 (positive control): the 9.11 R = 2 minimum trail (W = 5; IN
  `w8 = w10 = w11 = 00000001`, OUT `w1 = w10 = 00000001`, `w7 = 01000000`),
  N = 2^30, key seed_S ⊕ 2: PASS iff corr < 0 and |log2|corr| + 5| ≤ 0.05
  (the sign measured in 9.11 was negative).
- S4 (null control): one random mask pair (16 + 16 words from mix64 of
  `0x7630346300000004`, printed in the log), R = 3, N = 2^30: PASS iff
  |z| < 4.

## 4. Interpretation rule (fixed before the results)

- **Detection:** two-sided, |z_combined| ≥ 4.0.
- Reported in all cases: corr, z and sign of each half (A, B) and whether the
  signs agree; combined corr, z, 95 % interval, log2|corr| and
  |corr| / 2^−20.
- Comparison with the model prediction 2^−20 (one class, by the first rule
  that applies):
  1. |z_combined| < 4.0: **below the detection limit** (|corr| not shown to
     differ from 0; the 95 % interval is reported, and whether it contains
     ±2^−20).
  2. Detected and the 95 % interval of |corr| lies entirely above 2^−20:
     **larger than the trail estimate** (consistent with hull gain; the hull
     itself is not measured).
  3. Detected and the interval lies entirely below 2^−20: **smaller than the
     trail estimate**.
  4. Otherwise (detected, interval contains 2^−20): **same order as the
     model**.
- No other mask pair is measured in the locked run. No pass/fail of the
  permutation is derived from this.

## 5. Smoke tests before lock (not used as results)

- First `selftest` run: S2 FAILed (GPU 2072 vs Python 2097) because of a
  bug in the Python side (numpy uint32 overflow in the parity helper); fixed
  in `py_perm`, then GPU 2072 = Python 2072. The GPU code was not changed.
- An NVRTC option error (`-O3`) was removed before the first run.
- Logged pre-lock runs (not in git): `logs/prelock_selftest.txt` (SELFTEST
  PASS; sha256 `74d35a81…1db4`) and `logs/prelock_speed.txt` (sha256
  `09adf078…7943`). An earlier unlogged speed test gave 1.57–1.59e9 samples/s.

## 6. Run

`run_all.sh`: `logs/run.txt` (`lincal.py run 44`, self-test first), start and
end time in `logs/start.txt`. Logs are not in git.
