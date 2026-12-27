# PLAQUE-256 v0.4.0 (V04_Y2): R = 3 calibration of the 9.11 linear-trail model `v04_lin_r3_calib` – results

Preregistration `PREREG.md` and code `lincal.py`, `refvec.c`, `run_all.sh`
(commit `445fc45`, before the locked run), branch `v0.4-lin-r3-calib`
(from main `817c044`).
Run: `./cryptanalysis/v04_lin_r3_calib/run_all.sh` (`lincal.py run 44`),
2026-12-26T20:47:43Z – 2026-12-27T01:22:29Z, rc = 0; NVIDIA GeForce RTX 3060
Laptop GPU, CuPy 14.2.0, CUDA runtime 12.9.
Seeds: seed_A `0x7630346300000001`, seed_B `0x7630346300000002` (N/2 = 2^43
each); self-tests `0x7630346300000003`, null control `0x7630346300000004`.
Logs in `logs/` (not in git), sha256:

| File | sha256 |
|---|---|
| `run.txt` | `3fd79963f452e339717044d8a0bdf08fb35396c57d80e0636f4ffcfeb45cf44d` |
| `start.txt` | `6736028273c96f28719145ce7dc62806ffa06b0f718d7090eede0238d31f677b` |
| `prelock_selftest.txt` | `74d35a8118ebd9acbe1a83895001d0b6bfdc43cf786a6ba49077f7e7db4d1db4` |
| `prelock_speed.txt` | `09adf0780aac87eccf44be8705e377b13410ecd4abca8030069f0eb1f3ef7943` |

One statistical measurement of one mask pair; **not a security proof**.

## 1. Errors and limitations (first)

- No run failed; the self-test at the start of the locked run PASSed
  (section 2). Before the lock, one self-test (S2) FAILed because of a bug in
  its Python side (numpy uint32 overflow); fixed before the lock, recorded
  in PREREG.md 5.
- **Power.** N = 2^44 (2^45 would have taken about 6.67 h by the logged
  speed test). If |corr| = 2^−20, the expected |z| is 4.00, at the
  threshold, so a correlation of exactly the model size is detected only
  about half the time. A result below the threshold therefore does not
  separate "model size" from "zero".
- The run took 4.58 h, not the 3.33 h of the speed test; half A took 9,607 s
  and half B 6,874 s (cause not examined; possibly GPU clock changes). This
  does not change the counts.
- Only one mask pair (the 9.11 minimum trail) was measured; the linear hull
  around it was not. The model gives no sign, so the sign is not a test.
- The 95 % interval below is reported as the preregistration requires; it is
  not the detection rule (|z| ≥ 4.0).

## 2. Self-tests (AJETTU, `logs/run.txt`)

| Test | Result |
|---|---|
| S1 GPU `perm_fwd` vs C99 `refvec.c` and `ref/plaque256_ref.py`, R = 1, 2, 3, 4, 5, 8, 64 states each | 0 / 64 mismatches for every R and both references: PASS |
| S2 GPU sampler (4,096 samples) and R = 3 agreement count vs Python | 0 mismatches; 2,072 = 2,072: PASS |
| S3 positive control, 9.11 R = 2 trail (W = 5), N = 2^30 | corr −3.125484e-02, log2\|corr\| −4.9998, z −1024.16: PASS |
| S4 null control, random mask pair, R = 3, N = 2^30 | corr −1.352467e-05, z −0.443: PASS |

## 3. Result (AJETTU)

Mask pair (9.11, R = 3, W = 20): alpha `w4 = w6 = w7 = 00000001`; beta
`w2 = w3 = w5 = w6 = w8 = w9 = w13 = 00000001`, `w4 = w11 = 01000000`.

| Part | N | agree | corr | z |
|---|---|---|---|---|
| Half A (seed_A) | 2^43 | 4,398,042,355,676 | −9.448349e-07 | −2.802 |
| Half B (seed_B) | 2^43 | 4,398,044,229,061 | −5.188765e-07 | −1.539 |
| **Combined** | 2^44 | 8,796,086,584,737 | **−7.318557e-07** | **−3.070** |

- Signs of the halves: both negative (agree).
- Combined 95 % interval: [−1.199156e-06, −2.645553e-07].
- log2|corr| = −20.38; |corr| / 2^−20 = 0.767 (model 2^−20 = 9.536743e-07).
- The interval contains −2^−20 and does not contain +2^−20; it does not
  contain 0.

## 4. Classification (rule 4 of PREREG.md)

|z_combined| = 3.070 < 4.0: **class 1, below the detection limit.** The
measured value is not counted as a detection. The 95 % interval contains
−2^−20 (the model magnitude with a negative sign).

## 5. Reading

At R = 3 the measurement of the 9.11 minimum trail mask pair is compatible in
size with the model estimate 2^−20 (point estimate 0.77 · 2^−20, both halves
negative), but below the preregistered detection threshold, so it does not
confirm the model at R = 3. No hull gain much above 2^−20 is seen for this
mask pair: by the interval, |corr| ≤ 1.26 · 2^−20 at 95 %. A larger N
(for example 2^46, expected |z| 8 at 2^−20) would be needed for a decision.
No security claim is made.
