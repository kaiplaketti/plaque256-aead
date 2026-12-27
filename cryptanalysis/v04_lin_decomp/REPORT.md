# PLAQUE-256 v0.4.0 (V04_Y2): decomposition of linear-trail correlations by rotation events `v04_lin_decomp` – results

Preregistration `PREREG.md` and code `hull.py`, `decomp.py`, `run_all.sh`
(commit `fd22b35`, before the locked run), branch `v0.4-lin-decomp` (from main
`5c3fdee`). Post-run fix `5beaf12` (report output only, section 1).
Run: `./cryptanalysis/v04_lin_decomp/run_all.sh`, 2026-12-27T10:56:18Z –
12:10:26Z, exit code 0; re-run of the R = 2 forced job afterwards (section 1).
CuPy 14.2.0 (RTX 3060 Laptop GPU), PySAT 1.9 / CaDiCaL 1.9.5.
Seeds: R = 2 unforced `0x7630346400000010`, R = 3 unforced A / B
`0x7630346400000011` / `…12`, R = 2 forced `…20`, R = 3 forced `…21`; null
pairs `…04`; self-tests `…03`.
Logs in `logs/` (not in git), sha256:

| File | sha256 |
|---|---|
| `start.txt` | `aaa599db39a584bbeeccb7df9121ebf9000db3bb6323b2e192b0f57a92efae2c` |
| `hull_R2.txt` | `dfe4b33c69579c34d831d7256fe420fcb9292f88dccf23556695fc6f9bc56136` |
| `hull_R3.txt` | `203a9edbcba0a54abcc59b54457cc7067a61eb19d2b9a3c07bb90c5589b31c87` |
| `hull_R4.txt` | `abbd5b0ce86ed51aaf8d4ef643ed0927a7b66f9f91f4c967bba5baa800d10e9e` |
| `decomp_R2_f0.txt` | `fb56a4eeb38f333b7fac10316bd7ab55c965f8763add49d84e2641cfffe1aa7e` |
| `decomp_R3_f0_A.txt` | `18b72a9e453b729928584376134dfef45371b196c21836e85f9528133cf195b6` |
| `decomp_R3_f0_B.txt` | `e0a51cc8913aa1e254f8b31ca0ae45500d7f62d78a487ca1e8c8ad56db2a52c1` |
| `decomp_R2_f1_crashed.txt` | `ef3d31b1dd2d182a1f5938702d43ed4840f881c9602c1ba9cb36e4cf3b9336b3` |
| `decomp_R2_f1.txt` (re-run) | `3a3f4d1e6516fcdecf3b0fea4c922be8435884948c317a9fcc374a75b798c207` |
| `decomp_R3_f1.txt` | `1207d480015742f13be874b59ded51effc2e0d8636391fcd009769f7baed5733` |
| `combine_R2.txt` | `72effc71c45532eb6b675d507fa4dac5dfba618cb692099e06c5507953972f32` |
| `combine_R3.txt` | `ebf7e349a6811fa86f94c0840103271bcfb3c733a0941e37dcc052619fa1e9e7` |

Statistical measurements of two trails of the keyless permutation, and an
enumeration inside a model; **not a security proof**.

## 1. Errors and limitations (first)

- **EPÄONNISTUI, then repaired:** the R = 2 forced job printed its counters
  and then crashed in `report()` (division by zero in z for P(H | E0), whose
  model value is 1 when H = E0). The measurement kernels were not changed;
  `report()` was fixed and a `combine` mode was added in commit `5beaf12`, and
  the job was re-run. The re-run counters are identical to the logged
  counters of the crashed run (both logs kept).
- `combine` (PREREG 2: "combined by summing the counters"; PREREG 5:
  z_diff) was written after the locked run. It reads the counters from the
  run logs and prints "seed 0x0" as a placeholder. The line "rest within E0"
  of the forced runs is **post hoc** (not in PREREG.md).
- Self-tests PASS at the start of every run (S1–S3 of PREREG.md 4).
- Only two trails (the 9.11 R = 2 and R = 3 minimum trails) were measured;
  the R = 4 trail only in the model hull enumeration. The "rest" is a
  difference of two estimates, measured to about 1/√N.
- The hull enumeration is within the 9.11 model (A1, A2, no signs).
- No null pair reached |z| ≥ 4 (max |z| 2.325, R = 3 half A, null pair 1).

## 2. Part 1: model hull (AJETTU)

All three enumerations COMPLETE (no limit or timeout).

| R | Weight bound | Trails with the 9.11 masks | Active rotations |
|---|---|---|---|
| 2 | ≤ 13 | 1 (weight 5) | (0, row 2, n1, 0) |
| 3 | ≤ 26 | 1 (weight 20) | (0, row 1, n1, 0), (2, row 2, n3, 8), (2, row 3, n2, 0), (2, row 3, n3, 0) |
| 4 | ≤ 50 | 13: weight 46 (1), 48 (4), 50 (8) | the same 8 rotations in all 13 (additions 6, 8, 10) |

## 3. Part 2: unforced decomposition (AJETTU)

| Quantity | R = 2, N = 2^40 | R = 3, N = 2^43 (A + B) | Model |
|---|---|---|---|
| P(H) | 3.125008e-02 (ratio 1.00000, z +0.462) | 9.539929e-07 (ratio 1.00033, z +0.967) | 32^−1 / 32^−4 = 9.536743e-07 |
| N_H | 34,359,822,680 | 8,391,410 | – |
| E[f \| H] | −1 (minority count 0) | −1 (minority count 0) | ±1 |
| Event frequencies ×32 | 1.00000 (z +0.462) | 1.00000 for E0–E3 (z −1.410, +0.187, −0.084, +1.261) | 1 |
| rest | +6.394093e-07 (z +0.670) | +3.327402e-07 (z +0.987) | ≈ 0 |
| Total corr | −3.124944e-02 | −6.212526e-07 (z −1.843) | −P(H) |
| E[f \| E0] | −1 | −3.186281e-05 (SE 1.907e-06) | −32^−3 = −3.0518e-05 |

R = 3 halves: P(H) ratio 0.99975 (A) and 1.00092 (B); rest z +0.819 and
+0.576; total corr z −1.180 and −1.426.

## 4. Part 3: forced first-round event (AJETTU)

| Quantity | R = 2, N = 2^36 | R = 3, N = 2^42 | Model |
|---|---|---|---|
| E0 hits | all (forced) | all (forced) | – |
| P(H \| E0) | 1 (H = E0) | 3.051957e-05 (ratio 1.00007, z +0.755) | 32^−3 = 3.051758e-05 |
| E[f \| H] | −1 (minority 0 of 2^36) | −1 (minority 0 of 134,226,473) | ±1 |
| E[f \| E0] | −1 | −3.105121e-05 (SE 4.768e-07, z −65.1) | −3.0518e-05 |
| z_diff forced vs unforced | +0.000 | −0.413 | – |
| (post hoc) rest within E0 | 0 | −5.316413e-07 (z −1.115) | ≈ 0 |

## 5. Classification (rules of PREREG.md 5)

- **E[f | H]:** "exact on the sample" for both trails, in both the unforced
  and the forced runs (minority count 0; for R = 3 in 8,391,410 + 134,226,473
  samples of H).
- **P(H), event frequencies, P(H | E0):** all |z| < 4, consistent with 32^−k
  (A1) for these events.
- **rest:** |z_rest| < 4 for both R; no contribution outside H detected.
- **Forced vs unforced:** |z_diff| < 4; no method inconsistency.
- **Null pairs:** none flagged.

## 6. Reading

For the 9.11 minimum trails at R = 2 and R = 3 the measured decomposition
matches the model term by term: the active rotations take the trail's amounts
with frequency 32^−k (for R = 3 within 0.03 % of 2^−20, z ≈ 1), on that event
the masked parity is constant (f = −1 in every sampled case), and no other
contribution is visible at the 1/√N level. The total R = 3 correlation is
therefore about −P(H) ≈ −2^−20, which is consistent with 9.13 (−0.77 · 2^−20,
z −3.07) without being combined with it. The constant parity on H is a
sampled observation; whether it holds for all states in H (a provable
property) is not shown here. The forced sampler reproduced the unforced
conditional value with 32× fewer samples for the same number of E0 hits. Within the model, the
R = 4 trail has a hull of 13 trails that share one set of 8 rotations.
These results concern two trails of the keyless permutation; they make no
statement about other masks, about R ≥ 4 on the real permutation, or about
the security of the AEAD mode.
