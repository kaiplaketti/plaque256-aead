# PLAQUE-256 v0.4.0 (V04_Y2): R = 1 row-parity correlation `v04_rowparity` – results

Preregistration `PREREG.md` and code `rowpar.c`, `run_all.sh` (commit `29959be`,
before the full run), branch `v0.4-rowparity`.
Run: `./cryptanalysis/v04_rowparity/run_all.sh`, 2026-12-26T14:54:10Z –
14:56:48Z, gcc 13.3.0, exit code 0.
Log `logs/rowpar.txt` (not in git), sha256
`f73177d1aebf0835441fd1fb0b700b8c57a6546d058ceeb6c80a3fee81a3344a`.
Seed `0x7630347200000001` (key mix64(seed ⊕ j) per row), N = 2^36 per row.
The results are statistical measurements of one row at R = 1; **they are not a
security proof**.

## 1. Errors and limitations (first)

- No run failed; self-tests PASS: `ref_check` (REF4 / REF5 / REF8) and the row
  computation equal to word ORDER^-1(4j+1) of `perm_fwd(s, 1)` on 65,536 states
  × 4 rows (output words w7, w11, w15, w3, as flagged in `v04_gpu2`).
- Only round index r = 0 (R = 1) and only the mask a0⊕b0⊕c0 → b'0 were
  measured. Propagation of this case to R ≥ 2 was not studied.
- Rows 2 and 3 give the same corr to five digits (+9.7789e-04); the agreement
  counts are 34,393,338,398 and 34,393,338,441 (difference 43), recomputed from
  the log. This is a numerical coincidence of two independent keys, not a
  duplicated run.

## 2. Results (AJETTU)

| Row j | rc | corr | z | P(n1 = 0, n2 = 0) | mismatches when n1 = n2 = 0 | corr − P(n1 = 0, n2 = 0) | z of residual |
|---|---|---|---|---|---|---|---|
| 0 | 65 | +9.7336e-04 | +255.161 | 9.7647e-04 | 0 / 67,102,699 | −3.1123e-06 | −0.816 |
| 1 | 66 | +9.7512e-04 | +255.621 | 9.7649e-04 | 0 / 67,103,661 | −1.3697e-06 | −0.359 |
| 2 | 67 | +9.7789e-04 | +256.348 | 9.7654e-04 | 0 / 67,107,291 | +1.3500e-06 | +0.354 |
| 3 | 68 | +9.7789e-04 | +256.348 | 9.7664e-04 | 0 / 67,114,049 | +1.2529e-06 | +0.328 |

Conditional correlations in the other three cases (n1 ≠ 0 or n2 ≠ 0):

| Row j | n1 ≠ 0, n2 ≠ 0 (P 9.3848e-01) | n1 ≠ 0, n2 = 0 (P ≈ 3.027e-02) | n1 = 0, n2 ≠ 0 (P ≈ 3.027e-02) |
|---|---|---|---|
| 0 | −3.7881e-06 (z −0.962) | +1.0630e-05 (z +0.485) | +3.9927e-06 (z +0.182) |
| 1 | −5.1286e-07 (z −0.130) | −9.1497e-06 (z −0.417) | −2.0196e-05 (z −0.921) |
| 2 | +1.6857e-06 (z +0.428) | +1.9518e-05 (z +0.890) | −2.7183e-05 (z −1.240) |
| 3 | +9.6692e-07 (z +0.246) | −9.2371e-06 (z −0.421) | +2.0648e-05 (z +0.942) |

## 3. Decision under PREREG 2

- **H1 holds:** mismatch count 0 in case n1 = n2 = 0 for all four rows, i.e.
  b'0 = a0 ⊕ b0 ⊕ c0 in every sample of that case, as derived in PREREG 1.
- **H2: residual not nonzero:** |z| of corr − P(n1 = 0, n2 = 0) is at most
  0.816 < 3.023 for all rows. The other three cases contribute no measurable
  correlation at N = 2^36 (|cond z| ≤ 1.240).

## 4. Reading

The `v04_gpu2` LIN R = 1 cells (corr 9.249e-04 – 9.866e-04 at N = 2^28) are
explained by the event that both data-dependent rotation counts of the row
are 0, P ≈ 9.765e-04 ≈ 2^-10. In that event the additions reduce to XOR in
bit 0 and k and d cancel. The result concerns one round of the
permutation and does not establish anything about R ≥ 2 or a security margin.
