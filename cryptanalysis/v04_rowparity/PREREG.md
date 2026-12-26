# PLAQUE-256 v0.4.0 (V04_Y2): R = 1 row-parity correlation `v04_rowparity` – preregistration

Date 2026-12-26, branch `v0.4-rowparity` (from main `4a0e595`). This file,
`rowpar.c` and `run_all.sh` are committed before the full run; results go to
`REPORT.md`. Constants (rc base 65, T_TAB, PHI), seeds and sample size are not
changed after the results.

## 0. Background

`cryptanalysis/v04_gpu2/REPORT.md` (LIN R = 1, control) flagged 4 cells:
row parity a0⊕b0⊕c0 of row j → output bit 0 of w7 / w11 / w15 / w3 (j = 0..3),
corr 9.2e-4 – 9.9e-4, reproduced with a fresh key. The structure was not
analysed there.

## 1. Derivation (hypothesis)

Row j of round index r = 0 (R = 1): rc = 65 + j, k = T_TAB[0] + PHI·rc,
n1 = ((d + c + rc)·PHI) >> 27, n2 = ((a' ^ rc)·PHI) >> 27,
a' = a + ror(k + d + c, n1), b' = b + ror(k + a' + d, n2).
The routing places b' of row j in output word ORDER^-1(4j + 1) = w7, w11, w15, w3.
Bit 0 of a sum is the XOR of the bits 0, and ror(x, 0) = x. Hence, if n1 = 0:
a'0 = a0 ⊕ k0 ⊕ d0 ⊕ c0; if also n2 = 0: b'0 = b0 ⊕ k0 ⊕ a'0 ⊕ d0 = a0 ⊕ b0 ⊕ c0.

- **H1 (deterministic):** in the case n1 = n2 = 0 the mask agrees in every sample.
- **H2 (approximate):** corr ≈ P(n1 = 0, n2 = 0) ≈ 2^-10; the other three cases
  contribute corr − P(n1 = 0, n2 = 0), which is reported with its z.

## 2. Measurement

`rowpar 36`: per row j, N = 2^36 uniform (a, b, c, d) from SplitMix64
(key mix64(`0x7630347200000001` ⊕ j), two outputs per sample). Counts of
agreement per case (n1 = 0?, n2 = 0?). Self-tests: `ref_check` (REF4/5/8) and the
row computation equal to word ORDER^-1(4j+1) of `perm_fwd(s, 1)` on 65,536 states.

Decision rules: H1 holds if the mismatch count in case n1 = n2 = 0 is 0 for all
four rows. For H2, the residual corr − P(n1 = 0, n2 = 0) is called nonzero if
|z| > 3.023 (two-sided, α = 0.01, Bonferroni over 4 rows).

## 3. Smoke test before lock

`rowpar 20` run for timing and output format (0.01 s; case n1 = n2 = 0
mismatches 0 in all rows). Smoke results are not used as results.

## 4. Run

`run_all.sh`, log `logs/rowpar.txt` (not in git).
