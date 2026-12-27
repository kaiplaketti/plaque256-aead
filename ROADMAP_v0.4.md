# PLAQUE-256 v0.4 roadmap (post-release)

Development record after tag `v0.4.0` and ePrint 2026/3621. The `v0.4.0`
specification, tag and paper are fixed; items below are analysis and
tooling only, not changes to the permutation. Not a security certification.

## Done

- `v04_night` (CRYPTANALYSIS.md 9.7): PractRand to 256 GiB, inverse direction,
  rotational test, single-bit GPU linear scan.
- `v04_gpu2` (CRYPTANALYSIS.md 9.8): 1,012-mask linear scan R = 4–6 (N = 2^32),
  MSB/LSB differential-linear scan R = 3–5 (N = 2^28).
- `v04_rowparity` (CRYPTANALYSIS.md 9.9): the R = 1 row-parity correlation of
  the `v04_gpu2` control is the 2^-10 event that both data-dependent rotations
  of the row are 0 (then b'0 = a0⊕b0⊕c0 exactly).
- `v04_inv_rebound` (CRYPTANALYSIS.md 9.10): logged re-run of the inverse SAC,
  inverse rank, inside-out zero-sum and rebound program (exploratory).
- `v04_lintrail` (CRYPTANALYSIS.md 9.11): bit-level linear-trail weight search
  under the independence assumption (SAT, not MILP): model minimum 0, 5, 20,
  46, 72 for R = 1–5, lower bounds for R = 6–8; model estimates, not proven
  bounds.
- `v04_invpr` (CRYPTANALYSIS.md 9.12): the `inv` R = 4 PractRand FAIL of 9.7
  reproduces with two new random bases and counters in w0, w4, w8, w12
  (12 / 12 FAIL, same test); not seen in any single output word to 4 GiB.
- `v04_lin_r3_calib` (CRYPTANALYSIS.md 9.13): the 9.11 R = 3 minimum trail
  (W = 20) measured at N = 2^44: corr −7.32e-07, z −3.07, below the
  preregistered threshold 4.0 (about 50 % power at 2^−20).

## Open

1. Linear trails, follow-up of 9.11 / 9.13: R = 6–8 with longer solver
   limits; the R = 3 mask pair with a larger N (2^46) for a decision; hulls.
2. `inv` R = 4, follow-up of 9.12: which word pairs of one block carry the
   `mod3n(5)` deviation; the same layouts at R = 5.
3. SUPERCOP / eBAEAD: submission of `plaque256v40normal` and
   `plaque256v40extrasafe` sent 2026-12-25; wait for inclusion. Optional
   optimized implementation.
4. External third-party cryptanalysis.
5. Untracked working files (`DEBATE_*.md`, `V04_INV_ZEROSUM_REBOUND.md`,
   `y2_targeted.py`): not published (no logs; the debates contain unverified
   claims). The rebound program is published as 9.10.
