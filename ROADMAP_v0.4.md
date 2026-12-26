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

## Open

1. Linear trails, follow-up of 9.11: R = 6–8 with longer solver limits;
   check of the model (A1, A2) against the permutation at R = 3; hulls.
2. Follow-up of the `inv` R = 4 PractRand FAIL (9.7) on the inverse direction.
3. SUPERCOP / eBAEAD: submission of `plaque256v40normal` and
   `plaque256v40extrasafe` sent 2026-12-25; wait for inclusion. Optional
   optimized implementation.
4. External third-party cryptanalysis.
5. Untracked working files (`DEBATE_*.md`, `V04_INV_ZEROSUM_REBOUND.md`,
   `y2_targeted.py`): not published (no logs; the debates contain unverified
   claims). The rebound program is published as 9.10.
