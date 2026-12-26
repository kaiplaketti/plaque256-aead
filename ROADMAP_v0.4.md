# PLAQUE-256 v0.4 roadmap (post-release)

Development record after tag `v0.4.0` and ePrint 2026/3621. The `v0.4.0`
specification, tag and paper are fixed; items below are analysis and
tooling only, not changes to the permutation. Not a security certification.

## Done

- `v04_night` (CRYPTANALYSIS.md 9.7): PractRand to 256 GiB, inverse direction,
  rotational test, single-bit GPU linear scan.
- `v04_gpu2` (CRYPTANALYSIS.md 9.8): 1,012-mask linear scan R = 4–6 (N = 2^32),
  MSB/LSB differential-linear scan R = 3–5 (N = 2^28).

## In progress

- `v04_rowparity`: explain the R = 1 row-parity correlation of the `v04_gpu2`
  control (a0⊕b0⊕c0 → b'0 when both data-dependent rotations are 0).

## Open

1. Linear-trail lower bound (MILP), the counterpart of the differential
   bound in CRYPTANALYSIS.md 8.4.
2. Follow-up of the `inv` R = 4 PractRand FAIL (9.7) on the inverse direction.
3. SUPERCOP / eBAEAD: submission of `plaque256v40normal` and
   `plaque256v40extrasafe` sent 2026-12-25; wait for inclusion. Optional
   optimized implementation.
4. External third-party cryptanalysis.
5. Untracked working files (`DEBATE_*.md`, `V04_INV_ZEROSUM_REBOUND.md`,
   `v04_inv_rebound/`, `y2_targeted.py`): decide whether to publish.
