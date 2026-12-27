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
- `v04_lin_decomp` (CRYPTANALYSIS.md 9.14): decomposition of the 9.11 R = 2, 3
  trail correlations by rotation events: P(H) = 32^−k, E[f | H] = −1 and
  rest ≈ 0 at the measured precision; model hull of the R = 4 trail: 13 trails.
- `v04_duplex_lin` (CRYPTANALYSIS.md 9.15, phase A1): nonce-misuse sealing
  model (free round 1, free step-1 n1 lines under A2). Model minimum, output
  on any word, R = 2–6: D1 0, 0, 12, 36, 64; D2 0, 0, 10, 25, 50; lower
  bounds at R = 7, 8 (D2 R = 7: 75). One-sided (rate or capacity) minima are
  higher. Measured: 7 / 7 regime-2 trails and the regime-1 weight-0 bit-0
  trails consistent; D1 R=4 detected at about 2^−14 (model 2^−12); one
  full-word A2 trail not detected. KNOWN_L logging error fixed after the run
  (`65c1a09`), three trails re-measured.

## Open

Plan agreed on 2026-12-27 (`PLAQUE256_v04_jatkosuunnitelma_v2.md`, outside
the repository); A1 attacker model revised the same day in version 3, before
any A1 result (reasons there and in `cryptanalysis/v04_duplex_lin/PREREG.md`
1). Rate value control exists only in nonce-misuse sealing and in opening
(verification oracle); not in nonce-respecting sealing.

1. A1 (9.15): done, see above. Follow-ups for C: exact step-1 constant
   additions (the D1 R=2 rate trail needs A2 on full words; D1 R=4 measured
   about 2 below its model weight).
2. A2 (9.16): bit-level differential model of 9.6 for nonce-misuse sealing
   and for opening with fresh nonces (forgery), with the tag-XOR
   observation (tag1 ⊕ tag2 = capacity output difference).
3. D: committing bounds (CMT-1 / CMT-4) against ePrint 2026/1160, by hand.
4. C: exact constant additions (drop A2) and signed hulls; R = 4 trail
   measured by middle-start forced sampling (model E[f | H] ≈ 2^−6); proof
   or SAT check that f is constant on H for the R = 2, 3 trails.
5. B: FWHT divisibility and multi-mask differential-linear search on input
   subspaces (ePrint 2026/2471, 2026/1997).
6. E: RX quasidifferentials with constant compensation, 6-round zero-sum,
   side-channel scope in the threat model; neural distinguishers last.
7. Earlier open items kept: R = 6–8 linear search with longer limits; `inv`
   R = 4 word pairs (9.12); SUPERCOP / eBAEAD inclusion; external
   third-party cryptanalysis; untracked working files not published.
