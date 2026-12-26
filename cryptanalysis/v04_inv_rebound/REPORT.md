# PLAQUE-256 v0.4.0 (V04_Y2): inverse direction, inside-out zero-sum and middle-start rebound `v04_inv_rebound` – logged re-run

Program `v04_inv_zerosum_rebound.c` (written 2026-12-24, unchanged; sha256
`40cc7b1e159ca67fcf97092bd5e90ea5a97c501da1651ad0005a50696f5f0716`), with
`ref_check.c` and `run_all.sh` (commit `a89c975`, before this run), branch
`v0.4-rowparity`. Run: `./cryptanalysis/v04_inv_rebound/run_all.sh`,
2026-12-26T14:57:04Z – 14:57:19Z, gcc 13.3.0, `OMP_NUM_THREADS=16`, exit code 0.
Log `logs/rebound.txt` (not in git), sha256
`11238ec5b51fb44448b69d4aa7ee164d34468e011f86052e7d564ca7bd2982b0`.
Seed base `0x20261224` (SplitMix64; per test, round split and thread/structure
index, see the source). The results are statistical and structural tests of
the keyless permutation; **they are not a security proof**.

## 1. Errors and limitations (first)

- **Exploratory, not preregistered.** The program, thresholds and test choice
  were made on 2026-12-24 without a preregistration; the first results were in
  the untracked working note `V04_INV_ZEROSUM_REBOUND.md`, which had no log.
  This report replaces those numbers by the logged re-run below.
- **Test 3 depends on the thread count.** Each thread seeds its own generator
  from its thread index and draws N / threads pairs, so the counts change with
  `OMP_NUM_THREADS` (checked: the 4R `2+1+1` in-count is 33,127 with 8 threads,
  33,323 with 16, 33,445 with 32). With 16 threads a second run gave identical
  output. The working note's 4R–7R values (e.g. 33,130 / 33,124) were not
  reproduced with 8, 16 or 32 threads; its thread count is unknown.
- **Test 1a:** the cell labels of max |z| (in → out) depend on thread
  scheduling when several cells tie; the counts and max |z| values are
  identical in two 16-thread runs.
- The working note omitted the `3+2`, T = 16 zero-sum row; it is in the log.
- The inverse permutation is not used by the AEAD mode; Tests 1–3 concern the
  keyless permutation only. The SAC threshold 5.5 and the rebound |z| > 5
  threshold were not derived from a stated family-wise α for all tests.
- Self-tests PASS: `perm_fwd` vs REF4 / REF5 / REF8 (`ref_check.c`, program
  included unchanged) and `perm_inv(perm_fwd(s, R), R) = s` for R = 1..12
  (120,000 states, 0 failures).

## 2. Test 1a: inverse SAC, 512 single-bit input differences (AJETTU)

| R | N | cells with \|z\| > 5.5 | max \|z\| | mean \|p − 0.5\| |
|---|---|---|---|---|
| 2 | 4,096 | 110,195 / 262,144 | 64.00 | 0.20648 |
| 3 | 8,192 | 16,378 / 262,144 | 90.51 | 0.03049 |
| 4 | 8,192 | 0 / 262,144 | 5.10 | 0.00441 |

## 3. Test 1b: inverse GF(2) rank, Pr = 1 difference relations (AJETTU)

640 base points per R; differences: 512 single bits, 65,535 MSB subsets,
65,535 LSB subsets. Entries: differences with a rank deficiency (max deficiency).

| R | single bit | MSB subsets | LSB subsets |
|---|---|---|---|
| 3 | 128 / 512 (32) | 4 / 65,535 (32) | 4 / 65,535 (24) |
| 4 | 0 / 512 (0) | 0 / 65,535 (0) | 0 / 65,535 (0) |
| 5 | 0 / 512 (0) | 0 / 65,535 (0) | 0 / 65,535 (0) |

## 4. Test 2: inside-out zero-sum, d = 16 (AJETTU)

16 active bits in w0[0..15] at the middle, Rb rounds inverse and Rf rounds
forward, T independent structures of 2^16 states. A bit is balanced if its
XOR sum is 0 in all T structures.

| Rb + Rf (R) | T | balanced input bits | balanced output bits | same bit both |
|---|---|---|---|---|
| 1 + 1 (2) | 16 | 470 | 412 | 370 |
| 2 + 1 (3) | 16 | 273 | 411 | 208 |
| 1 + 2 (3) | 16 | 465 | 32 | 32 |
| 2 + 2 (4) | 16 | 274 | 32 | 32 |
| 2 + 3 (5) | 16 | 271 | 0 | 0 |
| 3 + 2 (5) | 16 | 41 | 32 | 0 |
| 3 + 2 (5) | 32 | 36 | 32 | 0 |
| 3 + 3 (6) | 16 | 44 | 0 | 0 |
| 4 + 2 (6) | 16 | 0 | 32 | 0 |
| 4 + 3 (7) | 16 | 0 | 0 | 0 |

## 5. Test 3: middle-start rebound (AJETTU)

Middle round, row 0: pairs with Δc = Δd = 0x80000000 that satisfy rot_b = 24,
Δb' = 0x80 and Δc' = 0, then Rb rounds inverse and Rf rounds forward
(R = Rb + 1 + Rf). Word zeros: words with zero difference summed over pairs;
max |z| over the 512 difference bits (count of bits with |z| > 5).

| Rb + 1 + Rf (R) | N | word zeros in | word zeros out | both | max \|z\| in | max \|z\| out |
|---|---|---|---|---|---|---|
| 1 + 1 + 1 (3) | 262,144 | 2,359,296 | 2,097,152 | 262,144 | 512.00 (447) | 512.00 (288) |
| 2 + 1 + 1 (4) | 1,048,576 | 33,323 | 8,388,608 | 33,323 | 1024.00 (127) | 1024.00 (288) |
| 1 + 1 + 2 (4) | 1,048,576 | 9,437,184 | 0 | 0 | 1024.00 (447) | 3.95 (0) |
| 2 + 1 + 2 (5) | 1,048,576 | 32,930 | 0 | 0 | 1024.00 (127) | 3.61 (0) |
| 3 + 1 + 2 (6) | 1,048,576 | 0 | 0 | 0 | 3.13 (0) | 3.28 (0) |
| 2 + 1 + 3 (6) | 1,048,576 | 33,159 | 0 | 0 | 1024.00 (127) | 3.12 (0) |
| 3 + 1 + 3 (7) | 1,048,576 | 0 | 0 | 0 | 4.75 (0) | 3.92 (0) |

## 6. Reading

- Inverse direction: SAC deviations and Pr = 1 rank relations are present at
  R = 3 and absent at R = 4 (and R = 5 for the rank test) with these sample
  sizes.
- Inside-out zero-sum: with 3 inverse and 2 forward rounds (5 rounds in
  total, 2^16 states per structure) 36 input bits and 32 output bits are
  balanced in all 32 structures. With 6 rounds (3 + 3, 4 + 2) one side has no
  balanced bits; with 7 rounds (4 + 3) neither side has any.
- Rebound: on the forward side no word zeros and no bit with |z| > 5 from
  Rf = 2 on; on the inverse side the bias vanishes from Rb = 3 on.
- These results do not establish a security margin.
