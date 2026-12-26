# PLAQUE-256 v0.4.0 (V04_Y2): `inv` R = 4 PractRand FAIL follow-up `v04_invpr` – preregistration

Date 2026-12-26, branch `v0.4-inv-practrand` (from main `9347ac1`). This file,
`istream.c` and `run_all.sh` are committed before the full run; results go to
`REPORT.md`. Constants (rc base 65, T_TAB, PHI), seeds, stream layouts,
lengths and the classification rule below are not changed after the results.
ROADMAP_v0.4.md item 2.

## 0. Question

CRYPTANALYSIS.md 9.7: the `inv` stream (perm_inv, R = 4) FAILed PractRand at
4 GiB with `mod3n(5):(2,9-0)` (p = 6.2e-16; 2 GiB p = 4.5e-8), while R = 5 and
6 did not FAIL to 64 GiB. The input states of that stream have no seed: word
k is the constant 0x9e3779b9·(k+1) + 0x1234567, the block counter i is in
w0 (and w1 = i >> 32 = 0). Question: does the FAIL depend on these fixed
constants and on the counter word, and in which output words is it seen?
The inverse permutation is not used by the AEAD mode. No security claim is
made.

## 1. Streams (`istream.c`, perm_inv R = 4 only)

`istream BASE P 4 BYTES [WORD]`:
- BASE `orig`: the v04_night constants; `s1`, `s2`: word k = low 32 bits of
  mix64(SEED + (k+1)·GOLDEN), SEED1 = `0x7630346900000001`,
  SEED2 = `0x7630346900000002`.
- P: the counter word, w[P] = i (32 bits). For `orig`, P = 0, also w1 = 0,
  i.e. exactly the v04_night input (checked byte-for-byte, J0).
- WORD: all 16 output words (64 bytes/block, little-endian, as v04_night) or
  one output word (4 bytes/block).

PractRand 0.96, `RNG_test stdin64 -tlmin 256MB -tlmax L`, as in 9.7.

## 2. Jobs (`run_all.sh`)

- J0: build; `istream selftest` (ref_check REF4/REF5/REF8; `orig` P = 0 state
  equals v04_night `state_i`; prints the s1, s2 bases); first 64 MiB of
  `istream orig 0 4` byte-identical to `../v04_night/stream inv 4`. Any FAIL
  stops the run.
- J1: 12 streams, BASE ∈ {orig, s1, s2} × P ∈ {0, 4, 8, 12}, all words,
  L = 16 GB (4× the original FAIL length). `orig` P = 0 is the reproduction.
- J2: per-output-word streams, WORD = 0..15, L = 4 GB (2^30 blocks, 16× the
  blocks of the original 4 GiB FAIL), for `orig` P = 0 and for every J1
  stream that FAILed.

## 3. Rule (fixed before the results)

A stream FAILs at length L if PractRand marks any result "FAIL" at L (as in
9.7); "suspicious"/"unusual" results are reported as is but are not FAIL.
- Reproduction: `orig` P = 0 FAILs at 4 GiB with `mod3n(5):(2,9-0)`.
- Classification of the J1 matrix (descriptive, no further test):
  (a) no `s1` and no `s2` stream FAILs to 16 GiB → the FAIL is reported as
  specific to the fixed `orig` base on these inputs;
  (b) FAILs in streams of both seeds → reported as not specific to the
  `orig` base constants;
  (c) anything else is reported as is.
  Dependence on the counter word is reported per P.
- J2: the set of output words whose stream FAILs is reported per J1 stream.
  An empty set is reported as "not localized to a single word at this length".

No α or family-wise correction; the PractRand p-values are reported as
printed.

## 4. Smoke tests before lock

Not used as results: `istream selftest` PASS; the 64 MiB comparison with
`v04_night/stream inv 4` identical; a per-word stream (word 5, 10,000
blocks) equal to bytes 20..23 of each block of the full stream; timing:
256 MiB of the full stream 0.29 s, 32 MiB of one word 0.54 s (generation
only). No PractRand run was made before the lock.
