# Experiment 164b: V2_C reduced-round and follow-up tests (2026-12-22)

Same harness as the full audit (`koe164_v020_full_audit.c`, calling
`src/plaque256_perm.c` `map119(s, rounds)` directly), run at rounds
1-8 and 12 to locate where V2_C itself reaches the noise floor.
Follow-up runs use the permutation source from main commit `d36c550`.
Boomerang: delta 0x80000000, N=2x10^8 pairs per round count, with
confirmation runs at N=2x10^9 for rounds 4 and 5. Diffusion:
phi^-1 input difference, N=10^8 pairs, confirmed at N=10^9 for
rounds 4 and 5. SAC: 100,000 base states, 262,144 entries.

| Rounds | Boomerang max word (exp. 0.047) | Diffusion bits over 4.5 sigma | SAC mean / entries over 4.5 |
|---:|---|---|---|
| 1 | 200,000,000 (full return) | 479/512 | 0.066 / 229,293 |
| 2 | 200,000,000 (full return) | 287/512 | 0.264 / 127,752 |
| 3 | 200,000,000 | 63/512 | 0.406 / 53,713 |
| 4 | 0 | 0/512 | 0.479 / 12,098 |
| 5 | 1 | 0/512 | 0.500000 / 1 |
| 6 | 1 | 0/512 | 0.500002 / 5 |
| 7 | 0 | 0/512 | 0.500001 / 1 |
| 8 | 0 | 0/512 | 0.500004 / 1 |
| 12 | 1 | 0/512 | 0.500002 / 3 |

Confirmation at audit sample sizes: diffusion rounds 4 and 5 at
N=10^9 keep all bit/parity biases below the 4.5 sigma threshold
(max bit bias 5.1e-5 and 5.2e-5); boomerang rounds 4 and 5 at
N=2x10^9 give per-word maxima of 2 and 1 against expectation 0.466
(99% Poisson [0,3]), no full-state return.

Boomerang and the tested single-word diffusion reach the noise floor
at 4 rounds; SAC is the limiting test at 5 rounds. The first round
count at which all three tests are at the noise floor is therefore
X=5. The 8- and 12-round profiles are 3 and 7 rounds above this
empirical threshold. This is distance from the tested families' noise
floor, not a security margin against a best known attack.

Integral tests (zero-sum output bits of 512; null 256+-11) used four
cubes at d=16 and two at d=20, 24 and 28:

| d | Rounds 3 | Rounds 4 | Rounds 5 | Rounds 6 | Rounds 8 |
|---:|---|---|---|---|---|
| 16 (4 cubes) | 448,459,448,454 | 317,302,314,329 | 254,227,246,247 | 267,255,257,253 | — |
| 20 (2 cubes) | — | 320,308 | 247,245 | 272,278 | 224,257 |
| 24 (2 cubes) | — | 320,303 | 257,248 | 233,263 | 261,266 |
| 28 (2 cubes) | — | 318,322 | 265,252 | 258,251 | 229,258 |

The distributed-coordinate d=20, 24 and 28 cubes are outside the
one-standard-deviation null interval at 4 rounds and within it at 5.
Additional d=24 cubes used the highest 24 input-bit positions
(488-511): rounds 4 gave 253 and 265 zero-sum bits; rounds 5 gave
230 and 273. These selected cubes stayed below a 4.5-sigma threshold
at both tested round counts. No cube-degree claim is made.

All-word diffusion used the phi^-1 input difference at N=10^7 pairs
per input word. At 4 rounds, a- and d-column inputs (words
0,3,4,7,8,11,12,15) produced 0/512 bit biases over 4.5 sigma;
b-column inputs produced 31/512 and c-column inputs 98-109/512,
with maximum absolute bias 0.500. At 5 and 8 rounds all 16 inputs
produced 0/512 such biases.

The linear-correlation screen tested 32 input masks against 64 output
masks (2,048 pairs, N=4x10^6). Maximum absolute correlations were
0.0019, 0.0019, 0.0016, 0.0019, 0.0017 and 0.0022 at rounds 3, 4,
5, 6, 8 and 12. The null sigma was 0.0005, with expected maximum
about 3.5-4 sigma; the observed maximum was 4.4 sigma. This is not a
linear-trail search.

The differential-weight screen used delta 0x80000000 in input word 0
and N=4x10^6 pairs. Output Hamming weight was mean 241.0 (minimum
184) at 3 rounds and mean 256.0 (minimum 197-199) at rounds 4-12;
all 16 output words were active from round 3. Boomerang tests for
deltas 0x00000001 and 0xdeadbeef at rounds 4 and 5, N=2x10^8,
had per-word maxima of 1 against expectation 0.047.

The additional word-diffusion, linear-correlation and differential-
weight results are author-run variant measurements; the core
reduced-round harness is `koe164_v020_full_audit.c`. Its integral
command now accepts d up to 32 and a `high` selector. For example,
`integral 4 24 2 high` and `integral 5 24 2 high` select exactly bits
488-511. These results remain observations for tested differences,
masks and cubes, not a degree or security claim.

The distributed-coordinate integral outputs can be reproduced with
the commands `integral <rounds> 20 2`, `integral <rounds> 24 2` and
`integral <rounds> 28 2` for rounds 4, 5, 6 and 8. The auxiliary
all-word diffusion, linear-correlation and differential-weight
variants, including their input/output mask lists, are not included
in the repository and must be archived before those results are
independently reproducible.

SAC at 4 rounds, word level (20,000 base states, mean flip
probability per input-word/output-word pair): every pair is 0.500
except inputs from the b and c columns (words 1,2,5,6,9,10,13,14)
into d-column outputs (words 3,7,11,15), where the mean flip
probability is only 0.055-0.074. The incomplete diffusion at four
rounds is thus localized by the routing P: b/c inputs have not yet
fully reached the d column. The phi^-1 diffusion test does not see
this because its single-word additive difference enters at word 0
(an a-column word).
