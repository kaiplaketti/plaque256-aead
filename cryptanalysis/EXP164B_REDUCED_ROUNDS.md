# Experiment 164b: V2_C reduced-round margin scan (2026-12-22)

Same harness as the full audit (`koe164_v020_full_audit.c`, calling
`src/plaque256_perm.c` `map119(s, rounds)` directly), run at rounds
1-8 and 12 to locate where V2_C itself reaches the noise floor.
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

Boomerang and diffusion reach the noise floor at 4 rounds; SAC is
the limiting test at 5 rounds. The first round count at which all
three tests are at the noise floor is therefore X=5, giving margins
of 8-5=3 rounds for `normal` and 12-5=7 rounds for `extra_safe`
against these test families at these sample sizes. This is a
distance from the tested families' noise floor, not a security
margin against a best known attack, of which there is none.

Integral test (d=16, 4 cubes, zero-sum bits of 512, null 256+-11):
rounds 3: 448,459,448,454; rounds 4: 317,302,314,329; rounds 5:
254,227,246,247; rounds 6: 267,255,257,253. The integral test also
reaches the noise floor at 5 rounds. No cube/degree claim is made;
a d=28 cube test has not been run on V2_C.

SAC at 4 rounds, word level (20,000 base states, mean flip
probability per input-word/output-word pair): every pair is 0.500
except inputs from the b and c columns (words 1,2,5,6,9,10,13,14)
into d-column outputs (words 3,7,11,15), where the mean flip
probability is only 0.055-0.074. The incomplete diffusion at four
rounds is thus localized by the routing P: b/c inputs have not yet
fully reached the d column. The phi^-1 diffusion test does not see
this because its single-word additive difference enters at word 0
(an a-column word).
