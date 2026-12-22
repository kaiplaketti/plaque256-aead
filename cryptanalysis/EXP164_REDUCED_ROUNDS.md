# Experiment 164 addendum: V2_C reduced-round scan (2026-12-22)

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
the limiting test at 5 rounds. The first tested round count at which
all three tests are at the noise floor is therefore X=5. The 8- and
12-round profiles are 3 and 7 rounds above this empirical threshold.
This is distance from these tests' noise floor, not a security margin.
