# PLAQUE-256 v0.4.0 (V04_Y2): decomposition of linear-trail correlations by rotation events `v04_lin_decomp` – preregistration

Date 2026-12-27, branch `v0.4-lin-decomp` (from main `5c3fdee`). This file,
`hull.py`, `decomp.py` and `run_all.sh` are committed before the locked run;
results go to `REPORT.md`. Constants (rc base 65, T_TAB, PHI), seeds, masks,
events, N and the rules below are not changed after the results. ROADMAP_v0.4.md
item 1 (follow-up of 9.11 and 9.13). No security claim is made.

## 0. Question

9.11 estimates trail correlations under A1 (data-dependent rotation amounts
uniform and independent, cost 5 per active rotation) and A2 (constant addition
as XOR). 9.13 measured the R = 3 minimum trail at N = 2^44 without a decision
(z = −3.07). Instead of the total correlation alone, this experiment measures
the parts the model predicts separately. For a trail with active rotation
events E0 … E(k−1) (each "rotation amount = the trail's amount") and
H = all events,

corr = P(H) · E[f | H] + rest,  rest = P(not H) · E[f | not H],

with f = (−1)^(alpha·x ⊕ beta·P_R(x)). The model predicts P(H) = 32^−k,
E[f | H] = ±1 (these trails have addition weight 0) and, if the model hull is
the single trail, rest ≈ 0.

## 1. Part 1: model hull (`hull.py`, CPU, PySAT 1.9 / CaDiCaL 1.9.5)

Within the unchanged 9.11 model (`../v04_lintrail/lintrail.py`), enumerate all
trails with the 9.11 trail's input and output masks and weight ≤ WMAX; a
trail is an assignment of all mask words (inactive rotation selectors are not
part of it); each is blocked after it is found. Jobs: R = 2, WMAX 13; R = 3,
WMAX 26; R = 4, WMAX 50; limit 100,000 trails and 1,800 s each. Reported:
status (COMPLETE / LIMIT / TIMEOUT), trails by weight, active rotations of each,
unsigned model sum Σ 2^−w. The model gives no signs, so this sum is not a
hull correlation.

Trail events from the 9.11 trails (step s = round index R−1−s; which = n1, n2,
n3 of the row; checked by `hull.py`):
- R = 2: E0 = (0, row 2, n1, 0).
- R = 3: E0 = (0, row 1, n1, 0), E1 = (2, row 2, n3, 8), E2 = (2, row 3, n2, 0),
  E3 = (2, row 3, n3, 0).

## 2. Part 2: unforced decomposition (`decomp.py run R LOG2N SEED 0`, GPU)

Sampler as in 9.13 (`lincal.py`): x[2k] ‖ x[2k+1] = mix64(K + (8i+k)·GOLDEN).
Per sample: f for the main pair (9.11 trail masks) and for 4 sparse random
null pairs (same numbers of input and output bits as the main pair, from
seed `0x7630346400000004`, printed by the self-test), the event flags, and the
counters agree (per pair), N_H, agree_H, N_Ee, N_E0, agree_E0.
Reported: corr and z of every pair; P(H), its ratio to 32^−k and
z_P = (N_H − N·32^−k)/√(N·32^−k·(1 − 32^−k)); E[f | H] and the minority count
(samples in H whose f has the less frequent value); each event frequency, ×32
and z vs 1/32; rest and z_rest = rest·√N; E[f | E0].

- R = 2: N = 2^40, seed `0x7630346400000010`.
- R = 3: N = 2^43 as two halves of 2^42, seed_A `0x7630346400000011`,
  seed_B `0x7630346400000012`; combined by summing the counters.

The total correlation of the R = 3 main pair here is not combined with 9.13.

## 3. Part 3: forced first-round event (`decomp.py run R LOG2N SEED 1`)

The forced sampler sets (c, d) of the E0 row (round index R−1) to a uniform
point of {n1 = 0}: d := t·PHI^−1 − rc − c with t = d >> 5 (27 uniform bits),
so (d + c + rc)·PHI = t < 2^27. All other words are as in part 2. This
measures exactly E[f | E0], P(H | E0) (model 32^−(k−1)) and E[f | H].
**Limitation:** the forced run covers only the subspace n1 = 0 of E0; the
part of "not H" with n1 ≠ 0 is measured only by the unforced part 2.

- R = 2: N = 2^36, seed `0x7630346400000020` (here H = E0).
- R = 3: N = 2^42, seed `0x7630346400000021`.

## 4. Self-tests (`decomp.py selftest`, all must PASS; repeated at the start of every run)

- S1: instrumented GPU permutation for R' = 1, 2, 3 (with the R = 2 and the
  R = 3 event sets): states equal to `ref/plaque256_ref.py` and to the
  validated `lincal.py` GPU permutation, event hit masks equal to a Python
  re-computation, 256 states.
- S2: main-pair agreement count identical to `lincal.count` (9.13) for
  R = 2, 3 and two keys (N = 2^28 + 77 and 2^30).
- S3 (forced sampler): (a) all 2^24 forced samples hit E0; (b) bijection,
  exhaustive for 4 values of c: |{d : n1 = 0}| = 2^27 over all 2^32 d, and all
  2^27 images t → d satisfy n1 = 0 (multiplication by the odd PHI^−1 is a
  bijection, so the image is exactly that set); (c) distribution: the 64 bit
  frequencies of (c, d) from 2^24 forced samples vs from rejection sampling
  (2^29 uniform samples, n1 = 0 kept), max |z| < 5.

## 5. Rules (fixed before the results)

Per quantity, reported as is, with these fixed comparisons (two-sided):
- **E[f | H]:** model ±1. "Exact on the sample" iff the minority count is 0;
  otherwise reported with its value.
- **P(H) and event frequencies (A1):** |z_P| < 4: consistent with 32^−k;
  |z_P| ≥ 4: deviation, reported with the ratio. Same for each event vs 1/32
  and for P(H | E0) vs 32^−(k−1).
- **rest:** |z_rest| ≥ 4: a contribution outside H is detected.
- **Forced vs unforced:** z_diff = (E[f|E0]_unforced − E[f|E0]_forced) /
  √(1/N_E0 + 1/N_forced); |z_diff| ≥ 4 means a method inconsistency.
- **Null pairs:** any |z| ≥ 4 is flagged and reported; it is not
  reinterpreted (a sparse random pair can have real correlation at R = 2).
- The total correlation of the main pair is reported; at R = 3 it is not
  decisive (expected |z| ≈ 2.8 at N = 2^43 if |corr| = 2^−20).

## 6. Smoke tests before lock (not used as results)

- `selftest` PASS (S1–S3, both R).
- Speed (`decomp.py speed`): R = 2: 5.44e9 / 5.14e9 samples/s (unforced /
  forced); R = 3: 4.71e9 / 4.29e9. Planned GPU time ≈ 3 + 0.2 + 32 + 17 min.
- Scratch run of the hull enumeration: R = 3 weight ≤ 26 and R = 2 weight ≤ 8:
  one trail each; R = 4 weight ≤ 47: one trail (weight 46, additions 6, eight
  active rotations). Repeated in the locked run.

## 7. Run

`run_all.sh`: logs in `logs/` (not in git): `hull_R{2,3,4}.txt`,
`decomp_R2_f0.txt`, `decomp_R3_f0_A.txt`, `decomp_R3_f0_B.txt`,
`decomp_R2_f1.txt`, `decomp_R3_f1.txt`, `start.txt`.
