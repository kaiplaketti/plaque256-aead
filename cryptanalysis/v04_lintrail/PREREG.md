# PLAQUE-256 v0.4.0 (V04_Y2): linear-trail weight search `v04_lintrail` – preregistration

Date 2026-12-26, branch `v0.4-lin-milp` (from main `274d5c3`). This file,
`lintrail.py`, `lincheck.c` and `run_all.sh` are committed before the full run;
results go to `REPORT.md`. Constants (rc base 65, T_TAB, PHI), seeds, model
rules, limits and the measurement rule are not changed after the results.
ROADMAP_v0.4.md item 1 (linear counterpart of CRYPTANALYSIS.md 8.4); model
choice by the user on 2026-12-26: independence assumption.

## 0. What this is and is not

A bit-level linear-trail model of the keyless V04_Y2 permutation under two
stated assumptions (A1, A2 below). Minimum trail weights are exact **within
the model** when the solver proves UNSAT below them. Because of A1 and A2,
and because trails ignore linear hulls, **the results are estimates, not
proven bounds on the correlation of the real permutation**. No security claim
is made.

## 1. Model (`lintrail.py`)

Masks on all 512 bits, R rounds, round index r = R−1 … 0, routing
t[i] = s[ORDER[i]]. Per row:
`s = d + c; a' = a + ror(s + k, n1); x2 = a' + d; b' = b + ror(x2 + k, n2);
t3 = c + rev32(b'); c' = t3 + a'; x4 = c' + a'; d' = d ^ ror(x4 + k, n3)`
(identical to `perm_fwd`; d + c is computed once and used twice).

- Modular addition of two variables: exact Wallén condition,
  z_31 = 0, z_i = z_{i+1} ⊕ u_{i+1} ⊕ v_{i+1} ⊕ w_{i+1},
  (u_i ⊕ w_i) → z_i, (v_i ⊕ w_i) → z_i, weight HW(z), |corr| = 2^−HW(z).
- **A1:** each data-dependent rotation amount is uniform and independent of
  everything else. The trail picks one amount n, input mask rol(w, n), cost
  5 if the output mask w ≠ 0, else 0. The amount sources carry no mask.
- **A2:** addition of the round constant k is treated as XOR with a
  constant (mask unchanged, cost 0).
- rev32, XOR: exact. Forks: the variable's mask is the XOR of its use masks.
- Trail weight = Σ addition weights + 5 · (active rotations); estimated
  trail correlation 2^−weight.

## 2. Self-tests (`lintrail.py selftest`, must PASS)

- T1: Wallén equations vs exact correlations of n-bit addition by Walsh
  transform, n = 6, all 2^18 mask triples.
- T2: the CNF of one addition vs the equations, 2,000 random 32-bit triples
  (seed `0x7630347400000001`).
- T3: ror and rev32 mask maps, 20,000 random cases.
- T4: the R = 1 row-parity trail of CRYPTANALYSIS.md 9.9 has minimum model
  weight 10 in every row (measured 2^−10 in 9.9).

## 3. Search (`lintrail.py search R`, R = 1..8, run in parallel)

Input mask ≠ 0. Weight ≤ W for W = 0, 1, … (CaDiCaL 1.9.5, each query in a
child killed at Q = 300 s, from scratch) until the first SAT (exact minimum
within the model) or the first TIMEOUT (then the last UNSAT gives a lower
bound). An exact minimum W_min > 0 is re-proved at W_min − 1 with Kissat 4.0.4
(limit 600 s). If no trail was found, one query W ≤ 200 gives an upper bound.
Job limit 7,200 s per R. TIMEOUT is never counted as UNSAT.

## 4. Measurement on the real permutation (`lincheck.c`)

For every R with an exact minimum weight ≤ 16, the found trail's input and
output masks are measured on `perm_fwd` with N = 2^36 (seed
`0x7630347400000002`, key mix64(seed ⊕ R)); reported: corr, log2|corr| and z.
No pass/fail rule; the comparison with 2^−weight is reported as is
(hull effects and A1/A2 can make them differ).

## 5. Smoke tests before lock

Run for development and timing; not used as results:
- `selftest` PASS (6 s).
- `search 1`, `search 2` and `search 3` with an earlier job limit of 3,600 s.
  Results: R = 1 exact minimum 0, R = 2 exact minimum 5 and R = 3 exact
  minimum 20 (86 s). These are re-run in the locked run.
- The R = 1 trail checked with `ref.permute` on 4,000 states: corr +1.0.
  This is the exact one-round relation c0 = c'0 ⊕ a'0 ⊕ b'24 of each row.
- The R = 2 trail: corr −0.031 on 200,000 states with `ref.permute`, and
  −3.115e-02 at N = 2^24 with `lincheck`.
After these, the job limit was raised from 3,600 to 7,200 s.

## 6. Run

`run_all.sh`, logs in `logs/` (not in git).
