# PLAQUE-256 v0.4.0 (V04_Y2): linear-trail weight search `v04_lintrail` – results

Preregistration `PREREG.md` and code `lintrail.py`, `lincheck.c`, `run_all.sh`
(commit `488fc49`, before the full run), branch `v0.4-lin-milp`.
Run: `./cryptanalysis/v04_lintrail/run_all.sh`, 2026-12-26T15:43:26Z –
18:09:08Z, exit code 0; Python 3.14.10 with PySAT 1.9 (CaDiCaL 1.9.5,
Kissat 4.0.4), gcc 13.3.0.
Seeds: self-test `0x7630347400000001`, measurement `0x7630347400000002`
(key mix64(seed ⊕ R)).
Logs in `logs/` (not in git), sha256:

| File | sha256 |
|---|---|
| `start.txt` | `d086a40f45cbeaad53f6dab92a8b3e8669f1b0c406c1afd10d51265e177346c0` |
| `selftest.txt` | `04d9fc3ea6006ba41c4da34655d211809aa6d8a1565814e67864c8583db94008` |
| `search_R1.txt` | `71faab7b3734cb51eb15e29db9e1c1d8e75aa2c78890621b539cbe78c2fbc309` |
| `search_R2.txt` | `44546744f68029c3a63e8fa622f058b0a411eff274db84a40a0ccfe574b65f51` |
| `search_R3.txt` | `a0f298d6854484c9e678e7370aff87911b39e31100d9d9fc3b3dc31f68f99af1` |
| `search_R4.txt` | `de8f02139675237805d5d3315dfd52fe9c5f6854c212e66816f524e02f7b71b5` |
| `search_R5.txt` | `152085a841ce0ea43c9e87f5d8311cb951e0c5714398b461a142de837ca12ef6` |
| `search_R6.txt` | `cce1162412b2d19270b2a210e94c1253713dcff1320b25cc24b5b61819d65fa9` |
| `search_R7.txt` | `31fcf36e4eca2aa19e77a429e72129064892c4505ea7a202fe0297a6cc3bae6d` |
| `search_R8.txt` | `65202ad1ac74191d528e81c766bb1c3d2d06cf57129a14c2c968a0564902f851` |
| `lincheck.txt` | `f527832420bfdf544a36be12fc57dd7eb907cc895a2dc5512a9ddb8b600ede9a` |

The weights are **estimates within a model** (assumptions A1, A2 of
`PREREG.md`); **they are not proven bounds on the real permutation and not a
security proof**.

## 1. Errors and limitations (first)

- No run failed; `selftest` PASS (T1–T4, section 2).
- **Model, not the permutation.** A1 (each data-dependent rotation amount
  uniform and independent, cost 5 per active rotation) and A2 (key/constant
  addition as XOR) are assumptions. The real rotation amounts are functions of
  the state and the constants; correlations of single trails and of linear
  hulls can differ from 2^−weight in either direction. The R = 1 trail of
  weight 0 (section 3) shows that the model can contain exact relations that
  come from the round structure, not from rotations.
- **Trails, not hulls.** Only the single best trail per R is searched.
- **TIMEOUT is not UNSAT.** R = 6, 7, 8 stopped at the first TIMEOUT; only a
  lower bound within the model is given for them. R = 6's last bounded query
  (W ≤ 84) received only the remaining job budget (140.9 s, by
  `tl = min(Q, JOB_S − elapsed)` in `lintrail.py`); R = 7 and R = 8 timed out
  at W ≤ 73 and W ≤ 63 with the per-query limit.
- **R = 5 has a single-solver proof.** The Kissat re-proof at W ≤ 71 ended in
  TIMEOUT (584.2 s, limit 600 s); the minimum 72 rests on CaDiCaL's UNSAT
  alone. R = 2, 3, 4 were confirmed by both solvers.
- **Lower bounds of R = 7, 8 are below R = 6's.** This is because their
  searches hit TIMEOUT at lower W (larger instances), not a property of the
  permutation. Within the model the minimum weight cannot decrease with R
  (the first R rounds of an (R+1)-round trail are an R-round trail with no
  larger weight, and A2 makes all rounds identical in the model); this is a
  deduction, not a computed number, and it is not used in the table.
- For R = 7, 8 no trail was found (W ≤ 200 query TIMEOUT), so no upper bound.
- `lincheck` was run only where the preregistered rule applies (exact minimum
  ≤ 16): R = 1 and R = 2.

## 2. Self-tests (AJETTU, `logs/selftest.txt`)

| Test | Result |
|---|---|
| T1 Wallén rule vs exact correlations, n = 6, all 2^18 (u, v, w) | 0 mismatches |
| T2 CNF `add()` vs Wallén, 2,000 random 32-bit triples | 0 mismatches |
| T3 ror / rev32 mask maps, 20,000 random cases | 0 mismatches |
| T4 R = 1 row-parity trail a0⊕b0⊕c0 → b'0 (9.9), rows 0–3 | min model weight 10 in each row |

## 3. Search results (AJETTU, `logs/search_R*.txt`)

Per-query limit 300 s (CaDiCaL), Kissat re-proof limit 600 s, job limit
7,200 s per R. "Trail weight" is the decomposition of the trail the solver
returned.

| R | Result within the model | UNSAT at | Kissat at W − 1 | Trail found | Trail weight = additions + 5 × active rotations |
|---|---|---|---|---|---|
| 1 | exact minimum **0** | – | – | W ≤ 0 | 0 = 0 + 5 × 0 |
| 2 | exact minimum **5** | W ≤ 4 | UNSAT (4.0 s) | W ≤ 5 | 5 = 0 + 5 × 1 |
| 3 | exact minimum **20** | W ≤ 19 | UNSAT (54.9 s) | W ≤ 20 | 20 = 0 + 5 × 4 |
| 4 | exact minimum **46** | W ≤ 45 | UNSAT (454.4 s) | W ≤ 46 | 46 = 6 + 5 × 8 |
| 5 | exact minimum **72** (CaDiCaL only) | W ≤ 71 | TIMEOUT (584.2 s) | W ≤ 72 | 72 = 12 + 5 × 12 |
| 6 | lower bound **≥ 84** | W ≤ 83 | – | W ≤ 200 (upper bound) | 168 = 58 + 5 × 22 |
| 7 | lower bound **≥ 73** | W ≤ 72 | – | none (W ≤ 200 TIMEOUT) | – |
| 8 | lower bound **≥ 63** | W ≤ 62 | – | none (W ≤ 200 TIMEOUT) | – |

Instance sizes (log headers): R = 1 7,952 variables / 51,485 model clauses /
12 rotations, up to R = 8 60,032 variables / 411,873 model clauses /
96 rotations (plus the totalizer).

Masks of the found trails (16 words w0 … w15, hex):

- R = 1: IN `w2 = w6 = w10 = w14 = 00000001`, OUT
  `w1 = w2 = w5 = w6 = w9 = w10 = w13 = w14 = 00000001`,
  `w3 = w7 = w11 = w15 = 01000000`. This is the exact one-round relation
  c0 = c'0 ⊕ a'0 ⊕ b'24 of each row, in all four rows.
- R = 2: IN `w8 = w10 = w11 = 00000001`, OUT `w1 = w10 = 00000001`,
  `w7 = 01000000`.
- R = 3 … 6: full masks in the `TRAIL` and `STATE` lines of the logs.

## 4. Measurement on the real permutation (AJETTU, `logs/lincheck.txt`)

`ref_check` REF4 / REF5 / REF8 PASS before each measurement. N = 2^36.

| R | Model weight | Model 2^−W | Measured corr | log2\|corr\| | z |
|---|---|---|---|---|---|
| 1 | 0 | 1 | +1.000000e+00 | 0.000 | +262,144.000 |
| 2 | 5 | 3.125e-02 | −3.124710e-02 | −5.000 | −8,191.240 |

No pass/fail rule was preregistered for this comparison. For R = 1 and R = 2
the measured |corr| equals the model estimate to the shown digits.

## 5. Reading

Within the independence model the best linear trail costs 0, 5, 20, 46 and 72
for R = 1–5 and at least 84 for R = 6. On R = 1 and R = 2 the model agrees with
the real permutation. For R ≥ 3 the model weights were not measured (2^−20 and
smaller are below what N = 2^36 can resolve), so the agreement of model and
permutation there is untested. These are estimates under A1 and A2; they do
not bound linear hulls and do not establish a security margin.
