# PLAQUE-256 v0.4.0 (V04_Y2): duplex linear-trail model for a nonce-misuse sealing attacker `v04_duplex_lin` – preregistration

Branch `v0.4-duplex-lin` (from main `41a4dc0`), phase A1 of the plan agreed on
2026-12-27 (`PLAQUE256_v04_jatkosuunnitelma_v3.md`, outside the repository;
ROADMAP_v0.4.md). Planned report section: CRYPTANALYSIS.md 9.15. This file,
`duplexlin.py`, `duplexmeas.py` and `run_all.sh` are committed before the
locked run. Model estimates only; **not a security proof**. No change to the
specification, `src/`, `paper/` or the tag `v0.4.0`.

## 1. Attacker model and its justification

**Setting.** One permutation call `step(d)` of the duplex (SPEC.md 3) with an
R-round permutation. In nonce-misuse sealing the attacker repeats key, nonce,
AAD and all earlier message blocks, so the permutation input has:

- a chosen rate w0..w7: C = S ⊕ M is written into the rate, and S is known
  from an earlier query with the same prefix;
- a fixed unknown capacity w8..w15, including the domain byte in S[60].

The output is seen in two ways:

- through the next ciphertext block (rate, `step(0x75)`);
- through the tag `S[32:64] ⊕ K` (capacity, `step(0x76)`, K fixed).

Not covered here:

- nonce-respecting sealing: the attacker has no value control there;
- opening with fresh nonces: the capacity varies, and only accept or reject
  is seen. This belongs to the differential model A2 (9.16).

**Round 1 is free.** Let Y be the row outputs of round 1 (step 0) before
routing. The input of step 1 is t[i] = Y[ORDER[i]].

- Rows 0 and 1 are bijections of w0..w7. The attacker therefore chooses
  Y0..Y7 directly; the inverse row function is computable.
- Rows 2 and 3 depend only on the capacity, so Y8..Y15 are constants.
- A linear relation over steps 1 .. R−1 therefore uses:
  - parities of chosen words, which the attacker computes;
  - parities of constant words, which give a fixed sign.

  Any input mask is allowed.

**Step 1, n1 line of every row.** In `a += ROR(k + d + c, n1)` the summand
L = ROR(k + d + c, n1) is:

- a constant in rows 0 = (Y7, Y2, Y8, Y13) and 3 = (Y3, Y6, Y12, Y9), where
  c and d are capacity words;
- a chosen value in rows 1 = (Y11, Y14, Y4, Y1) and 2 = (Y15, Y10, Y0, Y5),
  where c and d are rate words.

Under A2 (constant addition as XOR, as in 9.11), a' = a + L passes the mask
of a' to a and to L at cost 0. There is no rotation cost, no addition d + c,
and no mask on c or d from this line. In rows 0 and 3, w·L is a constant
sign; there is no weak-key factor 32^−k, because n1 never has to take a
particular value. In rows 1 and 2 of regime 1, the attacker computes w·L
from the chosen c and d; the mask is logged as `KNOWN_L`.

**Regime 1 (D1).** Y0..Y7 all free (2^256 inputs).

**Regime 2 (D2).** Y0, Y1, Y4 and Y5 are fixed, and Y2, Y3, Y6 and Y7 are
free (2^128 inputs, the generic birthday size 2^(c/2) for c = 256). The
step-1 rows 1 and 2 then consist of constants only:

- no constraint and cost 0;
- all 8 of their outputs enter step 2 as constants, with any mask;
- rows 0 and 3 are as in regime 1.

**Steps 2 .. R−1 and the other step-1 operations.** These follow 9.11
exactly. `../v04_lintrail/lintrail.py` is imported unchanged: Wallén
additions, rotations under A1 (uniform and independent, cost 5 when active)
and A2.

**Output mask.**

- `all`: any of the 16 output words. This is primary and conservative: it is
  a lower bound for both observation channels, since one call shows only the
  rate or only the tag.
- `rate`: w0..w7 only. Secondary.
- `cap`: w8..w15 only. Secondary.

At least one output bit must be masked. Every logged trail states whether its
output mask lies on the rate, the capacity or both (`TRAIL_SIDES`).

**Known limitations (fixed in advance).**

- A1 and A2 as in 9.11. In particular, the step-1 constant additions are
  exact only for a mask on bit 0 alone. Otherwise the real
  correlation depends on the constant; exact constant additions are phase C.
- Single trails, no hulls.
- Model weight W stands for |corr| ≈ 2^−W, which needs about 2^(2W) data.
  The figure W ≤ 64 at R = 8 in regime 2 corresponds to the 2^128 data limit
  of that regime. It is a model criterion, not a proof that no distinguisher
  exists.

## 2. Comparison values (from 9.11, not rerun)

Free round 1 alone makes the duplex model minimum at R at most the 9.11
minimum at R − 1. 9.11 model minima for R = 1..8:

| R | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| Min weight | 0 | 5 | 20 | 46 | 72 | ≥ 84 | ≥ 73 | ≥ 63 |

The report gives, for every R, the duplex minimum next to the 9.11 value at
R − 1.

## 3. Part 1: model search (`duplexlin.py search G R OUT JOB_S`)

The search procedure is the same as 9.11: weight ≤ W for W = 0, 1, …, with
CaDiCaL 1.9.5 and 300 s per query, until SAT or the first TIMEOUT. An exact
minimum W > 0 is re-proved UNSAT at W − 1 with Kissat 4.0.4 (limit 600 s).
If no minimum is found, one query W ≤ 200 is made for an upper bound.

- **Wave A (primary):** regimes 1 and 2, OUT = `all`, R = 2..8, 14 jobs in
  parallel, 7200 s each.
- **Wave B (secondary):** regimes 1 and 2, OUT = `rate` and `cap`, R = 2..5,
  16 jobs in parallel, 3600 s each.

Each log has:

- `RESULT` (exact minimum, or a lower bound);
- `TRAIL_WEIGHT` (additions and active rotations);
- `TRAIL_SIDES`;
- `KNOWN_L`;
- `STATE` lines;
- a `TRAIL` line with the IN and OUT masks.

## 4. Part 2: GPU measurement (`duplexmeas.py run logs`)

The trail of duplex round count R covers permutation steps 1..R−1, which are
exactly the (R − 1)-round permutation.

**Which trails.** Every log with an exact minimum of W ≤ 14, all regimes and
OUT values, is measured on the real permutation.

**Sampling.**

- Fixed words of the t state take one of 4 constant sets K0..K3
  (SEED_FIX `0x7630346500000001`).
- The free words are SplitMix64 samples, as in 9.13.
- The sample key is `0x7630346500000010 + 0x100·G + 0x10·R + 4·o + K`, where
  o is the index of OUT in (all, rate, cap).

**Parity.** IN·x ⊕ KNOWN_L·L(x) ⊕ OUT·P_{R−1}(x).

**Sample size.** N = 2^min(2W + 12, 38) per constant set. For each set the
log gives corr, log2|corr|, z and the sign.

**Rules (per constant set).**

- **Detected:** |z| ≥ 4.
- **Consistent with the model:** detected and |log2|corr| + W| ≤ 1.
- The sign is reported and not interpreted. It is expected to depend on the
  constants.
- Trails that are not detected or not consistent are reported as such. The
  rules are not changed after the run.

**Null control.** One random mask pair per measured (G, R), N = 2^30,
SEED_NULL `0x7630346500000002`. Flagged if |z| ≥ 4; the flag is not
reinterpreted.

## 5. Self-tests (run at the start; a FAIL stops the run)

- **`duplexlin.py selftest`:**
  - T1–T4 of 9.11.
  - D1: with full 9.11 rows at step 1, the R = 2 duplex model reproduces the
    9.11 R = 1 row-parity weight 10.
  - D2: with the n1 line free and any input mask, the same output costs no
    more than that.
  - D3/D4: in regime 2, an output bit of the constant row 1 costs 0, and
    regime 1 costs no less.
  - D5: the R = 2 minimum is 0 in both regimes. It comes from a' = a + L at
    bit 0 (regime 1) and from a constant row (regime 2).
- **`duplexmeas.py selftest`:**
  - M1: the sampler with constant words, GPU vs Python, 4 sets × 1,024.
  - M2: agree counts GPU vs Python with random IN, OUT and L masks,
    R = 2..5, both regimes, 2,048 samples.
  - M3: positive control, the two R = 2 weight-0 trails of the smoke run
    (regime 1: t0 bit 0 → output w10 bit 0; regime 2: output w15 bit 31).
    agree must be 0 or N for every constant set, N = 2^24.
  - M4: null pair, R = 4, N = 2^30, |z| < 4.

**Smoke runs before this commit.** Both self-tests PASS. The searches run
were:

- regimes 1 and 2 at R = 2 (minimum 0, the trails used in M3);
- regime 1 at R = 8 for 25 s, UNSAT up to W ≤ 6 then TIMEOUT, to measure
  memory: about 0.8 GiB per job.

No other search or measurement was run.

## 6. Reporting

REPORT.md (English) gives errors and limitations first. It then gives:

- per (G, R, OUT): exact minimum or lower bound, the solver proofs, active
  rotations, and the rate/cap side;
- the comparison with 9.11 at R − 1;
- measured trails per constant set;
- the null controls;
- log sha256 values. The logs are not in git.

The report makes no statement beyond the model and the measured trails.
