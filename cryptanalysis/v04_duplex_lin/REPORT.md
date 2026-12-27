# PLAQUE-256 v0.4.0 (V04_Y2): duplex linear-trail model for a nonce-misuse sealing attacker `v04_duplex_lin` – results

Preregistration `PREREG.md` and code `duplexlin.py`, `duplexmeas.py`,
`run_all.sh` (commit `5419de0`, before the locked run), branch
`v0.4-duplex-lin` (from main `41a4dc0`). Post-run fix `65c1a09` (KNOWN_L
logging and the regime-1 measurement parity, section 1).
Locked run: `./cryptanalysis/v04_duplex_lin/run_all.sh`, exit code 0
(`logs/start.txt`: start 2026-12-27T12:37:46Z, wave A done 14:31:40Z, wave B
done 15:07:32Z, measurement done 15:10:57Z).
Post-fix re-measurement: `duplexmeas.py remeasure logs/search_D1_R2_rate.txt
logs/search_D1_R3_all.txt logs/search_D1_R4_all.txt`, code `65c1a09`,
2026-12-27T15:15:03Z – 15:18:10Z, exit code 0.
PySAT 1.9.dev27 (CaDiCaL 1.9.5, Kissat 4.0.4); CuPy 14.2.0 (RTX 3060 Laptop
GPU). Seeds as PREREG.md 4: SEED_FIX `0x7630346500000001`, SEED_RUN
`0x7630346500000010` (+ 0x100·G + 0x10·R + 4·o + K), SEED_NULL
`0x7630346500000002`, self-tests `0x7630346500000003`.

Model estimates and measurements of single trails; **not a security proof**.

## 1. Errors and limitations (first)

- **EPÄONNISTUI, then repaired: KNOWN_L masks were never logged.**
  `duplexlin.py search()` asked the solver for the values of the state,
  weight and rotation variables only (`want`); the step-1 row 1/2 words a'
  (`knownL`) were not in that set, so every log reads `KNOWN_L … row1
  00000000 row2 00000000`. The CNF, the weights and the trails are not
  affected. `duplexmeas.py` took the L masks from that line, so in the
  locked `measure.txt` the term w·L was missing from the parity of every
  regime-1 trail with a nonzero mask on t4 or t8: **D1 R=2 rate, D1 R=3 all,
  D1 R=4 all**. Those three locked measurements are invalid.
  - Fix `65c1a09` (after the run): the knownL words are added to `want`;
    in regime 1 `duplexmeas.py` takes the L_j mask from the STATE 0 mask of
    t[4j], which `row_n1free` sets equal to the a' mask, and prints a
    `NOTE` when it differs from the logged value.
  - Check with the fixed `duplexlin.py` (`logs/verify_postfix_*.txt`): D1 R=3
    all now logs `row1 00000001 row2 00000001`, D1 R=2 rate `row1 ffffffff
    row2 ffffffff`; the STATE and TRAIL lines are identical to the locked
    logs.
  - The three trails were re-measured with unchanged rules, seeds and sample
    sizes (`logs/measure_postfix.txt`). The locked `measure.txt` is kept.
    Regime 2 has no KNOWN_L term (rows 1, 2 are constant), so its locked
    measurements and D1 R=2 all / cap (L masks truly 0) are valid.
- **Kissat proof TIMEOUT** (600 s) at W − 1 for D1 R=6 all, D2 R=6 all and
  D2 R=7 all. Their "exact minimum" rests on the CaDiCaL UNSAT at W − 1 only.
- **No exact minimum** for D1 R=7, D1 R=8 and D2 R=8 (CaDiCaL TIMEOUT at
  300 s): lower bounds only; the W ≤ 200 query gave upper bounds 199 (D1
  R=7) and 187 (D2 R=8), and TIMEOUT for D1 R=8.
- **A2 at step-1 constant additions** (limitation fixed in PREREG.md 1): a'
  = a + L is exact only for a mask on bit 0. D1 R=2 rate uses mask
  `ffffffff` there and is not detected (section 3).
- A1 and A2 as in 9.11; single trails, no hulls; only trails of model weight
  ≤ 14 were measured: 12 trails, 9 from the locked measurement that the
  KNOWN_L error does not affect and the 3 re-measured ones.
- Several regime-2 minimum trails have an empty input mask (`TRAIL_SIDES …
  chosen words t[], constant words t[]`): the relation is a bias of an
  output parity over the free words, with the mask entering through the
  constant step-1 rows 1 and 2.
- No null control reached |z| ≥ 4 (max |z| 1.820, D2 R=2).
- Self-tests PASS: `duplexlin.py selftest` (T1–T4, D1–D5) and
  `duplexmeas.py selftest` (M1–M4) at the start of the locked measurement and
  of the re-measurement.

## 2. Part 1: model search (AJETTU)

Exact minimum model weight (CaDiCaL UNSAT at W − 1, Kissat proof unless
marked), or lower bound. "Rot." = active rotations of the logged trail
(cost 5 each), "Add." = addition weight.

| G | R | OUT | Result | Add. + 5 × Rot. | Output side |
|---|---|---|---|---|---|
| 1 | 2 | all | 0 | 0 + 0 | cap |
| 1 | 2 | rate | 0 | 0 + 0 | rate |
| 1 | 2 | cap | 0 | 0 + 0 | cap |
| 1 | 3 | all | 0 | 0 + 0 | rate+cap |
| 1 | 3 | rate | 16 | 1 + 5 × 3 | rate |
| 1 | 3 | cap | 16 | 1 + 5 × 3 | cap |
| 1 | 4 | all | 12 | 2 + 5 × 2 | rate+cap |
| 1 | 4 | rate | 39 | 14 + 5 × 5 | rate |
| 1 | 4 | cap | 39 | 14 + 5 × 5 | cap |
| 1 | 5 | all | 36 | 1 + 5 × 7 | rate+cap |
| 1 | 5 | rate | 62 | 17 + 5 × 9 | rate |
| 1 | 5 | cap | 62 | 17 + 5 × 9 | cap |
| 1 | 6 | all | 64 (Kissat TIMEOUT) | 9 + 5 × 11 | rate+cap |
| 1 | 7 | all | ≥ 81 (upper 199) | – | – |
| 1 | 8 | all | ≥ 77 | – | – |
| 2 | 2 | all | 0 | 0 + 0 | cap |
| 2 | 2 | rate | 0 | 0 + 0 | rate |
| 2 | 2 | cap | 0 | 0 + 0 | cap |
| 2 | 3 | all | 0 | 0 + 0 | rate+cap |
| 2 | 3 | rate | 5 | 0 + 5 × 1 | rate |
| 2 | 3 | cap | 5 | 0 + 5 × 1 | cap |
| 2 | 4 | all | 10 | 0 + 5 × 2 | rate+cap |
| 2 | 4 | rate | 29 | 4 + 5 × 5 | rate |
| 2 | 4 | cap | 27 | 2 + 5 × 5 | cap |
| 2 | 5 | all | 25 | 0 + 5 × 5 | rate+cap |
| 2 | 5 | rate | 56 | 16 + 5 × 8 | rate |
| 2 | 5 | cap | 56 | 16 + 5 × 8 | cap |
| 2 | 6 | all | 50 (Kissat TIMEOUT) | 5 + 5 × 9 | rate+cap |
| 2 | 7 | all | 75 (Kissat TIMEOUT) | 0 + 5 × 15 | rate+cap |
| 2 | 8 | all | ≥ 78 (upper 187) | – | – |

**Comparison with 9.11 at R − 1** (PREREG.md 2; 9.11 values not rerun):

| R | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|
| D1, OUT = all | 0 | 0 | 12 | 36 | 64 | ≥ 81 | ≥ 77 |
| D2, OUT = all | 0 | 0 | 10 | 25 | 50 | 75 | ≥ 78 |
| 9.11 at R − 1 | 0 | 5 | 20 | 46 | 72 | ≥ 84 | ≥ 73 |

At R = 2 both regimes equal the 9.11 value at R − 1 (0); for R = 3 .. 6 both
are below it. The 9.11 bounds
at R − 1 = 6, 7 are lower bounds, so the R = 7, 8 rows are not compared. In
both regimes the `rate` and `cap` minima are well above the `all` minimum
from R = 3 on (D1: 16 / 16 vs 0 at R = 3, 39 / 39 vs 12 at R = 4; D2: 5 / 5
vs 0 at R = 3). One call shows only the rate (next ciphertext block) or
only the capacity (tag); the `all` trails of R ≥ 3 have output masks on
both sides.

## 3. Part 2: GPU measurement (AJETTU)

Rules (PREREG.md 4): detected if |z| ≥ 4; consistent if detected and
|log2|corr| + W| ≤ 1. N = 2^min(2W + 12, 38) per constant set K0..K3.

| G | R | OUT | W | N | Source | Result per K0, K1, K2, K3 |
|---|---|---|---|---|---|---|
| 1 | 2 | all | 0 | 2^12 | locked | corr −1, +1, −1, +1: 4 / 4 consistent |
| 1 | 2 | cap | 0 | 2^12 | locked | corr −1, +1, −1, +1: 4 / 4 consistent |
| 1 | 2 | rate | 0 | 2^12 | post-fix | z +0.94, −0.25, −0.03, −0.22: 0 / 4 detected |
| 1 | 3 | all | 0 | 2^12 | post-fix | corr −1, −1, +1, −1: 4 / 4 consistent |
| 1 | 4 | all | 12 | 2^36 | post-fix | log2\|corr\| −14.078, −14.181, −14.279, −14.032; z −15.16, −14.11, −13.18, +15.65: 4 / 4 detected, 0 / 4 consistent |
| 2 | 2 | all | 0 | 2^12 | locked | corr +1, −1, −1, −1: 4 / 4 consistent |
| 2 | 2 | rate | 0 | 2^12 | locked | corr −1, +1, +1, −1: 4 / 4 consistent |
| 2 | 2 | cap | 0 | 2^12 | locked | corr +1, −1, −1, −1: 4 / 4 consistent |
| 2 | 3 | all | 0 | 2^12 | locked | corr +1, −1, −1, −1: 4 / 4 consistent |
| 2 | 3 | rate | 5 | 2^22 | locked | log2\|corr\| −4.966, −5.015, −5.022, −5.004 (\|z\| 63.0–65.5): 4 / 4 consistent |
| 2 | 3 | cap | 5 | 2^22 | locked | log2\|corr\| −5.003, −4.993, −4.960, −5.012 (\|z\| 63.5–65.8): 4 / 4 consistent |
| 2 | 4 | all | 10 | 2^32 | locked | log2\|corr\| −9.992, −9.985, −10.005, −9.972 (\|z\| 63.8–65.3): 4 / 4 consistent |

The locked (invalid) values of the three re-measured trails are in
`logs/measure.txt` (not detected at all four constant sets each). Signs
differ between constant sets, as expected (PREREG.md 4: not interpreted).

**Null controls** (N = 2^30, one random mask pair per (G, R)): D1 R=2 z
+0.587, R=3 +1.717, R=4 +0.938; D2 R=2 −1.820, R=3 −0.279, R=4 +0.082. None
flagged.

## 4. Reading

- Regime 2 (four rate words fixed): every measured trail (R = 2, 3, 4,
  W = 0, 5, 10) is consistent with the model at all four constant sets.
- Regime 1: the weight-0 trails with bit-0 masks at the step-1 constant
  additions (D1 R=2 all / cap, D1 R=3 all) are consistent
  with correlation ±1. The D1 R=4 trail is detected with log2|corr| between
  −14.28 and −14.03, i.e. 2.03–2.28 below the model −12, so it is not
  consistent by the preregistered rule (|difference| ≤ 1).
  The D1 R=2 rate trail, which relies on A2 for full-word masks at step-1
  constant additions, is not detected.
- Within the model, a free first round and free step-1 n1 lines lower the
  minimum weight below the 9.11 value at R − 1 for R = 3 .. 6. The lowest
  weights need output masks on rate and capacity together; restricted to one
  side, the minima at R = 4 are 39 (D1) and 27–29 (D2), and at R = 5 62
  (D1) and 56 (D2).
- These are model estimates and single-trail measurements in a
  nonce-misuse model. They do not establish a security margin, and no
  security claim is made.

## 5. Logs (not in git), sha256

| File | sha256 |
|---|---|
| `start.txt` | `25122ab8ecceb05c56a306983e799d3753ac6aa486f2536dff0b9715c23867e7` |
| `selftest_model.txt` | `bc61b432868fd44baafa566e958bbd3841dde922cecac5e0cc511e1f22bab5c0` |
| `measure.txt` (locked) | `a4601169385b04d66c84ddddc228e2169fe143c74f36536cc69caa8a280c6c1c` |
| `remeasure_start.txt` | `b37112a0004a52c01753c3e6a0c20177f0d6590e2533b5e56e6e9b6a78fa54e1` |
| `measure_postfix.txt` | `4ffde6965d78b1efb58b90cfb04b4fe00704cdd37a5595e96b3f22ef62f1287a` |
| `verify_postfix_D1_R2_rate.txt` | `094f75e72b17bafb0a6295cd38299ab5a7b3150da6b5e98443651c64cb0bc570` |
| `verify_postfix_D1_R3_all.txt` | `ee4f63b9dd06c62ecf3d3b607a053f1ca0ac62279695749e88d8391dd0113f5d` |
| `search_D1_R2_all.txt` | `18c30f018dc82aa517ad31abb359af2600093cd47b191a1e4409cbc464405bab` |
| `search_D1_R2_cap.txt` | `3c2f2afa04c7cd035671f4d689cd519f775b5bfd089f9348340559d35ca54352` |
| `search_D1_R2_rate.txt` | `f5ea941b08d3f69d945aff26bb96618fa4b358806f950079dfd92737aec6de71` |
| `search_D1_R3_all.txt` | `66cff47b82f1dd7645a0e5c8189980e0148d4cafd863f1ee11471cc76ae6b0f3` |
| `search_D1_R3_cap.txt` | `e5775282fa9d0f7fe00aba8f4031b00c16c3ffad25558fd3ef4c7afb13fb2ebe` |
| `search_D1_R3_rate.txt` | `1d99232069215dd572be9e56f7bfcbb2f6586f038b758e861a8ce75cdb685d6f` |
| `search_D1_R4_all.txt` | `331e391cb40826154919f3311cbb65fa34cdeea1579d873a2e447a8ac7010141` |
| `search_D1_R4_cap.txt` | `415b7feb0bdaee09544f88b1f355a1ded41842554cd4e8d4f00ea3f57501b836` |
| `search_D1_R4_rate.txt` | `ea10d00b7b2cb797cae2a084b92c7f8b30248931a97ea94ed295634aaa92c6dd` |
| `search_D1_R5_all.txt` | `ece8b3f1b648c8806a2257993fcb47fcef7e1668fb87b39756b1cf7dbe96152e` |
| `search_D1_R5_cap.txt` | `5a8432d2ec71529d68577662eeb93f7fbb95adaddabdea89e4b802865e038c66` |
| `search_D1_R5_rate.txt` | `d746cc792d7d4be2df1e628b777cb82e3dc09b0670db319930a4f3ce4b2f608b` |
| `search_D1_R6_all.txt` | `6e50087e660bc9b7cf14a5228ee91c5a22d56679813c03f51160953b94284a41` |
| `search_D1_R7_all.txt` | `afe1cee143230e406ccfe532767bb620475ab5462027fee16e123a8781d798fb` |
| `search_D1_R8_all.txt` | `a9dcc9d7931ae949f0033244c2915c9bd031f509702af9eaf5a0de072ca0aa2f` |
| `search_D2_R2_all.txt` | `c354b856a5fac6dc9ad48c2db47482b8a7a6574aeaaaf936e3c0d0a5e55e2c58` |
| `search_D2_R2_cap.txt` | `4823f2ee62f1b5f2a8afcda74afe151e1c027c7f8e6e4df85c1cf04d48cf26d9` |
| `search_D2_R2_rate.txt` | `107391c99fc8a19b9805316d0adc46abf5215e7aed6fd20374d5ed29abdd4c40` |
| `search_D2_R3_all.txt` | `abb456d886f2a6ad49097002d52fdc4a71ffa04667bc4a675df0d2ea865afbfe` |
| `search_D2_R3_cap.txt` | `dc117de339dedf88e2da4b8086d2d322cef15575425270d89f0d5abd3860092f` |
| `search_D2_R3_rate.txt` | `6e56a61d898ae98cf0823d8eba4735f10dc888b9d7109f86881ed20aa6c28970` |
| `search_D2_R4_all.txt` | `dffaffa21ac165ffab00df515d5c9b123bace93bcdc8f33f5cfacb512ae36381` |
| `search_D2_R4_cap.txt` | `b47134ca775419670d7eb821cfee1aa49eda695ae9dae3d236ac02dded7ba584` |
| `search_D2_R4_rate.txt` | `aa2e98c22761f14731de0b4600d1c040e892f2f588018b6d0a521a482115751a` |
| `search_D2_R5_all.txt` | `e4a8bae40e8e8327a4613f6a9767254a4f463d2e754f5f1d832ab77f20554536` |
| `search_D2_R5_cap.txt` | `003bdab74c4489c95b9b5de6d1dda9bf30dbdcb20a3169f00e495e13387dfd08` |
| `search_D2_R5_rate.txt` | `7877a82771439a2535834b9f455e6a6337f6767bd4627b4c6156144e20427031` |
| `search_D2_R6_all.txt` | `75a1ca482be740d47b3df27357accbd2f98cbe01a7370cf4cd61e3ed69bd93f7` |
| `search_D2_R7_all.txt` | `78d26b7794f1e9c4e01ee95c54728f3daf835c6f6e94cdfc1807ed6f438464e3` |
| `search_D2_R8_all.txt` | `710dd79fa1bc8222f165fa146348a675814284db05cbfd431066f5f6793d711a` |
