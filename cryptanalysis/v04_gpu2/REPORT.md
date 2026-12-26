# PLAQUE-256 v0.4.0 (V04_Y2): GPU battery `v04_gpu2` – results

Preregistration `PREREG.md` and code `gpu_multi.py`, `run_all.sh`
(commit `3dfdb30`, before the full runs), branch `v0.4-gpu-multibit`.
Run: `cd cryptanalysis/v04_gpu2 && ./run_all.sh`, 2026-12-26T09:44:41Z –
14:43:48Z, RTX 3060 Laptop, CuPy 14.2, exit code 0.
Log `logs/gpu_multi.txt` (not in git), 114 lines,
sha256 `549b494cbe46c62716d19eb3b5ffd1e1b93bc00030a5d4c8c8933c3460962084`.
Seeds: lin `0x7630346700000001` (fresh `…02`), DL `0x7630346700000003`
(fresh `…04`), as in PREREG 1–3. The results are statistical tests with the
given sample sizes and mask sets; **they are not a security proof**.

## 1. Errors and limitations (first)

- No run failed; every run started with a self-test
  (REF4 / REF5 / REF8 and the values of the 1,012 masks vs. numpy), all PASS.
- **DL R = 3 is FLAGGED under the preregistered rule** (1 cell,
  |z| 5.523 > 5.118). The cell was not reproduced with a fresh key (z +0.465).
  PREREG 3 gives no decision rule for the fresh z, so the classification is not
  changed; the expected false-flag probability is α = 0.01 per R.
- **LIN R = 1 (control) flagged 4 cells**, all from the row-parity masks added
  by the user; all were reproduced with a fresh key. This is a one-round
  effect; its structure was not analysed in this battery.
- The mask family is restricted: single bits, adjacent bit pairs within a word
  and 4 row parities of bit 0. Other multi-bit masks were not tested.
- The DL differences are only 32 single-bit differences (MSB and LSB of each
  word).
- Detection limit: lin N = 2^32 |corr| ≈ 8.7e-5, DL N = 2^28 |corr| ≈ 3.1e-4
  (5.735 / 2^16 and 5.118 / 2^14). Smaller correlations cannot be excluded.
- The tests are statistical tests of the keyless permutation; they are not
  attacks and do not establish a security margin.

## 2. Test 1: multi-bit linear scan (1,024,144 cells / R, threshold |z| > 5.735) (AJETTU)

| R | N | Status | Flagged | max \|z\| | mean z² | Time |
|---|---|---|---|---|---|---|
| 0 (control) | 2^20 | AJETTU | 1,012 (diagonal) | 1024.000 | 1037.1424 | 1 s |
| 1 (control) | 2^28 | AJETTU | 4 | 16.164 | 1.0002 | 272 s |
| 4 | 2^32 | AJETTU | 0 | 5.499 | 0.9995 | 3,818 s |
| 5 | 2^32 | AJETTU | 0 | 5.202 | 1.0008 | 5,097 s |
| 6 | 2^32 | AJETTU | 0 | 5.182 | 1.0009 | 4,350 s |

R = 0: flagged cells by family 1→1: 512, 2→2: 496, row→row: 4 (identity).
R = 1: all 4 flagged cells are row→1:

| Input mask | Output mask | z | corr | fresh z |
|---|---|---|---|---|
| row1: a⊕b⊕c bit 0 | w11.b0 | +16.164 | +9.866e-04 | +16.326 |
| row0: a⊕b⊕c bit 0 | w7.b0 | +16.059 | +9.802e-04 | +14.388 |
| row3: a⊕b⊕c bit 0 | w3.b0 | +15.567 | +9.501e-04 | +17.237 |
| row2: a⊕b⊕c bit 0 | w15.b0 | +15.154 | +9.249e-04 | +15.947 |

The fifth cell (w4.b6⊕b7 → w11.b17⊕b18, z +4.932) was not reproduced
(fresh z +0.248).

Top 5 cells of the target rounds and their fresh z values:

| R | Cell | z | fresh z |
|---|---|---|---|
| 4 | w8.b18⊕b19 → w14.b7⊕b8 | +5.499 | +2.176 |
| 4 | w2.b10 → w8.b6⊕b7 | +4.887 | +0.372 |
| 4 | w6.b20⊕b21 → w5.b4 | −4.836 | −0.543 |
| 4 | w9.b24 → w4.b11 | +4.694 | +0.156 |
| 4 | w5.b18⊕b19 → w13.b8 | +4.598 | +1.419 |
| 5 | w13.b5 → w14.b10⊕b11 | +5.202 | −0.729 |
| 5 | w3.b5⊕b6 → w2.b19⊕b20 | +4.942 | −0.955 |
| 5 | w13.b25⊕b26 → w7.b13 | −4.732 | +0.583 |
| 5 | w6.b27⊕b28 → w13.b13⊕b14 | +4.552 | +0.274 |
| 5 | w12.b28⊕b29 → w14.b29 | +4.454 | −0.243 |
| 6 | w3.b13⊕b14 → w10.b14⊕b15 | +5.182 | +1.273 |
| 6 | w3.b8⊕b9 → w8.b7⊕b8 | −5.021 | −0.508 |
| 6 | w12.b19 → w14.b11 | +4.849 | −0.108 |
| 6 | w5.b6 → w1.b30 | −4.510 | −0.240 |
| 6 | w0.b15 → w13.b4 | −4.487 | +1.157 |

## 3. Test 2: differential-linear scan (32,384 cells / R, threshold |z| > 5.118) (AJETTU)

| R | N | Status | Flagged | max \|z\| | mean z² | Time |
|---|---|---|---|---|---|---|
| 2 (control) | 2^20 | AJETTU | 5,263 (single 2,673, pair 2,590, row 0) | 1024.000 | 160462.8217 | 5 s |
| 3 | 2^28 | AJETTU | **1 (FLAGGED)** | 5.523 | 0.9894 | 1,259 s |
| 4 | 2^28 | AJETTU | 0 | 4.369 | 1.0007 | 1,237 s |
| 5 | 2^28 | AJETTU | 0 | 4.363 | 1.0028 | 1,265 s |

| R | Cell | z | fresh z |
|---|---|---|---|
| 3 | dw1.b31 → w8.b12 | +5.523 | +0.465 |
| 3 | dw15.b0 → w15.b25⊕b26 | −4.066 | +1.277 |
| 3 | dw10.b0 → w13.b26⊕b27 | −3.946 | +2.000 |
| 3 | dw2.b31 → w6.b27⊕b28 | +3.916 | +0.602 |
| 3 | dw0.b31 → w4.b27⊕b28 | +3.848 | +0.493 |
| 4 | dw9.b0 → w5.b21 | −4.369 | −0.838 |
| 4 | dw1.b0 → w8.b3 | −4.223 | −0.192 |
| 4 | dw7.b31 → w0.b30 | +4.029 | −1.214 |
| 4 | dw2.b31 → w2.b15⊕b16 | −3.969 | +0.174 |
| 4 | dw1.b31 → w2.b13 | −3.911 | +1.323 |
| 5 | dw6.b0 → w0.b9⊕b10 | +4.363 | −1.853 |
| 5 | dw12.b31 → w4.b3⊕b4 | −4.107 | +1.169 |
| 5 | dw14.b0 → w10.b28⊕b29 | +3.972 | −0.469 |
| 5 | dw9.b0 → w4.b26 | +3.889 | +0.247 |
| 5 | dw8.b0 → w14.b12⊕b13 | −3.885 | −0.755 |

## 4. Reading

- The controls (lin R = 0, R = 1; DL R = 2) were flagged, i.e. the scan detects
  the known low-round effects.
- Lin R = 4, 5, 6 (N = 2^32): no flags; mean z² ≈ 1; none of the top 5 cells
  was reproduced with a fresh key (|fresh z| ≤ 2.18).
- DL R = 3: 1 flagged cell under the rules, not reproduced (fresh z +0.465);
  R = 4, 5: no flags, |fresh z| ≤ 1.85.
- The results apply only to the stated mask family, differences and sample
  sizes. No security claims are made.
