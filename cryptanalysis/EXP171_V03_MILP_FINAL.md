# Experiment 171 · Two-Tier Word-Level MILP Lower Bounds (`g2_best` vs. `current`)

- **Reproducible script:** `cryptanalysis/v03_realistic_milp.py` at commit `b913db8` (removed from the release tree; the corrected script is `cryptanalysis/v03_routing/src/v03_realistic_milp.py`, commit `faea226`, whose results in HANDOFF_REPORT_2026-12-23.md §18 supersede this table) (SciPy HiGHS MILP over deterministic two-tier `{0, M, G}` algebraic transition rules)
- **Target:** Compare active non-MSB row lower bounds and cancellation counts for `g2_best` (`[7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9]`) vs. `current` (`[1,6,11,12,5,10,15,0,9,14,3,4,13,2,7,8]`) across \(R = 1\dots 8\) under both general trails and `final`-forgery constraints (\(\Delta_{\mathrm{in}} \subseteq \{w_0\dots w_7\}, \Delta_{\mathrm{in}} \neq 0, \Delta_{\mathrm{out}}(w_8\dots w_{15}) = 0\)).

## 1. Transition Table Construction and Cancellation Classification

- **Solver calls:** `v03_realistic_milp.py` constructs the 946-entry two-tier transition table (`392` without cancellations) purely from deterministic algebraic rules over word classes `{0, M, G}` (`0` = zero, `M` = `0x80000000`, `G` = general non-MSB difference), with zero Z3 solver calls (`0 UNKNOWN` timeouts). Because higher-order bit-level constraints inside `G` are relaxed, the resulting row counts are conservative lower bounds for this abstract model.
- **Cost unit (`non_msb = 1`):** One active row undergoing at least one non-MSB modular addition or data-dependent rotation lookup. The pure `M`-channel propagation `(0, M, 0, 0) <-> (0, M, M, 0)` through word `b` without carry has cost `0`.
- **Cancellation classification (`cancels > 0`):** A row transition is classified as requiring a 32-bit word cancellation whenever at least one of the following four conditions holds:
  1. `a_cancel`: `Δa' == 0` with `Δa == G` and `Δd == G`
  2. `b_cancel`: `Δb' == 0` with `Δa' != 0` or `Δd != 0`
  3. `c_cancel`: `Δc' == 0` with `Δc == G` and `Δb' == G`
  4. `d_cancel`: `Δd' == 0` with `Δc' != 0` or `Δa' != 0`

## 2. Two-Tier MILP Results (\(R = 1\dots 8\))

- **Column (A):** Cancellations forbidden (`cancels == 0`); objective minimizes active non-MSB rows.
- **Column (B):** Cancellations allowed (`100` penalty per cancellation); reported as `non_msb_rows + (k x 32b)`.

| R | `g2_best` general (A) | `current` general (A) | `g2_best` final forgery (A) | `current` final forgery (A) | `g2_best` final forgery (B) | `current` final forgery (B) |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 0 | 0 | 0 | `0+(0x32b)` | `0+(0x32b)` |
| 2 | 1 | 1 | `INFEAS` | `INFEAS` | `1+(1x32b)` | `2+(1x32b)` |
| 3 | 4 | 5 | `INFEAS` | `INFEAS` | `3+(3x32b)` | `2+(3x32b)` |
| 4 | 8 | 9 | `INFEAS` | `INFEAS` | `9+(4x32b)` | `10+(4x32b)` |
| 5 | 12 | 13 | `INFEAS` | `INFEAS` | `13+(4x32b)` | `15+(4x32b)` |
| 6 | 16 | 17 | `INFEAS` | `INFEAS` | `17+(4x32b)` | `18+(4x32b)` |
| 7 | 20 | 21 | `INFEAS` | `INFEAS` | `21+(4x32b)` | `19+(5x32b)` |
| 8 | **24** | **25** | **`INFEAS`** | **`INFEAS`** | **`25+(4x32b)`** | **`23+(5x32b)`** |

## 3. Exact Findings

1. **General trails without cancellations (`Column A`):** Both routings saturate at **+4 active non-MSB rows per round** from \(R = 3\) onward (`0, 1, 4, 8, 12, 16, 20, 24` for `g2_best`).
2. **Non-canceling `final`-forgery trails (`Column A`):** For all \(R \in \{2,\dots,8\}\), no non-zero rate input difference \(\Delta_{\mathrm{in}} \subseteq \{w_0\dots w_7\}\) can reach \(\Delta_{\mathrm{out}}(w_8\dots w_{15}) = 0\) without at least one 32-bit word cancellation (`INFEAS`).
3. **Canceling `final`-forgery trails at \(R = 8\) (`Column B`):** Under `g2_best`, any `final`-forgery trail requires at least **25 active non-MSB rows and 4 independent 32-bit word cancellations** (`25 + (4x32b)`). Under `current`, the minimum is **23 active non-MSB rows and 5 cancellations** (`23 + (5x32b)`).
4. **Scope limitation:** These bounds count active non-MSB rows and word-level cancellations in the `{0, M, G}` abstraction; they do not constitute a bit-level differential probability proof.
