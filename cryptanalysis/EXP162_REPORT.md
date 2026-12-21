# Experiment 162 · Early-Diffusion and Initialization Strengthening

Branch: `v0.2.0-dev` · Target: compare low-cost round-1–3 diffusion and initialization enhancements on top of Experiment 161's winning **V2** cross-coupled dynamic round function.
Reproducible artifact: `cryptanalysis/koe162_early_diffusion.c`.

> **Research status.** All measurements below are the author's own structural and statistical tests on the 512-bit `map119` permutation. They inform design choices for `v0.2.0` and do not constitute an independent security certification.

## 1. Scope and Candidate Definitions

All four candidates share the Experiment 161 **V2** row update ($r \in \{0,\dots,11\}$ 0-indexed, $j \in \{0,1,2,3\}$, $\mathrm{rc}_{r,j} = 65+4r+j$, $k_{r,j} = C_{\mathrm{dB}}[r\bmod 8] + \varphi\cdot\mathrm{rc}_{r,j}$, $\varphi = \texttt{0x9E3779B9}$):
\[
\begin{aligned}
a' &= a \oplus d \oplus \mathrm{rc}_{r,j},\\
b' &= b + \mathrm{ROR}(k_{r,j} + a' + d,\; i(a')), \qquad & i(x) &= ((\varphi\cdot(x\oplus\mathrm{rc}_{r,j}))\bmod 2^{32})\gg 27,\\
c' &= c \oplus b' \quad (\text{modified in V2\_B}),\\
d' &= d \oplus \mathrm{ROR}(k_{r,j} + c' + a',\; i(c')).
\end{aligned}
\]

| Candidate | Modification relative to V2_base | Inverse operation | Estimated Thumb-1 cost |
|---|---|---|---|
| **V2_base** | None; current routing $P(j,h) = ((j+h)\bmod 4,\,(h+1)\bmod 4)$ | Standard V2 inverse (`INV_ORDER`) | Baseline |
| **V2_A** | Asymmetric routing $P'(j,h) = ((j+2h+1)\bmod 4,\,(h+1)\bmod 4)$ | Exact inverse permutation (`INV_ORDER_A`) | +0 cycles/round (register renaming) |
| **V2_B** | Step 3 replaced by $c' = \mathrm{ROR}(c,16) \oplus b'$ | $c = \mathrm{ROR}(c' \oplus b', 16)$ (ROR16 = ROL16) | +4 cycles/round (~1 MOV/ROR per row) |
| **V2_C** | Before round 1: $w_k \gets w_k + \mathrm{ROR}(w_{k+8},13)$ for $k=0..7$ | After last round: $w_k \gets w_k - \mathrm{ROR}(w_{k+8},13)$ | +0 cycles/round; ~12 cycles once in `init` |

**Routing check ($P'$).** We verified exhaustively that $P'$ is a bijection on the $4\times4$ grid. Its cycle decomposition is $[4,4,4,4]$, so $P'^4 = \mathrm{id}$ (unlike $P^4(j,h) = (j+2\bmod 4,\,h)$, which swaps two rows within each column). Its forward index table is `ORDER_A = {5,14,7,12, 9,2,11,0, 13,6,15,4, 1,10,3,8}` and its inverse is `INV_ORDER_A = {7,12,5,14, 11,0,9,2, 15,4,13,6, 3,8,1,10}`.

**Pre-mix placement (V2_C).** In an AEAD context the 8-word ARX pre-mix belongs to state initialization immediately before the first `map119` call. To keep all reduced-round metrics directly comparable, the harness applies the pre-mix at the start of `perm_fwd` and undoes it at the end of `perm_inv`, so $r=1..5$ measurements reflect the effective permutation *including* the initialization step.

- **Hardware / compiler:** 16-thread OpenMP x86-64 host, GCC 13.3.0, `-O3 -march=native -fopenmp -Wall -Wextra -lm` (zero warnings).
- **Reproduction:**
  ```sh
  gcc -O3 -march=native -fopenmp cryptanalysis/koe162_early_diffusion.c -lm -o cryptanalysis/koe162_early_diffusion
  ./cryptanalysis/koe162_early_diffusion          # full suite (~3 min on 16 cores)
  ./cryptanalysis/koe162_early_diffusion --fast   # smoke test (~17 s)
  ```
  Total full-suite runtime was 177.1 s.

## 2. Round-Trip Invertibility

Each candidate was tested on **1,000,000** random 512-bit states distributed over $r \in \{1,\dots,12\}$ (`perm_inv(perm(S)) == S`):

| Candidate | Mismatches / 1,000,000 |
|---|---:|
| V2_base | 0 |
| V2_A | 0 |
| V2_B | 0 |
| V2_C | 0 |

All four forward/inverse pairs (including V2_A's inverse routing and V2_C's inverted pre-mix) are exact.

## 3. SAC / Avalanche Progression ($100{,}000 \times 512$ Trials, $r=1..4$)

For each of $100{,}000$ random base states we flipped every one of the 512 input bits, producing a full $512\times512$ matrix of 262,144 input-output bit-pair probabilities ($N=100{,}000$ per pair). We report the mean flip probability $\bar p$ (ideal $0.5000$), the worst single-pair bias $\max|p_{in\to out}-0.5|$, and the number of pairs exceeding the $4.5\sigma$ threshold ($0.007115$).

| Candidate | Rounds | Mean $\bar p$ | Max $\lvert p-0.5\rvert$ (worst pair) | Pairs over $4.5\sigma$ (of 262,144) |
|---|---:|---:|---:|---:|
| **V2_base** | 1 | 0.065828 | 0.50000 | 229,297 |
| **V2_base** | 2 | 0.263782 | 0.50000 | 127,779 |
| **V2_base** | 3 | 0.405999 | 0.50000 | 53,736 |
| **V2_base** | 4 | 0.479507 | 0.50000 ($b_{32}\to b_{480}$) | 12,079 |
| **V2_A** | 1 | 0.065830 | 0.50000 | 229,318 |
| **V2_A** | 2 | 0.170087 | 0.50000 | 176,569 |
| **V2_A** | 3 | 0.221501 | 0.50000 | 147,254 |
| **V2_A** | 4 | 0.242859 | 0.50000 | 135,045 |
| **V2_B** | 1 | 0.065829 | 0.50000 | 229,309 |
| **V2_B** | 2 | 0.263786 | 0.50000 | 127,730 |
| **V2_B** | 3 | 0.406002 | 0.50000 | 53,724 |
| **V2_B** | 4 | 0.479501 | 0.50000 | 12,085 |
| **V2_C** | 1 | **0.099987** | 0.50000 | **213,400** |
| **V2_C** | 2 | **0.303107** | 0.50000 | **110,943** |
| **V2_C** | 3 | **0.426814** | 0.50000 | **43,750** |
| **V2_C** | 4 | **0.484420** | 0.50000 | **10,217** |

### Interpretation

- **V2_C improves diffusion at every round count:** $+51.9\%$ relative mean bit change at $r=1$ ($0.09999$ vs $0.06583$), $+14.9\%$ at $r=2$ ($0.30311$ vs $0.26378$), and the lowest $4.5\sigma$ exceedance count at $r=4$ ($10{,}217$ vs $12{,}079$, a $15.4\%$ reduction). The cross-word ADD + ROR13 pre-mix spreads the rate/capacity boundary across the state before the first Feistel round.
- **V2_B is indistinguishable from V2_base** (mean $\bar p$ differs by $\le 0.00002$ across $r=1..4$); rotating $c$ by 16 bits inside the row does not accelerate inter-row or early-round diffusion.
- **V2_A stalls structurally.** Modeling word-level truncated propagation from a single active word shows V2_base reaching `[1, 4, 12, 16, 16]` active words at $r=0..4$, whereas **V2_A saturates at `[1, 4, 8, 8, 8]`** — half of the state remains unreachable, explaining its flat mean $\bar p \approx 0.24$ at $r=4$.
- At $r=4$ all candidates still contain isolated low-bit pairs at $p=0$ or $p=1$ (worst-pair bias $0.5000$ on specific LSB-to-LSB paths), even though the aggregate exceedance count falls steadily. Aggregate SAC convergence should therefore be read alongside the exceedance count rather than the single worst pair alone.

## 4. Cube Zero-Sum Tests ($d=20$ and $d=24$, 16 Cubes, $r=1..3$)

| Candidate | $d=20$: $r=1$ | $d=20$: $r=2$ | $d=20$: $r=3$ | $d=24$: $r=1$ | $d=24$: $r=2$ | $d=24$: $r=3$ |
|---|---:|---:|---:|---:|---:|---:|
| **V2_base** | 16/16 | 16/16 | 0/16 | 16/16 | 16/16 | 0/16 |
| **V2_A** | 16/16 | 16/16 | **16/16** | 16/16 | 16/16 | **16/16** |
| **V2_B** | 16/16 | 16/16 | 0/16 | 16/16 | 16/16 | 0/16 |
| **V2_C** | 16/16 | **0/16** | 0/16 | 16/16 | **0/16** | 0/16 |

**V2_C is the only candidate whose $d=20$ and $d=24$ zero-sum cubes collapse one full round earlier, already at $r=2$ (`0/16`).** This indicates that the initialization pre-mix raises the effective algebraic degree across the rate–capacity boundary fast enough to defeat $d \le 24$ cube distinguishers after a single `map119` round.

## 5. Wordwise Boomerang Test ($N = 5 \times 10^8$ Pairs, MSB `0x80000000` in $w_0$)

Under the random-permutation null hypothesis, the expected count per 32-bit word is $\lambda = 5\times10^8 / 2^{32} = 0.1164$, with $P(X \ge 2) \approx 0.00627$ (so **0–1 hits/word** lies inside the central 99% acceptance region). The expected sum across all 16 words is $16\lambda = 1.863$.

| Candidate | Rounds | Total hits (16 words) | Max word (hits) | Non-zero word counts | Verdict |
|---|---:|---:|---:|---|---|
| **V2_base** | 4 | 3 | $w_0, w_4, w_5$ (1 each) | $w_0=1, w_4=1, w_5=1$ | Noise floor |
| **V2_base** | 5 | 3 | $w_0, w_2, w_4$ (1 each) | $w_0=1, w_2=1, w_4=1$ | Noise floor |
| **V2_A** | 4 | **4,000,000,003** | $w_4..w_7, w_{12}..w_{15}$ (500,000,000 each) | 8 words at 100% return | **Broken (truncated)** |
| **V2_A** | 5 | **8,000,000,000** | All 16 words (500,000,000 each) | 16 words at 100% return | **Broken (full-state)** |
| **V2_B** | 4 | 1 | $w_8$ (1) | $w_8=1$ | Noise floor |
| **V2_B** | 5 | 0 | — | — | Noise floor |
| **V2_C** | 4 | 1 | $w_5$ (1) | $w_5=1$ | Noise floor |
| **V2_C** | 5 | 0 | — | — | Noise floor |

The exact two-sided 99% Garwood intervals are $k=0 \to [0.00, 5.30]$, $k=1 \to [0.01, 7.43]$, and $k=3 \to [0.34, 10.98]$. V2_base, V2_B, and V2_C are all statistically indistinguishable from random at $r=4$ and $r=5$. V2_A's 8-word activity ceiling leaves half the state completely unperturbed at $r=4$, and its short $P'^4=\mathrm{id}$ cycle produces a deterministic full-state boomerang return at $r=5$.

## 6. Conclusions for `v0.2.0`

1. **Adopt the V2_C combination (Experiment 161's V2 round function + the 8-word init ARX pre-mix) as the leading `v0.2.0` profile.** It delivers the best early-round SAC progression at every round $r=1..4$ and breaks $d=20$ and $d=24$ cube zero-sums at $r=2$ — all at **zero per-round cycle cost** and roughly **12 cycles once during state initialization**. On an RP2040 this one-time init overhead is negligible relative to a 36,000-cycle packet operation.
2. **Reject V2_A (asymmetric $P'$).** Although $P'$ is bijective and restores the physical layout after 4 rounds ($P'^4=\mathrm{id}$), its word-level diffusion ceiling of 8 active words causes catastrophic 4–5 round boomerang distinguishers. Retain the current order-8 routing $P$ (with $P^{12}=P^4$ handled by the existing Thumb-1 store compensation).
3. **Drop V2_B (step-3 `ROR(c,16)`).** It yields no measurable early-diffusion or cube improvement over V2_base while adding roughly 4 cycles per round to the inner loop.
4. **Next verification steps before merging `v0.2.0`:** measure the V2_C cycle count, code size, and stack usage on the physical RP2040 (155C/158 harness), and run the 12-round SAC/Integral and $2\times10^9$-pair Boomerang suites on the combined V2 + init pre-mix profile. In the AEAD specification, the pre-mix must be defined explicitly as part of initialization (after key/nonce absorption and before the first permutation) and verified not to alias any unabsorbed padding state.
