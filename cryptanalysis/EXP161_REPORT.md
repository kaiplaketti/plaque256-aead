# Experiment 161 · Dynamic Round- and Row-Keyed Rotation Functions

Branch: `v0.2.0-dev` · Target: evaluate whether dynamic $L(r,j,x)$ rotation bases and cross-coupling suppress the 5–6 round differential and Boomerang distinguishers observed in PLAQUE-256 `v0.1.0` (`V0`).
Reproducible artifact: `cryptanalysis/koe161_dyn_round.c`.

> **Research status.** All measurements below are the author's own structural and statistical tests on the 512-bit `map119` permutation. They inform design choices for `v0.2.0` and do not constitute an independent security certification.

## 1. Scope, Variants, and Test Configuration

The inter-round routing $P(j,h) = ((j+h)\bmod 4,\ (h+1)\bmod 4)$ and the Feistel-style row schedule
\[
a' = a \oplus d \oplus \mathrm{rc}_{r,j},\qquad
b' = b + L_b,\qquad
c' = c \oplus b',\qquad
d' = d \oplus L_d
\]
are kept identical across all three variants ($r \in \{0,\dots,11\}$ is 0-indexed, $j \in \{0,1,2,3\}$, $\mathrm{rc}_{r,j} = 65 + 4r + j$, and $\varphi = \texttt{0x9E3779B9}$). Only the rotation word $L$ changes:

| Variant | Rotation word(s) | Description |
|---|---|---|
| **V0 (`v0.1.0`)** | $i = ((\varphi \cdot x)\bmod 2^{32}) \gg 27$, $\;L = \mathrm{ROR}(C_{\mathrm{dB}}[r\bmod 8],\, i)$ | Static per-round de Bruijn constant |
| **V1** | $k_{r,j} = (C_{\mathrm{dB}}[r\bmod 8] + \varphi\cdot\mathrm{rc}_{r,j})\bmod 2^{32}$, $\;i = ((\varphi\cdot(x\oplus\mathrm{rc}_{r,j}))\bmod 2^{32})\gg 27$<br>$L = \mathrm{ROR}((k_{r,j} + x)\bmod 2^{32},\, i)$ | Round/row-keyed dynamic base + round constant in rotation index |
| **V2** | Same $k_{r,j}$ and $i(x)$ as V1, with cross-coupled addend $z$:<br>$L_{b} = \mathrm{ROR}((k_{r,j} + a' + d)\bmod 2^{32},\, i(a'))$<br>$L_{d} = \mathrm{ROR}((k_{r,j} + c' + a')\bmod 2^{32},\, i(c'))$ | V1 + second unchanged row word mixed into the rotated base |

**Invertibility of V2.** In the forward row update, $d$ is still unmodified when $b'$ is computed, and $a'$ is already available when $d'$ is computed. Inversion recovers $(a,b,c,d)$ from $(a',b',c',d')$ in reverse order:
\[
d = d' \oplus L_d(c',a'),\qquad
c = c' \oplus b',\qquad
b = b' - L_b(a',d),\qquad
a = a' \oplus d \oplus \mathrm{rc}_{r,j},
\]
so every lookup depends only on state words already recovered at that step.

- **Hardware / compiler:** 16-thread OpenMP x86-64 host, GCC 13.3.0, `-O3 -march=native -fopenmp -Wall -Wextra -lm` (zero warnings).
- **Reproduction:**
  ```sh
  gcc -O3 -march=native -fopenmp cryptanalysis/koe161_dyn_round.c -lm -o cryptanalysis/koe161_dyn_round
  ./cryptanalysis/koe161_dyn_round          # full suite (~11 min on 16 cores)
  ./cryptanalysis/koe161_dyn_round --fast   # quick smoke test (~1 s)
  ```
  The cube test uses an $O(1)$ binary-reflected Gray-code update (`ctz(mask)`) that visits the exact same $2^{24}$ input masks as Experiment 159's naive loop; equivalence was verified bit-for-bit against the naive loop before the full run. Total full-suite runtime was 668.9 s.

## 2. Round-Trip and Cube Zero-Sum Tests

- **Round-trip invertibility:** $10^6$ random 512-bit states per variant distributed uniformly over $r \in \{1,\dots,12\}$. All three variants achieved **0 mismatches / 1,000,000 (100.00% recovery)**.
- **Cube / division-property control ($d=24$, 16 random cubes):** identical zero-sum counts across all variants, matching Experiment 159's V0 calibration.

| Rounds | V0 zero sums | V1 zero sums | V2 zero sums |
|---:|---:|---:|---:|
| 1 | 16 / 16 | 16 / 16 | 16 / 16 |
| 2 | 16 / 16 | 16 / 16 | 16 / 16 |
| 3 | 0 / 16 | 0 / 16 | 0 / 16 |
| 4 | 0 / 16 | 0 / 16 | 0 / 16 |

Dynamic keying and cross-coupling preserve the empirical threshold at which $d=24$ cube zero-sums vanish ($r=3$).

## 3. Differential and Parity Diffusion ($N = 2 \times 10^8$ Pairs)

We injected the exact additive inverse-step difference $b[0] \mathrel{+}= \varphi^{-1} = \texttt{0x144cbc89}$ into $w_0$ and measured the output XOR bias over $N = 200{,}000{,}000$ pairs. The two-sided $4.5\sigma$ threshold is $4.5 / (2\sqrt{N}) = 0.0001591$. Parity masks are $0\texttt{x}55555555$ and $0\texttt{x}AAAAAAAA$ across all 16 words (32 parity statistics).

| Variant | Rounds | Max bit $\lvert p-0.5\rvert$ | Bits over $4.5\sigma$ | Max par55 | Max parAA | Parities over (of 32) |
|---|---:|---:|---:|---:|---:|---:|
| **V0** | 4 | 0.015654 | **95 / 512** | 0.030684 | 0.030737 | **12 / 32** |
| **V0** | 5 | 0.000461 | **20 / 512** | 0.001031 | 0.000959 | **4 / 32** |
| **V0** | 6 | 0.000120 | 0 / 512 | 0.000083 | 0.000090 | 0 / 32 |
| **V1** | 4 | 0.000125 | 0 / 512 | 0.000043 | 0.000075 | 0 / 32 |
| **V1** | 5 | 0.000107 | 0 / 512 | 0.000083 | 0.000093 | 0 / 32 |
| **V1** | 6 | 0.000176 | 1 / 512 | 0.000066 | 0.000058 | 0 / 32 |
| **V2** | 4 | 0.000114 | 0 / 512 | 0.000050 | 0.000090 | 0 / 32 |
| **V2** | 5 | 0.000104 | 0 / 512 | 0.000046 | 0.000084 | 0 / 32 |
| **V2** | 6 | 0.000102 | 0 / 512 | 0.000082 | 0.000072 | 0 / 32 |

- **V0** leaves measurable residual bias at rounds 4 and 5, reaching the noise floor only at round 6.
- **V1 and V2** reach the noise floor already at **round 4**. V1 shows a single borderline bit at $r=6$ ($0.000176 \approx 4.98\sigma$; family-wise probability of one such fluctuation across 544 tested statistics is $\approx 3\times 10^{-4}$), whereas **V2 has zero bit or parity exceedances across all three round counts**.

## 4. Wordwise Boomerang Analysis ($N = 10^9$ Pairs)

Following Experiment 159, we encrypted random pairs with input XOR difference $\Delta = \texttt{0x80000000}$ in $w_0$, applied the same $\Delta$ to $w_0$, inverted $r$ rounds, and counted per-word returns: $w_0$ for $(P_1[0]\oplus P_2[0]) = \Delta$ and $w_1..w_{15}$ for $(P_1[w]\oplus P_2[w]) = 0$.

Under the random-permutation null hypothesis, the expected count per 32-bit word is $\lambda = 10^9 / 2^{32} = 0.2328$. A single word exceeds 2 hits with probability $P(X\ge 3) \approx 0.00177$ (so **0–2 hits/word** is the central 99% acceptance region), and the sum over all 16 words has expectation $16\lambda = 3.73$ (99% normal range $\approx 0\text{–}9$).

| Variant | Rounds | Total hits (16 words) | Max word (hits) | $w_0$ hits | $w_2$ hits | $w_9$ hits | $w_{11}$ hits | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **V0** | 5 | 1,180,467,237 | $w_2$ (1,000,000,000) | 460 | 1,000,000,000 | 136,443 | 62,505,990 | Massive signal |
| **V0** | 6 | 31,458,162 | $w_{11}$ (31,266,429) | 24 | 1 | 179,749 | 31,266,429 | Strong distinguisher |
| **V0** | 7 | 14 | $w_{12}$ (5) | 0 | 0 | 2 | 0 | Noise floor |
| **V0** | 8 | 3 | $w_5$ (2) | 0 | 0 | 0 | 0 | Noise floor |
| **V1** | 5 | 1,000,014,025 | $w_2$ (1,000,000,000) | 0 | 1,000,000,000 | 1 | 886 | Deterministic $w_2$ trail |
| **V1** | 6 | 6 | $w_0$ (1) | 1 | 0 | 1 | 1 | Noise floor |
| **V1** | 7 | 3 | $w_6$ (2) | 0 | 0 | 0 | 0 | Noise floor |
| **V1** | 8 | 7 | $w_3$ (2) | 1 | 0 | 1 | 0 | Noise floor |
| **V2** | 5 | 6 | $w_0$ (1) | 1 | 0 | 0 | 1 | **Noise floor** |
| **V2** | 6 | 2 | $w_{14}$ (2) | 0 | 0 | 0 | 0 | **Noise floor** |
| **V2** | 7 | 1 | $w_{12}$ (1) | 0 | 0 | 0 | 0 | **Noise floor** |
| **V2** | 8 | 2 | $w_6$ (1) | 0 | 0 | 0 | 0 | **Noise floor** |

For observed counts $k$, the exact two-sided 99% Garwood confidence intervals on the mean are: $k=1 \to [0.01, 7.43]$, $k=2 \to [0.10, 9.27]$, and $k=6 \to [1.54, 15.66]$. Every per-word count for **V2** at $r=5,6,7,8$ is 0, 1, or 2, and the 16-word totals (6, 2, 1, 2) bracket the random expectation of 3.73.

### Key Structural Observations

1. **V0's 6-round distinguisher is fully suppressed by both dynamic variants.** The $P^4$-aligned Boomerang peak ($w_{11} = 31{,}266{,}429$, $w_9 = 179{,}749$) drops to at most 1 hit on those words for both V1 and V2. Experiment 161's V0 baseline reproduces Experiment 159's counts within expected run-to-run sampling variation (31,266,429 vs 31,261,685 on $w_{11}$; 179,749 vs 180,346 on $w_9$).
2. **V1 leaves a deterministic 5-round $w_2$ return.** Even at $r=5$, all $10^9$ pairs for V1 (and V0) satisfy $P_1[2] = P_2[2]$, accompanied by smaller residual returns on $w_8$ (12,800), $w_{11}$ (886), and $w_{13}=w_{14}$ (167). This indicates a surviving truncated/structural trail at 5 rounds, although the 6-round return collapses completely.
3. **V2 eliminates both the 5-round $w_2$ return and the 6-round spike.** Cross-coupling $d$ into $L_b$ and $a'$ into $L_d$ destroys the 5-round algebraic alignment (0 hits on $w_2$ at $r=5$) while keeping the round permutation bijective.

## 5. Conclusions for `v0.2.0`

1. **V2 is the strongest candidate round function for the 12-round ($4+4+4$) `v0.2.0` profile.** It removes the 6-round Boomerang distinguisher with a full 6-round margin to round 12, suppresses the 5-round truncated $w_2$ artifact that persists in V1, and achieves statistical bit/parity diffusion one full round earlier ($r=4$ vs $r=6$ for V0) without changing the inter-round routing $P$.
2. **Keep the current routing $P$ if V2 is adopted.** Because V2's cross-coupling breaks the $P^4$-column boomerang alignment at the round-function level, the expensive routing redesigns explored in Experiment 160 ($\mathbb{F}_{16}$ multiplication or store-time layout changes) become optional rather than mandatory. For 12 rounds, $P^{12} = P^4$ still needs the existing store-time compensation in unrolled Thumb-1 code.
3. **Implementation cost must be verified on RP2040 before locking the profile.** Relative to V0, V1 adds one XOR ($x \oplus \mathrm{rc}_{r,j}$) and one ADD ($k_{r,j}+x$) per lookup plus the per-row $k_{r,j}$ computation; V2 adds one further ADD ($+z$). Both can precompute $k_{r,j}$ in registers or immediate offsets (since $\varphi\cdot(65+4r+j)$ is an affine function of $r,j$), but the effect on Thumb-1 code size, register pressure, and RP2040 cycles/byte should be measured with the 155C/158 benchmark harness before finalizing `v0.2.0`.
4. **Follow-up checks.** Before merging V2 into `main`, run the Experiment 160 SAC ($512\times512$) and Integral ($2^{16}$) suites plus the 12-round Boomerang suite ($N=2\times10^9$) on the final V2 constant schedule, and confirm that the single borderline V1 bit at $r=6$ disappears under the V2 schedule.
