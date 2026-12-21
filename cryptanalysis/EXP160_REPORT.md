# Experiment 160 · Routing, Diffusion, and Extended Boomerang Analysis

Branch: `v0.2.0-dev` · Target: lock the round count and word routing for PLAQUE-256 `v0.2.0`.
Reproducible artifacts: `cryptanalysis/analyze_routing.py` and `cryptanalysis/koe160_routing_boomerang.c`.

> **Research status.** All measurements below are the author's own structural and statistical tests on the 512-bit `map119` permutation and its 12-round extension. They inform design choices and do not constitute an independent security certification.

## 1. Scope and Test Configuration

- **Permutation model:** the exact 8-round `map119` round function and routing from [SPEC.md](../SPEC.md). For rounds $r = 8,9,10,11$ (the 12-round test), the round constant $65 + 4r + j$ continues linearly and the eight de Bruijn words cycle as $C_{\mathrm{dB}}[r \bmod 8]$.
- **Hardware / compiler:** 16-thread OpenMP x86-64 host, GCC 13.3.0, flags `-O3 -march=native -fopenmp -lm`.
- **Reproduction:**
  ```sh
  python3 cryptanalysis/analyze_routing.py
  gcc -O3 -march=native -fopenmp cryptanalysis/koe160_routing_boomerang.c -lm -o cryptanalysis/koe160_routing_boomerang
  ./cryptanalysis/koe160_routing_boomerang 2000000000
  ```
  (`--fast` runs only the round-trip, SAC, and Integral sections; `--bench` measures pair throughput.)

## 2. Routing Structure and Truncated Differential Paths (`analyze_routing.py`)

We model the $4 \times 4$ state $X[j,h]$ ($j,h \in \{0,1,2,3\}$) as a 16-bit Boolean activity mask. Each Feistel-style row update $(a,b,c,d)$ propagates a single active word to 2–4 active words within the row in one round, and the linear routing step permutes the 16 active positions. We compared the current routing against three bijective alternatives:

| Routing | Definition | Cycle lengths | Order | $P^4$ preserves column? | Min active words/round ($r=1..4$) | Thumb-1 cost in unrolled pass |
|---|---|---|---:|---|---|---|
| **Current $P$** | $((j+h)\bmod 4,\ (h+1)\bmod 4)$ | `[8, 8]` | 8 | **Yes** | `2, 8, 15, 16` | 0 extra cycles (slot renaming) |
| Counter-shear | $((j-h)\bmod 4,\ (h-1)\bmod 4)$ | `[8, 8]` | 8 | **Yes** | `2, 5, 12, 16` | 0 extra cycles |
| Transpose-rot | $((h+1)\bmod 4,\ (j+h)\bmod 4)$ | `[1, 3, 6, 6]` | 6 | No (fixed point) | `2, 5, 11, 16` | 0 extra cycles |
| $\mathbb{F}_{16}$-mult | $x \mapsto (2 \otimes x) \oplus 1 \pmod{x^4+x+1}$ | `[1, 15]` | 15 | No | `2, 4, 8, 16` | 0 extra cycles (C99 4-round shift needs care) |

### Why $P^4$ Produces the 6-Round Boomerang Signal

For the current routing, $P^4(j,h) = ((j+2)\bmod 4,\, h)$ acts as a **column-preserving row swap**:
\[
w_0 \leftrightarrow w_8,\quad w_1 \leftrightarrow w_9,\quad w_2 \leftrightarrow w_{10},\quad w_3 \leftrightarrow w_{11}.
\]
After four rounds, the forward difference injected in row $j$ is realigned into row $(j+2)\bmod 4$ in the *same* column. In a $4+2$ (or $3+3$) boomerang switch, the middle MSB flip can therefore cancel into a small subset of words rather than diffusing uniformly. This matches Experiment 159's 6-round concentration in $w_{11}$ (31,261,685 hits) and $w_9$ (180,346 hits). From a single active word, the minimum active-word count grows as $2 \to 8 \to 15 \to 16$, reaching full 16-word diffusion by round 3–4.

### Design Implications for `v0.2.0`

1. **Do not adopt the counter-shear or transpose-rot routings:** they either retain the order-8 $P^4$ column symmetry or introduce a fixed point.
2. **$\mathbb{F}_{16}$-multiplication breaks the $P^4$ involution for free in unrolled Thumb-1**, but its sparser round-2 activity (`4` vs `8` words) can create higher-probability 2-round trails, and its 15-cycle period does not restore the physical word layout after 8 or 12 rounds. Keeping the C99 four-round grouping without extra shuffles favors an order-8/order-4 bijection, or explicit store-time compensation in the Thumb-1 core (as in 155C).
3. **Round count:** the 12-round ($4+4+4$) profile should retain an unambiguous routing layout. Because $P^{12} = P^4 \neq \mathrm{id}$ for the current $P$, a 12-round schedule must either accept the two-row logical shift or compensate the stores, just as the Thumb-1 backend already does for $P^4$.

## 3. Round-Trip, SAC, and Integral Results (`koe160_routing_boomerang.c`)

### 3.1 Round-Trip Recovery

Across **1,000,000** random 512-bit states distributed over $r \in \{1,4,6,8,10,12\}$, applying `perm_fwd` followed by `perm_inv` produced **0 mismatches (100.00% recovery)**.

### 3.2 SAC / Avalanche Test ($512 \times 512$ Bits)

Each of the 512 input bits was flipped across 64 random base states ($32,768$ pairs per output bit). The table reports the mean and maximum absolute bias $\max |p - 0.5|$, the number of output bits exceeding a $5\sigma$ threshold ($0.0138$), and the normalized $\chi^2$ statistic (ideal random expectation $\approx 1.0$).

| Rounds | Mean $\lvert p - 0.5 \rvert$ | Max $\lvert p - 0.5 \rvert$ | Bits over $5\sigma$ | $\chi^2 / 512$ |
|---:|---:|---:|---:|---:|
| 1 | 0.43242 | 0.49609 | 512 / 512 | 24,757.51 |
| 2 | 0.23312 | 0.43188 | 512 / 512 | 9,291.54 |
| 3 | 0.09299 | 0.27197 | 384 / 512 | 2,499.29 |
| 4 | 0.02162 | 0.09009 | 128 / 512 | 210.58 |
| 5 | 0.00223 | 0.00745 | 0 / 512 | 1.020 |
| 6 | 0.00211 | 0.00873 | 0 / 512 | 0.940 |
| 7 | 0.00227 | 0.00824 | 0 / 512 | 1.030 |
| 8 | 0.00219 | 0.00800 | 0 / 512 | 0.965 |

Bitwise avalanche is indistinguishable from random by **round 5** at this sample size ($N = 32{,}768$).

### 3.3 Integral / Square Balance Test ($2^{16}$ Inputs)

We tested two $2^{16}$-input sets over word $w_0$: (a) exhaustive variation of the low 16-bit half-word, and (b) a structured $2^{16}$-subset spanning the full 32-bit word ($w_0 = i \cdot \varphi \bmod 2^{32}$). The table counts how many of the 16 output words failed to XOR to zero across the set.

| Rounds | 16-bit half-word: unbalanced words | 32-bit word ($2^{16}$-subset): unbalanced words |
|---:|---:|---:|
| 1 | 3 / 16 | 4 / 16 |
| 2 | 12 / 16 | 13 / 16 |
| 3 | 15 / 16 | 16 / 16 |
| 4 | 16 / 16 | 16 / 16 |
| 5 | 16 / 16 | 16 / 16 |
| 6 | 16 / 16 | 16 / 16 |

No integral zero-sum imbalance survives beyond round 3; all 16 words are fully unbalanced from round 4 onward.

## 4. Extended Boomerang Test ($N = 2 \times 10^9$ Pairs per Configuration)

For each configuration we encrypted a random pair with XOR difference $\Delta$ in $w_0$ for $r$ rounds, applied the same difference $\Delta$ to $w_0$, and inverted $r$ rounds. We recorded:
- **$w_0$ return:** $(P_1[0] \oplus P_2[0]) = \Delta$ (single-word 32-bit condition, expectation $\lambda = N/2^{32} = 0.4657$).
- **$w_1..w_{15}$ zero-return:** all other 15 words return to identical values (15 independent 32-bit conditions, expectation $\lambda = 15 N / 2^{32} = 6.985$).

Under the random-permutation null hypothesis ($\lambda = 0.4657$), the exact two-sided 99% Garwood acceptance region is **0–2 hits** for $w_0$. For observed counts $k$, the exact 99% Garwood confidence intervals on the true mean are: $k=0 \to [0.00, 5.30]$, $k=1 \to [0.01, 7.43]$, $k=11 \to [4.32, 22.78]$, and $k=52 \to [35.30, 73.62]$.

| Input difference $\Delta$ | Rounds | $w_0$ return hits | Ratio to random ($\lambda=0.4657$) | 99% Garwood CI | $w_1..w_{15}$ all-zero* | Verdict |
|---|---:|---:|---:|---:|---:|---|
| MSB `0x80000000` | 6 | **52** | 111.7× | [35.30, 73.62] | 0 | Significant signal |
| MSB `0x80000000` | 7 | 0 | 0× | [0.00, 5.30] | 0 | Noise floor |
| MSB `0x80000000` | 8 | 0 | 0× | [0.00, 5.30] | 0 | Noise floor |
| MSB `0x80000000` | 10 | 0 | 0× | [0.00, 5.30] | 0 | Noise floor |
| MSB `0x80000000` | 12 | 0 | 0× | [0.00, 5.30] | 0 | Noise floor |
| LSB `0x00000001` | 6 | **11** | 23.6× | [4.32, 22.78] | 0 | Significant signal |
| LSB `0x00000001` | 7 | 0 | 0× | [0.00, 5.30] | 0 | Noise floor |
| LSB `0x00000001` | 8 | 1 | 2.1× | [0.01, 7.43] | 0 | Noise floor |
| LSB `0x00000001` | 10 | 1 | 2.1× | [0.01, 7.43] | 0 | Noise floor |
| LSB `0x00000001` | 12 | 1 | 2.1× | [0.01, 7.43] | 0 | Noise floor |
| Full-word `0xFFFFFFFF` | 6 | 1 | 2.1× | [0.01, 7.43] | 0 | Noise floor |
| Full-word `0xFFFFFFFF` | 7 | 0 | 0× | [0.00, 5.30] | 0 | Noise floor |
| Full-word `0xFFFFFFFF` | 8 | 0 | 0× | [0.00, 5.30] | 0 | Noise floor |
| Full-word `0xFFFFFFFF` | 10 | 0 | 0× | [0.00, 5.30] | 0 | Noise floor |
| Full-word `0xFFFFFFFF` | 12 | 1 | 2.1× | [0.01, 7.43] | 0 | Noise floor |

\* The `w1..15` counter in the C harness requires all 15 words to match *simultaneously* (probability $2^{-480}$), so 0 is expected regardless of diffusion strength. Single-word collisions among $w_1..w_{15}$ at $r=6$ were already quantified in Experiment 159 (62.9M hits per $10^9$ pairs). Total runtime for all 15 configurations was 1,429.3 s (~0.40 h).

Sections 1–3 were re-run with the corrected SAC denominator ($512 \times 64 = 32{,}768$ trials per output bit) and a varying upper half-word in the 32-bit integral subset; the Boomerang code path was unaffected by those reporting fixes.

## 5. Conclusions for `v0.2.0`

1. **Lock 12 rounds ($4+4+4$) for `v0.2.0`.** The 8-round baseline exhibits statistically significant 6-round Boomerang returns for both MSB (52 hits, 99% CI [35.3, 73.6]) and LSB (11 hits, 99% CI [4.3, 22.8]) input differences, leaving only 1–2 clean rounds of margin. Moving to 12 rounds doubles the post-distinguisher margin to 5–6 rounds while retaining the same round function and de Bruijn constants.
2. **Keep the current order-8 routing or an order-8/order-4 substitute; reject the counter-shear and transpose-rot variants.** The $\mathbb{F}_{16}$-multiplication routing ($15$-cycle) eliminates the $P^4$ column swap at zero unrolled Thumb-1 cost, but should only be adopted if a follow-up Boomerang run confirms that its sparser round-2 trail (`4` active words vs `8`) does not introduce a cheaper switch. If the current $P$ is retained for 12 rounds, the C99 and Thumb-1 store schedules must explicitly account for $P^{12} = P^4$ (two-row shift) at the end of the third pass.
3. **Document the constant schedule:** the 12-round tests cycled $C_{\mathrm{dB}}[r \bmod 8]$; if `v0.2.0` instead defines four fresh de Bruijn words for rounds 8–11, the SAC and Boomerang suite should be re-run on that exact table before release.
