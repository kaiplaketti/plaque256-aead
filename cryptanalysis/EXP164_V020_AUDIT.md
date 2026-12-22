# PLAQUE-256 v0.2.0 full audit · Experiment 164

## 1. Scope

This audit covers the released v0.2.0 permutation on the `main` branch
(dual profile: `normal` = 8 rounds, `extra_safe` = 12 rounds) at commit
`c991cb8`. It re-tests the earlier reduced-round observations reported
for Experiment 159 and adds implementation-level checks (PractRand
output statistics, host dudect timing, Cortex-M0 RAM use).

The cryptographic results below report no distinguisher or output bias
above the stated thresholds for the tested families and sample sizes.
Host dudect found no reproducible timing leakage, but did not test the
delivered Cortex-M0 assembly. The single exception is
implementation-level: the large Cortex-M0 LTO packet image exceeds
the 168-byte stack budget by 8 bytes on `open_private` with GCC 15.2.1
(§7.2). Negative statistical results do not prove security; they bound
only the specific tests at their stated sample sizes.

## 2. Build and run

```sh
gcc -O3 -march=native -fopenmp cryptanalysis/koe164_v020_full_audit.c \
    src/plaque256_perm.c -lm -o /tmp/koe164
/tmp/koe164 selftest
/tmp/koe164 boomerang <rounds> <delta> 200000000 <chunk>   # 10 chunks/config
/tmp/koe164 diffusion <rounds> 1000000000 0
/tmp/koe164 sac <rounds> 100000
/tmp/koe164 integral <rounds> 16 4

gcc -O3 -march=native -Iinclude cryptanalysis/koe164_keystream.c \
    src/plaque256.c src/plaque256_perm.c -o /tmp/keystream164
/tmp/keystream164 aead   5368709120 | RNG_test stdin64 -multithreaded -tlmin 256MB -tlmax 4GB
/tmp/keystream164 aead12 5368709120 | RNG_test stdin64 -multithreaded -tlmin 256MB -tlmax 4GB

gcc -O3 -march=native -Iinclude cryptanalysis/koe164_dudect.c \
    src/plaque256.c src/plaque256_perm.c -lm -o /tmp/dudect164
/tmp/dudect164
```

The audit program's inverse permutation is verified by a round-trip
self-test (rounds 1–12, 2000 states each) before use.

## 3. Phase 1a: wordwise boomerang

60 chunks of `N = 2×10^8` pairs (total `N = 2×10^9` per configuration):
rounds 8 and 12 × input differences `0x80000000` (MSB), `0x00000001`
(LSB), `0xdeadbeef`. A full-state boomerang return (`full`) requires all
16 output words to return; per-word hits are counted against the random
expectation `N/2^32 = 0.4657` per word (99 % Poisson interval `[0, 3]`).

| Configuration | Chunks | Full returns | Total word hits | Max word | Expected/word | 99 % Poisson |
|---|---:|---:|---:|---:|---:|---|
| R8 MSB | 10/10 | 0 | 5 | w12: 2 | 0.4657 | [0, 3] |
| R8 LSB | 10/10 | 0 | 6 | w11: 2 | 0.4657 | [0, 3] |
| R8 deadbeef | 10/10 | 0 | 9 | w11: 2 | 0.4657 | [0, 3] |
| R12 MSB | 10/10 | 0 | 6 | w15: 2 | 0.4657 | [0, 3] |
| R12 LSB | 10/10 | 0 | 6 | w0: 2 | 0.4657 | [0, 3] |
| R12 deadbeef | 10/10 | 0 | 8 | w14: 2, w15: 2 | 0.4657 | [0, 3] |

No full-state return occurred in `1.2×10^10` pairs. Aggregate word hits
(40) match the random expectation across 96 word-configurations (44.7,
σ ≈ 6.7). Every per-word maximum (2) lies inside the 99 % Poisson
interval. There is no boomerang signal at 8 or 12 rounds in v0.2.0,
consistent with the Experiment 159 finding that the v0.1.0 round-6
signal attenuates to the noise floor by round 7.

## 4. Phase 1b: differential and parity diffusion

`N = 10^9` pairs per round count; a bit or parity bias is flagged when it
exceeds the `4.5σ` threshold `0.0000712`.

| Rounds | Max bit bias | Bits over 4.5σ | Max parity bias | Parities over 4.5σ |
|---:|---:|---:|---:|---:|
| 8 | 0.0000477 (bit 54) | 0 / 512 | 0.0000356 | 0 / 32 |
| 12 | 0.0000533 (bit 105) | 0 / 512 | 0.0000287 | 0 / 32 |

All 512 bit biases and all 32 parity biases remain below threshold at
both round counts.

## 5. Phase 1c: SAC and integral (cube) tests

Strict avalanche criterion over 100 000 base states (262 144
input-bit/output-bit entries). Under the null hypothesis the expected
number of entries beyond `|z| = 4.5` is ≈ 1.8, and the expected maximum
`|z|` is ≈ 5.0.

| Rounds | Mean flip probability | Max \|z\| | Entries over 4.5 |
|---:|---:|---:|---:|
| 8 | 0.500004 | 4.50 | 1 / 262144 |
| 12 | 0.500002 | 5.01 | 3 / 262144 |

Both rows match the null expectation; no SAC deviation is indicated.

Integral test, cube dimension `d = 16`, 4 cubes per round count. The
number of output bits with zero XOR sum is ≈ 256 / 512 under the null
hypothesis (σ ≈ 11):

| Rounds | Zero-sum bits per cube |
|---:|---|
| 8 | 241, 246, 262, 259 |
| 12 | 258, 263, 239, 250 |

All values lie within ≈ 1.5σ of 256. No integral distinguisher at
`d = 16` for either profile.

## 6. Phase 2: PractRand on AEAD output

PractRand 0.96 (`RNG_test stdin64`, core test set, standard folding) on
ciphertext produced by `plaque256_seal` with a fixed key, counter nonces,
empty AAD, and zero plaintext in 1024-byte packets. Each profile was
tested to 4 GiB (2^32 bytes).

| Profile | 256 MiB | 512 MiB | 1 GiB | 2 GiB | 4 GiB |
|---|---|---|---|---|---|
| normal (R8) | clean | clean | 1 mildly suspicious | clean | clean (256 tests) |
| extra_safe (R12) | clean | clean | clean | clean | clean (256 tests) |

The single R8 anomaly at 1 GiB (`[Low1/64]mod3n(5):(1,9-3)`,
`p = 1.0e-5`, "mildly suspicious") did not persist at 2 GiB or 4 GiB and
is consistent with a false alarm among ~200+ test results per length.
At the final 4 GiB length both profiles show no anomalies.

## 7. Phase 3: dudect timing and Cortex-M0 RAM

### 7.1 dudect

Welch's t-test, fixed vs. random secret class, `N = 10^6` operations per
class (5000 batches × 200), message sizes 64 and 1024 bytes, three
independent runs on the audit host. Tests: `seal` fixed-vs-random
key/plaintext, `open` valid fixed-vs-random, `open` invalid tag byte 0
vs. byte 15. The conventional dudect leakage threshold is `|t| > 4.5`.

No test cell exceeded `|t| = 4.5` reproducibly. Uncropped `|t|` stayed
below 2.6 in every cell of every run. Two cropped statistics spiked in
single runs (open-valid n=64: −4.19 in run 1, −2.22/−0.31 thereafter;
seal n=64: −7.76 in run 2, +0.52/+0.10 in runs 1/3) but in different
cells with sign flips, the signature of VM timing noise rather than
data-dependent leakage; run 3 showed `|t| ≤ 1.48` everywhere. Effect
sizes were ≤ ~5 cycles per operation on ~730–7300-cycle operations.
We conclude no measurable timing leakage at `N = 10^6` per class on
this host; a quieter bare-metal measurement would tighten the bound.

### 7.2 Unicorn RAM scan (Cortex-M0)

Stack high-water marks were measured under Unicorn by filling the stack
region with `0xA5`/`0x5A` patterns and recording the deepest written
byte across seal/open/open_work/open_private/open_take, both profiles,
message sizes 0–1024, alignments 0–3, valid and rejected opens
(including NULL-work, alias, and overlap-rejection paths). Static RAM
(`.data` + `.bss`) is 0 bytes in both variants; all state lives in the
caller-provided context and on the stack.

Reference build: xPack GNU Arm Embedded GCC 15.2.1, `make m0` /
`make m0-fast` with the Makefile's frame-tuning flags.

| Variant | Image | Text | Static RAM | Stack peaks (seal / open / open_work / open_private / open_take) | Max |
|---|---|---:|---:|---|---:|
| Compact | library.elf | 4016 | 0 | 128 / 144 / 144 / 152 / 160 | 160 |
| Compact | measured.elf (LTO packet) | 3928 | 0 | open_msg / open_work / open_private = 160 / 160 / 160 | 160 |
| Fast | library.elf | 6604 | 0 | 136 / 152 / 152 / 160 / 168 | 168 |
| Fast | measured.elf (LTO packet) | 6516 | 0 | open_msg / open_work / open_private = 168 / 168 / **176** | **176** |

Compact stays within the 168-byte stack budget on every path (max
160). Fast's library image exactly meets the budget (max 168), but
the Fast LTO packet image (`measured.elf`) reaches 176 bytes on
`open_private` at every tested size (8/64/1024), exceeding the budget
by 8 bytes with GCC 15.2.1; `tests/test_m0.py` therefore fails its
`<= 168` assertion for `build/m0-fast` while all functional KAT,
rejection, alias, and trace checks pass. The permutation objects
match the documented RAM figures (Compact `perm.o` 368 bytes, Fast
`perm.o` 2564 bytes). Whether the 176-byte frame also occurs with the
compiler version used for the Experiment 160 golden image could not
be verified in this audit (that image is not reproduced byte-for-byte
by GCC 15.2.1 even for Compact); the bound should be re-verified with
the deployment compiler, and Fast `open_private` in the packet image
is the path to watch.

Toolchain sensitivity is broader than one compiler version: the same
sources built with Clang 23.1.8 (`-Os`, `ld.lld`) exceed the budget in
both variants — Compact peaks at 208 bytes (seal 172,
open_work/open_take 208) and Fast at 200 bytes — because the
168-byte bound relies on GCC-specific frame tuning
(`-frename-registers`, `-fno-move-loop-invariants`,
`-fno-tree-loop-distribute-patterns`). Deployments that must hold the
168-byte bound should use the reference GCC build and re-verify the
watermark for their exact compiler version.

## 8. Host test suite

`make test` on the audited tree passes: Python and C KAT corpora for
both profiles (1089 records each), Wycheproof-style vectors, 504
length/alignment AEAD combinations, portable and sanitizer builds.
`benchmarks/check_tables.py` also passes: the Experiment 157/158
RP2040 tables in `README.md` and `SPEC.md` match both CSVs, all 96
placement records verify against the paper, and the Experiment
168/169 data contain 528 complete rows with 48 matched pairs and 16
crossover checks passing.

## 9. Conclusions

- No boomerang, differential/parity, SAC, or integral distinguisher was
  found at 8 or 12 rounds at the tested sample sizes. The earlier
  six-round boomerang observation was a single-word coincidence, not a
  full-state return; the reduced-round noise-floor scans are reported
  separately in `EXP164_REDUCED_ROUNDS.md` and `EXP164B_REDUCED_ROUNDS.md`.
- AEAD ciphertext passes PractRand's core battery to 4 GiB for both
  profiles.
- No reproducible dudect timing leakage at `N = 10^6` per class.
- Cortex-M0 RAM use stays within the 168-byte stack budget for
  Compact (max 160) and for the Fast library image (max 168) on
  GCC 15.2.1, but the Fast LTO packet image reaches 176 bytes on
  `open_private`; the bound is toolchain-sensitive (see §7.2). This
  is the audit's only bound violation and is a code-generation
  property, not a cryptographic weakness.

These are bounded negative results for the tested families, not a
security proof. They do not address algebraic, side-channel (power/EM),
fault, or misuse-resistance properties beyond the checks above.
