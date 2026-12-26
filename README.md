# PLAQUE-256 v0.4.0

**PLAKETTI-256** · Experimental AEAD · MIT

v0.4.0 replaces two of the four row assignments of the round function
(candidate `V04_Y2`, see
[cryptanalysis/V04_CANDIDATE_EVAL.md](cryptanalysis/V04_CANDIDATE_EVAL.md))
and keeps everything else from v0.3.0: `normal` (8 rounds) and `extra_safe`
(12 rounds), the `g2_best` routing, one permutation call each for
initialization and finalization, and a **32-byte tag**. The C99 library,
Python model and the Cortex-M0, Cortex-M4 and RV32 back ends share
**2,178 known-answer vectors**. Both endpoints must choose the same profile.
**v0.4.0 packets are incompatible with v0.3.0, v0.2.0 and v0.1.x.** The C
API, ABI and the 48-byte context are unchanged from v0.3.0.

[Paper: ePrint 2026/3621](https://eprint.iacr.org/2026/3621) · [Pico measurements](#rp2040-results) · [Release notes](CHANGELOG.md) · [v0.4.0 row selection](cryptanalysis/V04_CANDIDATE_EVAL.md) · [v0.3.0 cryptanalysis summary](CRYPTANALYSIS.md#8-v030-routing-final-and-initialization-experiments) · [v0.2.0 paper](paper/plaque256_v0.2.0.pdf) · [Cortex-M0 estimates (v0.2.0)](#cortex-m0-estimates) · [Archived v0.1.0 paper](paper/plaque256_v0.1.0.pdf)

> **Research software for public test data.** The project has no established
> security level. The number 256 identifies the key length. Use a reviewed,
> standardized AEAD for real secrets.

[Specification](SPEC.md) · [C API](include/plaque256.h) · [Cryptanalysis](CRYPTANALYSIS.md) · [Python model](ref/plaque256_ref.py) · [Pico example](examples/pico/main.c) · [ESP32-C3 MQTT example](examples/esp32c3_mqtt/README.md) · [License](LICENSE)

| Key | Nonce | Detached tag | State | Rate / capacity | Permutation |
|---:|---:|---:|---:|---:|---|
| 256 bits | 96 bits | 256 bits | 512 bits | 256 / 256 bits | V2 countdown, 8 or 12 rounds, `g2_best` routing |

Locked v0.4.0 parameters ([SPEC.md](SPEC.md)):

- Row update, `rc = 65 + 4r + j`, `k = T[r mod 8] + phi * rc`,
  `i(x) = ((x XOR rc) * phi) >> 27`:
  `a += ROR32(k + d + c, ((d + c + rc) * phi) >> 27)`,
  `b += ROR32(k + a + d, i(a))`, `c += REV32(b) + a`,
  `d ^= ROR32(k + c + a, i(c))`.

- Routing `new[i] = old[ORDER[i]]` after every round, with
  `ORDER = (7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9)`. These are two
  8-cycles, so four rounds exchange the two halves of the state.
- Domain literals `PLQ4-n08` (normal, 8 rounds) and `PLQ4-x12`
  (extra_safe, 12 rounds).
- Initialization: seed, pre-mix and a single `step(0x71)`. Finalization:
  a single `step(0x76)` (option A, 1 × R + 1 × R). The tag is
  `S[32:64] XOR K[0:32]`.
- A seal or open pass calls the permutation `3 + floor(a/32) + floor(n/32)`
  times for `a` bytes of AAD and `n` bytes of message.
- `T`, `phi`, the pre-mix, zero words, padding and routing are unchanged
  from v0.3.0; v0.3.0 used `a ^= d ^ rc` and `c ^= b`.
- The 256-bit capacity gives the generic duplex bound of about 2^128
  permutation calls for an ideal permutation, with a 256-bit key. This is
  a generic size, not a security level for PLAQUE-256.

The duplex construction uses a Feistel-style ADD/XOR row update with data-selected
rotations of cross-coupled sums derived from eight de Bruijn words. The [specification](SPEC.md) defines every
constant, the routing between rounds, byte order, padding and tag computation.

## Build and test

On Linux or WSL with GNU Make, GCC, ASan/UBSan and Python 3.9 or later, the
host suite needs no third-party Python packages.

```sh
make                 # build/libplaque256.a
make test            # Python, C99, explicit byte order and ASan/UBSan
                     # both normal (8) and extra_safe (12) v0.4.0 corpora
```

The Cortex-M0 target also needs Arm GNU Toolchain and two Python packages.
From a clean checkout, run

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r tests/requirements.txt
make m0
```

`make m0` builds Compact in `build/m0`. Run `make m0-fast` for Fast in
`build/m0-fast`. Both archives support both packet profiles.

### Known-answer tests

| Corpus | Cases | Coverage |
|---|---:|---|
| [normal](vectors/LWC_AEAD_KAT_256_96_v030_normal.txt) | 1,089 | Every message and AAD length pair from 0 to 32 bytes |
| [extra_safe](vectors/LWC_AEAD_KAT_256_96_v030_extra_safe.txt) | 1,089 | Same lengths with the twelve-round profile |
| [Additional JSON cases](vectors/wycheproof_plaque256_v030.json) | 20 | Valid and invalid packets |
| [C API tests](tests/test_aead.c) | 504 combinations | Lengths, alignments, in-place operation, wiping, error handling and quotas |

`python3 -B vectors/check.py` verifies the Python model. The LWC-style
records store ciphertext followed by the 32-byte tag in `CT`. Test inputs
are public and deliberately reused. The v0.2.0 corpora (`vectors/*_v020_*`)
remain for the archived v0.2.0 release and paper.

## Using the library

`plaque256_init(&ctx, key, already_used)` selects `normal` by default.
For `extra_safe`, use `plaque256_init_extra_safe` at both ends. To select
explicitly, call `plaque256_init_ex(&ctx, key, already_used, rounds)` with
8 or 12. The counter tracks AAD and message **bytes**. The profile is
external to the packet and independent of Compact or Fast code generation.

Include [plaque256.h](include/plaque256.h) and link the appropriate archive.
The following example uses public test inputs for a single packet.

```c
#include <stdint.h>
#include <string.h>
#include "plaque256.h"

int main(void) {
    const uint8_t key[32] = {0}, nonce[12] = {0};
    const uint8_t msg[] = {1, 2, 3}, ad[] = {0x42};
    uint8_t ct[sizeof msg], pt[sizeof msg], tag[PLAQUE256_TAG_BYTES]; /* 32 */
    plaque256_ctx tx, rx;
    if (plaque256_init(&tx, key, 0) != 0) return 1;
    int rc = plaque256_seal(&tx, nonce, ad, sizeof ad, msg, sizeof msg, ct, tag);
    plaque256_forget(&tx);
    if (rc != 0 || plaque256_init(&rx, key, 0) != 0) return 1;
    rc = plaque256_open(&rx, nonce, ad, sizeof ad, ct, sizeof ct, pt, tag);
    plaque256_forget(&rx);
    return rc != 0 || memcmp(msg, pt, sizeof msg) != 0;
}
```

Use a unique nonce for every encryption under the same key. The caller manages
nonces and usage counts. Keep inputs stable throughout a call, including the
second pass. Seal and open accept exact in-place or disjoint input and output.
Partial overlap returns `-2` before any output is written. Private open also
rejects destinations overlapping the context, nonce, AAD or tag. The pointer
API `open_take` returns NULL for invalid storage.
Check the return value before reading output.

| Opening function | Extra working storage | When to use it |
|---|---:|---|
| `plaque256_open` | 0 | Default. Verifies first, then writes plaintext. |
| `plaque256_open_work` | n bytes | A private scratch buffer is available. Copies to the destination after verification. |
| `plaque256_open_private` | 0 | The destination stays exclusively private. In-place calls fall back to ordinary open. |
| `plaque256_open_take` | n bytes retained on success | The caller takes the verified work buffer directly. Returns NULL on failure. |

**Buffer ownership matters.** Private, work and take can write tentative plaintext
before verification. Exclude all other readers, including DMA, interrupts and
other cores, from that storage until success. On authentication failure the
library clears the destination, including in-place ciphertext. See
[API behavior](SPEC.md#4-api-behavior) for the full contract.

The header supplies `j7_*` source aliases and a `j7.h` forwarding header.
Define `PLAQUE256_NO_J7` to disable those aliases. Recompile existing callers.
Private output always requires an explicit function call.

## Cortex-M0 estimates

These archived v0.2.0 figures have not been regenerated for v0.3.0 or
v0.4.0; see the [v0.4.0 board measurements](#physical-pico-measurements--v040) instead.
They use Unicorn instruction traces and a zero-wait-state
cost model with one-cycle multiplication. Unicorn does not measure hardware
cycles. The calls use aligned buffers and 16 bytes of AAD, excluding key
setup. Throughput uses the 1,024-byte seal estimate at 125 MHz.

| Build | Profile | Permutation cycles | Seal 8 B | Seal 64 B | Seal 1,024 B | MB/s | MiB/s |
|---|---|---:|---:|---:|---:|---:|---:|
| Fast | normal | 1,022 | 5,924 | 8,132 | 41,972 | 3.05 | 2.91 |
| Fast | extra_safe | 1,588 | 8,753 | 12,093 | 62,913 | 2.03 | 1.94 |
| Compact | normal | 1,730 | 10,003 | 13,505 | 69,515 | 1.84 | 1.76 |
| Compact | extra_safe | 2,586 | 14,283 | 19,497 | 101,187 | 1.26 | 1.21 |

| Dual-profile build | Library Flash | Permutation object | Maximum observed library stack |
|---|---:|---:|---:|
| [Compact](benchmarks/v020_m0.csv) | 4,004 B | 368 B | 160 B |
| [Fast](benchmarks/v020_m0_fast.csv) | 6,580 B | 2,564 B | 168 B |

Reproduce the CSVs with `.venv/bin/python -B tests/measure_m0.py build/m0`
and the same command with `build/m0-fast`. The files include the 32-cycle
multiplier model. Stack figures exclude caller buffers and interrupt frames.
See the [implementation notes](ROADMAP_v0.2.0.md) for toolchains and tests.

## RP2040 results

### Physical Pico measurements · v0.4.0

The [96 hardware records](benchmarks/rp2040_v040.csv) were taken on the
original Raspberry Pi Pico at 125 MHz with the v0.3.0 harness: 16 B AAD, a
32 B tag, 64 calls per series, two SysTick cycles subtracted per call and
key setup excluded. Each of the four firmware images (Compact and Fast,
normal and extra_safe, Arm GCC 13.2.1) ran 17 or 18 complete runs, each
with all six VERIFY lines, goals PASS and RESULT PASS. The warm minima were
identical in every run. The CSV holds the first complete run of each image
(`python3 -B benchmarks/pico_csv.py LOGDIR benchmarks/rp2040_v040.csv`,
logs from `cryptanalysis/v04_m0/pico_measure.sh`).

With a warm cache **Fast is faster on every path and length**. With the
normal profile and a private destination, Fast took 5,170 cycles at 8 B
versus 6,347 for Compact. **With cold XIP Compact is faster on every path
and length**, for both profiles. At 8 B private normal, cold XIP took
24,390 cycles for Compact and 46,950 for Fast. Cold means a cache
invalidation before the call; it does not include boot or wake-up time.

| Build | Packet image | Peak stack | 1,024 B private normal | 1,024 B private extra_safe |
|---|---:|---:|---:|---:|
| Compact | 3,884 B | 168 B | 2.09 MB/s | 1.44 MB/s |
| Fast | 6,404 B | 168 B | 2.44 MB/s | 1.64 MB/s |

Warm XIP minima for `open_private`, v0.3.0 → v0.4.0 (cycles). The packet
format, tag and number of permutation calls are the same; the difference
is the v0.4.0 row update and its assembly.

| Build | Profile | 8 B | 64 B | 1,024 B |
|---|---|---:|---:|---:|
| Fast | normal | 4,069 → 5,170 (+27.1 %) | 6,247 → 8,082 (+29.4 %) | 39,607 → 52,452 (+32.4 %) |
| Fast | extra_safe | 5,745 → 7,365 (+28.2 %) | 9,041 → 11,741 (+29.9 %) | 59,171 → 78,071 (+31.9 %) |
| Compact | normal | 5,594 → 6,347 (+13.5 %) | 8,278 → 9,533 (+15.2 %) | 52,498 → 61,283 (+16.7 %) |
| Compact | extra_safe | 7,586 → 8,699 (+14.7 %) | 11,598 → 13,453 (+16.0 %) | 75,738 → 88,723 (+17.1 %) |

Packet image limits are 4,150 B for Compact and 6,700 B for Fast (v0.3.0:
4,095 and 6,580); the peak stack budget is 168 B.

<details>
<summary>All v0.4.0 opening times and RAM costs by build, profile and packet length</summary>

The columns are the same as in the v0.2.0 table below. The 32 B tag is
part of the caller's buffers and is not included in the RAM columns.

<!-- BEGIN RP2040 V040 -->
| Build | Profile | B | Path | Cold min | Cold avg | Common cycles | MB/s | Stack | Work | XIP RAM | SRAM RAM |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Compact | normal | 0 | open | 20,456 | 20,645 | 5,846 | 0.00 | 160 | 0 | 208 | 4,092 |
| Compact | normal | 0 | work | 21,102 | 21,102 | 5,878 | 0.00 | 168 | 0 | 216 | 4,100 |
| Compact | normal | 0 | private | 21,734 | 21,734 | 5,902 | 0.00 | 168 | 0 | 216 | 4,100 |
| Compact | normal | 8 | open | 26,824 | 26,824 | 9,845 | 0.10 | 160 | 0 | 208 | 4,092 |
| Compact | normal | 8 | work | 25,352 | 25,352 | 6,459 | 0.15 | 168 | 8 | 224 | 4,108 |
| Compact | normal | 8 | private | 24,390 | 24,390 | 6,347 | 0.16 | 168 | 0 | 216 | 4,100 |
| Compact | normal | 64 | open | 34,412 | 34,412 | 16,425 | 0.49 | 160 | 0 | 208 | 4,092 |
| Compact | normal | 64 | work | 29,828 | 29,828 | 9,975 | 0.80 | 168 | 64 | 280 | 4,164 |
| Compact | normal | 64 | private | 28,432 | 28,432 | 9,533 | 0.84 | 168 | 0 | 216 | 4,100 |
| Compact | normal | 1,024 | open | 137,462 | 137,462 | 119,475 | 1.07 | 160 | 0 | 208 | 4,092 |
| Compact | normal | 1,024 | work | 86,138 | 86,138 | 66,285 | 1.93 | 168 | 1,024 | 1,240 | 5,124 |
| Compact | normal | 1,024 | private | 80,182 | 80,182 | 61,283 | 2.09 | 168 | 0 | 216 | 4,100 |
| Compact | extra_safe | 0 | open | 23,008 | 23,264 | 8,198 | 0.00 | 160 | 0 | 208 | 4,092 |
| Compact | extra_safe | 0 | work | 23,654 | 23,654 | 8,230 | 0.00 | 168 | 0 | 216 | 4,100 |
| Compact | extra_safe | 0 | private | 24,286 | 24,286 | 8,254 | 0.00 | 168 | 0 | 216 | 4,100 |
| Compact | extra_safe | 8 | open | 30,944 | 30,944 | 13,765 | 0.07 | 160 | 0 | 208 | 4,092 |
| Compact | extra_safe | 8 | work | 27,904 | 27,904 | 8,811 | 0.11 | 168 | 8 | 224 | 4,108 |
| Compact | extra_safe | 8 | private | 26,942 | 26,942 | 8,699 | 0.11 | 168 | 0 | 216 | 4,100 |
| Compact | extra_safe | 64 | open | 41,668 | 41,668 | 23,481 | 0.34 | 160 | 0 | 208 | 4,092 |
| Compact | extra_safe | 64 | work | 33,948 | 33,948 | 13,895 | 0.58 | 168 | 64 | 280 | 4,164 |
| Compact | extra_safe | 64 | private | 32,552 | 32,552 | 13,453 | 0.59 | 168 | 0 | 216 | 4,100 |
| Compact | extra_safe | 1,024 | open | 191,758 | 191,758 | 173,571 | 0.74 | 160 | 0 | 208 | 4,092 |
| Compact | extra_safe | 1,024 | work | 113,778 | 113,778 | 93,725 | 1.37 | 168 | 1,024 | 1,240 | 5,124 |
| Compact | extra_safe | 1,024 | private | 107,822 | 107,822 | 88,723 | 1.44 | 168 | 0 | 216 | 4,100 |
| Fast | normal | 0 | open | 42,894 | 43,084 | 4,851 | 0.00 | 160 | 0 | 208 | 6,612 |
| Fast | normal | 0 | work | 43,534 | 43,534 | 4,885 | 0.00 | 168 | 0 | 216 | 6,620 |
| Fast | normal | 0 | private | 44,745 | 44,745 | 4,930 | 0.00 | 168 | 0 | 216 | 6,620 |
| Fast | normal | 8 | open | 48,717 | 48,717 | 8,112 | 0.12 | 160 | 0 | 208 | 6,612 |
| Fast | normal | 8 | work | 48,428 | 48,428 | 5,294 | 0.19 | 168 | 8 | 224 | 6,628 |
| Fast | normal | 8 | private | 46,950 | 46,950 | 5,170 | 0.19 | 168 | 0 | 216 | 6,620 |
| Fast | normal | 64 | open | 55,886 | 55,886 | 13,856 | 0.58 | 160 | 0 | 208 | 6,612 |
| Fast | normal | 64 | work | 52,784 | 52,784 | 8,285 | 0.97 | 168 | 64 | 280 | 6,684 |
| Fast | normal | 64 | private | 51,126 | 51,126 | 8,082 | 0.99 | 168 | 0 | 216 | 6,620 |
| Fast | normal | 1,024 | open | 144,236 | 144,236 | 102,206 | 1.25 | 160 | 0 | 208 | 6,612 |
| Fast | normal | 1,024 | work | 98,594 | 98,594 | 54,095 | 2.37 | 168 | 1,024 | 1,240 | 7,644 |
| Fast | normal | 1,024 | private | 95,495 | 95,495 | 52,452 | 2.44 | 168 | 0 | 216 | 6,620 |
| Fast | extra_safe | 0 | open | 46,144 | 46,404 | 7,046 | 0.00 | 160 | 0 | 208 | 6,612 |
| Fast | extra_safe | 0 | work | 46,784 | 46,784 | 7,080 | 0.00 | 168 | 0 | 216 | 6,620 |
| Fast | extra_safe | 0 | private | 47,995 | 47,995 | 7,125 | 0.00 | 168 | 0 | 216 | 6,620 |
| Fast | extra_safe | 8 | open | 53,429 | 53,429 | 11,770 | 0.08 | 160 | 0 | 208 | 6,612 |
| Fast | extra_safe | 8 | work | 51,678 | 51,678 | 7,489 | 0.13 | 168 | 8 | 224 | 6,628 |
| Fast | extra_safe | 8 | private | 50,200 | 50,200 | 7,365 | 0.14 | 168 | 0 | 216 | 6,620 |
| Fast | extra_safe | 64 | open | 63,526 | 63,526 | 20,442 | 0.39 | 160 | 0 | 208 | 6,612 |
| Fast | extra_safe | 64 | work | 57,498 | 57,498 | 11,944 | 0.67 | 168 | 64 | 280 | 6,684 |
| Fast | extra_safe | 64 | private | 55,840 | 55,840 | 11,741 | 0.68 | 168 | 0 | 216 | 6,620 |
| Fast | extra_safe | 1,024 | open | 195,796 | 195,796 | 152,712 | 0.84 | 160 | 0 | 208 | 6,612 |
| Fast | extra_safe | 1,024 | work | 125,268 | 125,268 | 79,714 | 1.61 | 168 | 1,024 | 1,240 | 7,644 |
| Fast | extra_safe | 1,024 | private | 122,169 | 122,169 | 78,071 | 1.64 | 168 | 0 | 216 | 6,620 |
<!-- END RP2040 V040 -->

</details>

### Physical Pico measurements · v0.3.0

The [96 hardware records](benchmarks/rp2040_v030.csv) were taken on the
original Raspberry Pi Pico at 125 MHz with the same harness as v0.2.0:
16 B AAD, a 32 B tag, 64 calls per series, two SysTick cycles subtracted per
call and key setup excluded. Each build reported all six VERIFY lines,
goals PASS and RESULT PASS. The CSV holds the first complete run of each of
the four firmware images (Compact and Fast, normal and extra_safe).

With a warm cache **Fast is faster on every path and length**. With the
normal profile and a private destination, Fast took 4,069 cycles at 8 B
versus 5,594 for Compact. **With cold XIP Compact is faster** on every path
and length except ordinary `open` at 1,024 B, for both profiles. At 8 B
private normal, cold XIP took 22,630 cycles for Compact and 37,200 for Fast.
Cold means a cache invalidation before the call; it does not include boot or
wake-up time.

| Build | Packet image | Peak stack | 1,024 B private normal | 1,024 B private extra_safe |
|---|---:|---:|---:|---:|
| Compact | 3,804 B | 164 B | 2.44 MB/s | 1.69 MB/s |
| Fast | 6,340 B | 168 B | 3.23 MB/s | 2.16 MB/s |

Warm XIP minima for `open_private`, v0.2.0 → v0.3.0 (cycles). The v0.2.0
column uses a 16 B tag and two permutation calls each for initialization
and finalization.

| Build | Profile | 8 B | 64 B | 1,024 B |
|---|---|---:|---:|---:|
| Fast | normal | 6,119 → 4,069 (-33.5 %) | 8,329 → 6,247 (-25.0 %) | 42,169 → 39,607 (-6.1 %) |
| Fast | extra_safe | 8,943 → 5,745 (-35.8 %) | 12,283 → 9,041 (-26.4 %) | 63,073 → 59,171 (-6.2 %) |
| Compact | normal | 10,112 → 5,594 (-44.7 %) | 13,526 → 8,278 (-38.8 %) | 68,696 → 52,498 (-23.6 %) |
| Compact | extra_safe | 14,352 → 7,586 (-47.1 %) | 19,462 → 11,598 (-40.4 %) | 100,072 → 75,738 (-24.3 %) |

Packet image limits are 4,095 B for Compact and 6,580 B for Fast; the peak
stack budget is 168 B. The Cortex-M0 permutation (`map119`, zero input,
Unicorn instruction count) takes 1,015 instructions at R = 8 in Compact
(1,169 in v0.2.0) and 805 in Fast (819 in v0.2.0). Unicorn does not
measure cycles.

<details>
<summary>All v0.3.0 opening times and RAM costs by build, profile and packet length</summary>

The columns are the same as in the v0.2.0 table below. The 32 B tag is
part of the caller's buffers and is not included in the RAM columns.

<!-- BEGIN RP2040 V030 -->
| Build | Profile | B | Path | Cold min | Cold avg | Common cycles | MB/s | Stack | Work | XIP RAM | SRAM RAM |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Compact | normal | 0 | open | 18,698 | 18,698 | 5,093 | 0.00 | 156 | 0 | 204 | 4,008 |
| Compact | normal | 0 | work | 19,342 | 19,342 | 5,125 | 0.00 | 164 | 0 | 212 | 4,016 |
| Compact | normal | 0 | private | 19,974 | 19,974 | 5,149 | 0.00 | 164 | 0 | 212 | 4,016 |
| Compact | normal | 8 | open | 24,564 | 24,564 | 8,590 | 0.12 | 156 | 0 | 204 | 4,008 |
| Compact | normal | 8 | work | 23,592 | 23,592 | 5,706 | 0.18 | 164 | 8 | 220 | 4,024 |
| Compact | normal | 8 | private | 22,630 | 22,630 | 5,594 | 0.18 | 164 | 0 | 212 | 4,016 |
| Compact | normal | 64 | open | 31,148 | 31,148 | 14,166 | 0.56 | 156 | 0 | 204 | 4,008 |
| Compact | normal | 64 | work | 27,566 | 27,566 | 8,720 | 0.92 | 164 | 64 | 276 | 4,080 |
| Compact | normal | 64 | private | 26,170 | 26,170 | 8,278 | 0.97 | 164 | 0 | 212 | 4,016 |
| Compact | normal | 1,024 | open | 119,138 | 119,138 | 102,156 | 1.25 | 156 | 0 | 204 | 4,008 |
| Compact | normal | 1,024 | work | 76,346 | 76,346 | 57,500 | 2.23 | 164 | 1,024 | 1,236 | 5,040 |
| Compact | normal | 1,024 | private | 70,390 | 70,390 | 52,498 | 2.44 | 164 | 0 | 212 | 4,016 |
| Compact | extra_safe | 0 | open | 20,890 | 21,143 | 7,085 | 0.00 | 156 | 0 | 204 | 4,008 |
| Compact | extra_safe | 0 | work | 21,534 | 21,534 | 7,117 | 0.00 | 164 | 0 | 212 | 4,016 |
| Compact | extra_safe | 0 | private | 22,166 | 22,166 | 7,141 | 0.00 | 164 | 0 | 212 | 4,016 |
| Compact | extra_safe | 8 | open | 28,084 | 28,084 | 11,910 | 0.08 | 156 | 0 | 204 | 4,008 |
| Compact | extra_safe | 8 | work | 25,784 | 25,784 | 7,698 | 0.13 | 164 | 8 | 220 | 4,024 |
| Compact | extra_safe | 8 | private | 24,822 | 24,822 | 7,586 | 0.13 | 164 | 0 | 212 | 4,016 |
| Compact | extra_safe | 64 | open | 37,324 | 37,324 | 20,142 | 0.40 | 156 | 0 | 204 | 4,008 |
| Compact | extra_safe | 64 | work | 31,086 | 31,086 | 12,040 | 0.66 | 164 | 64 | 276 | 4,080 |
| Compact | extra_safe | 64 | private | 29,690 | 29,690 | 11,598 | 0.69 | 164 | 0 | 212 | 4,016 |
| Compact | extra_safe | 1,024 | open | 165,154 | 165,154 | 147,972 | 0.87 | 156 | 0 | 204 | 4,008 |
| Compact | extra_safe | 1,024 | work | 99,786 | 99,786 | 80,740 | 1.59 | 164 | 1,024 | 1,236 | 5,040 |
| Compact | extra_safe | 1,024 | private | 93,830 | 93,830 | 75,738 | 1.69 | 164 | 0 | 212 | 4,016 |
| Fast | normal | 0 | open | 33,148 | 33,401 | 3,750 | 0.00 | 160 | 0 | 208 | 6,548 |
| Fast | normal | 0 | work | 33,788 | 33,788 | 3,784 | 0.00 | 168 | 0 | 216 | 6,556 |
| Fast | normal | 0 | private | 34,995 | 34,995 | 3,829 | 0.00 | 168 | 0 | 216 | 6,556 |
| Fast | normal | 8 | open | 38,238 | 38,238 | 6,278 | 0.16 | 160 | 0 | 208 | 6,548 |
| Fast | normal | 8 | work | 38,470 | 38,470 | 4,185 | 0.24 | 168 | 8 | 224 | 6,564 |
| Fast | normal | 8 | private | 37,200 | 37,200 | 4,069 | 0.25 | 168 | 0 | 216 | 6,556 |
| Fast | normal | 64 | open | 43,894 | 43,894 | 10,562 | 0.76 | 160 | 0 | 208 | 6,548 |
| Fast | normal | 64 | work | 41,990 | 41,990 | 6,442 | 1.24 | 168 | 64 | 280 | 6,620 |
| Fast | normal | 64 | private | 40,592 | 40,592 | 6,247 | 1.28 | 168 | 0 | 216 | 6,556 |
| Fast | normal | 1,024 | open | 110,344 | 110,344 | 77,012 | 1.66 | 160 | 0 | 208 | 6,548 |
| Fast | normal | 1,024 | work | 76,790 | 76,790 | 41,242 | 3.10 | 168 | 1,024 | 1,240 | 7,580 |
| Fast | normal | 1,024 | private | 73,952 | 73,952 | 39,607 | 3.23 | 168 | 0 | 216 | 6,556 |
| Fast | extra_safe | 0 | open | 45,845 | 46,041 | 5,426 | 0.00 | 160 | 0 | 208 | 6,548 |
| Fast | extra_safe | 0 | work | 46,484 | 46,484 | 5,460 | 0.00 | 168 | 0 | 216 | 6,556 |
| Fast | extra_safe | 0 | private | 47,695 | 47,695 | 5,505 | 0.00 | 168 | 0 | 216 | 6,556 |
| Fast | extra_safe | 8 | open | 52,054 | 52,054 | 9,071 | 0.11 | 160 | 0 | 208 | 6,548 |
| Fast | extra_safe | 8 | work | 51,166 | 51,166 | 5,861 | 0.17 | 168 | 8 | 224 | 6,564 |
| Fast | extra_safe | 8 | private | 49,899 | 49,899 | 5,745 | 0.17 | 168 | 0 | 216 | 6,556 |
| Fast | extra_safe | 64 | open | 59,946 | 59,946 | 15,591 | 0.51 | 160 | 0 | 208 | 6,548 |
| Fast | extra_safe | 64 | work | 55,804 | 55,804 | 9,236 | 0.87 | 168 | 64 | 280 | 6,620 |
| Fast | extra_safe | 64 | private | 54,409 | 54,409 | 9,041 | 0.88 | 168 | 0 | 216 | 6,556 |
| Fast | extra_safe | 1,024 | open | 159,936 | 159,936 | 115,581 | 1.11 | 160 | 0 | 208 | 6,548 |
| Fast | extra_safe | 1,024 | work | 107,374 | 107,374 | 60,806 | 2.11 | 168 | 1,024 | 1,240 | 7,580 |
| Fast | extra_safe | 1,024 | private | 104,540 | 104,540 | 59,171 | 2.16 | 168 | 0 | 216 | 6,556 |
<!-- END RP2040 V030 -->

</details>

### Physical Pico measurements · v0.2.0

On the original Raspberry Pi Pico, **Compact wins for cold XIP at 8 B**.
With the normal profile and a private destination, Compact took 27,888
cycles versus 40,128 for Fast. With a warm cache, Fast took 6,119 cycles
versus 10,112 for Compact. At 1,024 B Fast wins even with cold XIP on
all three paths and both profiles. Cold means a cache invalidation before
the call. It does not include boot or wake-up time.

#### First Fast win, cold XIP

[Experiment 169](benchmarks/rp2040_169.csv) sampled 0 to 1,024 B in
32 B steps. These are the first measured wins for Fast. The board
reported no later reversal. Warm Fast won from 0 B onward.

| Operation | 8 rounds | 12 rounds |
|---|---:|---:|
| `seal` | 544 B | 704 B |
| `open` | 256 B | 320 B |
| `open_work` | 512 B | 672 B |
| `open_private` | 608 B | 736 B |

The [repeat run](benchmarks/rp2040_169.txt) contains all **528 measurements**
from a single Pico run. All 16 crossover checks passed. Fast 8
`open_work` at 800 B took 71,948 cycles with cold XIP and 35,572 with
warm XIP. The 527 complete pairs of cold and warm minima in the earlier
capture matched the repeat run.

[Experiment 168](benchmarks/rp2040_168.csv) compares seven software
builds. At 1,024 B with warm XIP, Fast 8 used 41,701 cycles for sealing
and 81,082 for ordinary opening. The corresponding AES-256-GCM figures
were 578,423 and 578,683. Fast 8 took 42,169 cycles with `open_private`,
which requires exclusive destination access until verification completes.
See sections 6.2 and 6.3 of the [paper](paper/plaque256_v0.2.0.pdf#page=7)
for setup costs and comparison limits.

#### Code placement and opening methods

The [96 hardware records](benchmarks/rp2040_v020.csv) cover opening at
125 MHz with 16 B AAD, 16 B tags and 64 calls per series. The board
subtracted two SysTick cycles per call. Key setup is excluded.
`open` verifies before output, `work` stages plaintext in a separate
private buffer and `private` requires exclusive access to the destination.
The 48-byte context is included in both RAM columns. RAM totals add the
observed stack and workspace, plus packet code for SRAM execution.
They exclude the input, output, test harness and interrupts.

| Build | Packet image | Peak stack | 1,024 B private normal | 1,024 B private extra_safe |
|---|---:|---:|---:|---:|
| Compact | 3,932 B | 160 B | 1.86 MB/s | 1.28 MB/s |
| Fast | 6,524 B | 168 B | 3.04 MB/s | 2.03 MB/s |

**Compiler sensitivity.** The 168 B maximum applies to the Arm GCC 13.2.1
Pico builds above. [Experiment 164, §7.2](benchmarks/EXP164_STACK.md)
reports 168 B for the Fast library and **176 B for Fast packet
`open_private`** with GCC 15.2.1 under Unicorn. The latter exceeded
the stack budget by 8 B. Clang 23.1.8 peaks were 208 B for Compact
and 200 B for Fast. Recheck the exact deployment image after changing
the toolchain, flags or entry point.

Run `python3 benchmarks/check_tables.py` to validate the published tables.
Regenerate the four vector figures with `python3 benchmarks/plot_pico.py`
(NumPy and Matplotlib) and build the PDF with
`tectonic paper/plaque256_v0.2.0.tex`.

<details>
<summary>All opening times and RAM costs by build, profile and packet length</summary>

Cold minimum and integer average are XIP cycles. The common column is the
warm XIP minimum and average and both SRAM series' minima and averages.
Each matches exactly in the recorded integer values. MB/s uses decimal
megabytes and the warm minimum. Memory and packet lengths are in bytes.

<!-- BEGIN RP2040 V020 -->
| Build | Profile | B | Path | Cold min | Cold avg | Common cycles | MB/s | Stack | Work | XIP RAM | SRAM RAM |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Compact | normal | 0 | open | 24,016 | 24,268 | 9,611 | 0.00 | 152 | 0 | 200 | 4,132 |
| Compact | normal | 0 | work | 24,608 | 24,608 | 9,643 | 0.00 | 160 | 0 | 208 | 4,140 |
| Compact | normal | 0 | private | 25,232 | 25,232 | 9,667 | 0.00 | 160 | 0 | 208 | 4,140 |
| Compact | normal | 8 | open | 32,296 | 32,296 | 15,577 | 0.06 | 152 | 0 | 200 | 4,132 |
| Compact | normal | 8 | work | 28,860 | 28,860 | 10,224 | 0.10 | 160 | 8 | 216 | 4,148 |
| Compact | normal | 8 | private | 27,888 | 27,888 | 10,112 | 0.10 | 160 | 0 | 208 | 4,140 |
| Compact | normal | 64 | open | 40,392 | 40,392 | 22,613 | 0.35 | 152 | 0 | 200 | 4,132 |
| Compact | normal | 64 | work | 33,564 | 33,564 | 13,968 | 0.57 | 160 | 64 | 272 | 4,204 |
| Compact | normal | 64 | private | 32,158 | 32,158 | 13,526 | 0.59 | 160 | 0 | 208 | 4,140 |
| Compact | normal | 1,024 | open | 150,282 | 150,282 | 132,503 | 0.97 | 152 | 0 | 200 | 4,132 |
| Compact | normal | 1,024 | work | 93,294 | 93,294 | 73,698 | 1.74 | 160 | 1,024 | 1,232 | 5,164 |
| Compact | normal | 1,024 | private | 87,328 | 87,328 | 68,696 | 1.86 | 160 | 0 | 208 | 4,140 |
| Compact | extra_safe | 0 | open | 28,456 | 28,641 | 13,851 | 0.00 | 152 | 0 | 200 | 4,132 |
| Compact | extra_safe | 0 | work | 29,048 | 29,048 | 13,883 | 0.00 | 160 | 0 | 208 | 4,140 |
| Compact | extra_safe | 0 | private | 29,672 | 29,672 | 13,907 | 0.00 | 160 | 0 | 208 | 4,140 |
| Compact | extra_safe | 8 | open | 39,280 | 39,280 | 22,361 | 0.04 | 152 | 0 | 200 | 4,132 |
| Compact | extra_safe | 8 | work | 33,300 | 33,300 | 14,464 | 0.07 | 160 | 8 | 216 | 4,148 |
| Compact | extra_safe | 8 | private | 32,328 | 32,328 | 14,352 | 0.07 | 160 | 0 | 208 | 4,140 |
| Compact | extra_safe | 64 | open | 50,768 | 50,768 | 32,789 | 0.24 | 152 | 0 | 200 | 4,132 |
| Compact | extra_safe | 64 | work | 39,700 | 39,700 | 19,904 | 0.40 | 160 | 64 | 272 | 4,204 |
| Compact | extra_safe | 64 | private | 38,294 | 38,294 | 19,462 | 0.41 | 160 | 0 | 208 | 4,140 |
| Compact | extra_safe | 1,024 | open | 211,538 | 211,538 | 193,559 | 0.66 | 152 | 0 | 200 | 4,132 |
| Compact | extra_safe | 1,024 | work | 124,870 | 124,870 | 105,074 | 1.22 | 160 | 1,024 | 1,232 | 5,164 |
| Compact | extra_safe | 1,024 | private | 118,904 | 118,904 | 100,072 | 1.28 | 160 | 0 | 208 | 4,140 |
| Fast | normal | 0 | open | 35,972 | 36,136 | 5,800 | 0.00 | 160 | 0 | 208 | 6,732 |
| Fast | normal | 0 | work | 36,612 | 36,612 | 5,834 | 0.00 | 168 | 0 | 216 | 6,740 |
| Fast | normal | 0 | private | 37,874 | 37,874 | 5,879 | 0.00 | 168 | 0 | 216 | 6,740 |
| Fast | normal | 8 | open | 42,124 | 42,124 | 9,388 | 0.11 | 160 | 0 | 208 | 6,732 |
| Fast | normal | 8 | work | 41,296 | 41,296 | 6,235 | 0.16 | 168 | 8 | 224 | 6,748 |
| Fast | normal | 8 | private | 40,128 | 40,128 | 6,119 | 0.16 | 168 | 0 | 216 | 6,740 |
| Fast | normal | 64 | open | 47,934 | 47,934 | 13,732 | 0.58 | 160 | 0 | 208 | 6,732 |
| Fast | normal | 64 | work | 44,900 | 44,900 | 8,524 | 0.94 | 168 | 64 | 280 | 6,804 |
| Fast | normal | 64 | private | 43,552 | 43,552 | 8,329 | 0.96 | 168 | 0 | 216 | 6,740 |
| Fast | normal | 1,024 | open | 115,284 | 115,284 | 81,082 | 1.58 | 160 | 0 | 208 | 6,732 |
| Fast | normal | 1,024 | work | 80,180 | 80,180 | 43,804 | 2.92 | 168 | 1,024 | 1,240 | 7,764 |
| Fast | normal | 1,024 | private | 77,392 | 77,392 | 42,169 | 3.04 | 168 | 0 | 216 | 6,740 |
| Fast | extra_safe | 0 | open | 49,974 | 50,172 | 8,624 | 0.00 | 160 | 0 | 208 | 6,732 |
| Fast | extra_safe | 0 | work | 50,616 | 50,616 | 8,658 | 0.00 | 168 | 0 | 216 | 6,740 |
| Fast | extra_safe | 0 | private | 51,878 | 51,878 | 8,703 | 0.00 | 168 | 0 | 216 | 6,740 |
| Fast | extra_safe | 8 | open | 57,820 | 57,820 | 13,906 | 0.07 | 160 | 0 | 208 | 6,732 |
| Fast | extra_safe | 8 | work | 55,300 | 55,300 | 9,059 | 0.11 | 168 | 8 | 224 | 6,748 |
| Fast | extra_safe | 8 | private | 54,132 | 54,132 | 8,943 | 0.11 | 168 | 0 | 216 | 6,740 |
| Fast | extra_safe | 64 | open | 65,890 | 65,890 | 20,510 | 0.39 | 160 | 0 | 208 | 6,732 |
| Fast | extra_safe | 64 | work | 60,034 | 60,034 | 12,478 | 0.64 | 168 | 64 | 280 | 6,804 |
| Fast | extra_safe | 64 | private | 58,686 | 58,686 | 12,283 | 0.65 | 168 | 0 | 216 | 6,740 |
| Fast | extra_safe | 1,024 | open | 167,140 | 167,140 | 121,760 | 1.05 | 160 | 0 | 208 | 6,732 |
| Fast | extra_safe | 1,024 | work | 112,264 | 112,264 | 64,708 | 1.98 | 168 | 1,024 | 1,240 | 7,764 |
| Fast | extra_safe | 1,024 | private | 109,476 | 109,476 | 63,073 | 2.03 | 168 | 0 | 216 | 6,740 |
<!-- END RP2040 V020 -->

</details>

### Archived v0.1.0 hardware measurements

Experiments 157 and 158 used the earlier 155C core.

These are the project's recorded measurements on a Raspberry Pi Pico at
125 MHz. Each row uses software only, 16 bytes of AAD, a 16-byte tag and
64 repetitions. Tables show warm XIP minima in cycles with a two-cycle
SysTick overhead removed. Separately available key initialization is excluded.
Ascon and ChaCha20-Poly1305 handle the key in the packet call. The protocols,
buffer behavior and implementation choices differ. The measurements compare
these particular builds.

### Experiment 157 · seal / open

| Implementation | 8 B | 64 B | 1,024 B | Linked bytes |
|---|---:|---:|---:|---:|
| PLAQUE-256 155C | 5,335 / 5,436 | 7,101 / 7,384 | 36,141 / 67,857 | 2,348 |
| Ascon-AEAD128, ascon-c ARMv6-M | 7,669 / 7,698 | 14,045 / 14,121 | 111,065 / 111,921 | 2,732 |
| ChaCha20-Poly1305 IETF, Monocypher | 15,288 / 15,483 | 19,315 / 19,510 | 154,495 / 154,690 | 3,276 |
| AES-256-GCM, BearSSL-based | 33,285 / 33,545 | 54,083 / 54,343 | 578,423 / 578,683 | 4,880 |

[Experiment 157 CSV](benchmarks/rp2040_157.csv) includes initialization,
SRAM placement, cold starts, stack watermarks and throughput. Ascon-AEAD128
uses a 16-byte key and nonce. The other three use a 32-byte key and 12-byte nonce.

### Experiment 158 · open

| XIP function | 8 B | 64 B | 1,024 B | Stack at 1,024 B | Extra work at 1,024 B | AES cycles / cycles at 1,024 B |
|---|---:|---:|---:|---:|---:|---:|
| 157 open, control | 5,436 | 7,384 | 67,857 | 320 B | 0 B | 8.53× |
| 158 open | 8,590 | 12,000 | 67,530 | 168 B | 0 B | 8.57× |
| 158 open_work | 5,766 | 7,670 | 39,980 | 160 B | 1,024 B | 14.47× |
| 158 open_private | 5,500 | 7,166 | 35,396 | 160 B | 0 B | 16.35× |
| AES-256-GCM | 33,545 | 54,343 | 578,683 | 628 B | 0 B | 1.00× |

[Experiment 158 CSV](benchmarks/rp2040_158.csv) contains all 24 rows. The
private opening took 283.168 µs for 1,024 bytes, which is 35,396 warm-XIP
cycles = 3.62 MB/s at 125 MHz with 160 B stack and 0 B extra work. Opening is
therefore about as fast as 155C sealing at the same size (36,141 cycles =
3.54 MB/s), and far faster than experiment 158's ordinary `open` on 1,024-byte
packets (67,530 cycles). All three openings matched their SRAM times on warm XIP. Cold XIP took 53,897 cycles for private opening
and 629,242 for AES-256-GCM at 1,024 bytes. Opening in experiment 158 uses a
different library build from experiment 157. Only experiment 157 timed sealing.
Neither trial timed the take API.

Stack numbers measure the deepest observed write on a separate test stack.
They exclude interrupt frames, caller buffers and the 40-byte PLAQUE context.
The 4,020-byte 158 image includes the common packet adapters and three opening
paths. The original seven-function test ELF linked 4,576 bytes with the tested
GCC 13.2.1 build. The 155C assembly core alone uses 696 bytes and 32 stack
bytes. The separate 155B/155C Pico comparison measured 817 cycles for 155C
on warm XIP. The 816-cycle Cortex-M0 figure was a model estimate.

Run `python3 benchmarks/check_tables.py` to compare the tables in this
file and SPEC.md with the archived CSV records.

## Raspberry Pi Pico example

Use the original Pico (RP2040), Pico SDK with TinyUSB, Arm GCC, CMake and Ninja.
Install the Python dependencies as for `make m0`. The tested SDK was 2.2.0.

```sh
export PICO_SDK_PATH=/path/to/pico-sdk
make pico
make check-pico
```

The default output is `build/pico/pico_160.uf2` (Compact, normal).
Pass the same options to both Make targets. For example, run
`make pico check-pico PLAQUE256_M0_FAST=ON PICO_PROFILE=extra_safe`
for the twelve-round Fast image. The build directory gains `-fast` for
Fast and `-extra_safe` for the twelve-round profile, in that order.
The Python model generates the four public packets at build time.
All six opening paths must stay within 168 bytes of observed stack at
each length. The embedded packet code must fit below 4,096 bytes for
Compact or at most 6,580 bytes for Fast. These bounds exclude the SDK,
the second copy of the code, test data and the benchmark harness.

Installing the UF2 replaces the program on
the board. Connect while holding BOOTSEL, copy the UF2 to RPI-RP2 and open
the USB CDC serial port. The program validates public fixtures and reports
six XIP/SRAM variants, 24 timing rows and a final PASS or FAIL every three
seconds. This focused example builds just the PLAQUE variants. The historical
comparisons with other libraries are in the CSV files. The check-pico target
checks the UF2 payload and runs one reporting loop with simulated SDK I/O
and timer values. It produces no hardware timing results.

## ESP32-C3 + Raspberry Pi MQTT example

For an end-to-end application-layer AEAD demonstration over an untrusted MQTT
broker (ESP32-C3 SuperMini RISC-V battery node sealing 104-byte frames to a
Raspberry Pi 4 `libplaque256.so` bridge with monotonic `(boot, seq)` replay
protection and Home Assistant / Domoticz Discovery), see
[examples/esp32c3_mqtt/](examples/esp32c3_mqtt/README.md) and the companion
repository [kaiplaketti/boiler2mqtt](https://github.com/kaiplaketti/boiler2mqtt).

![PLAQUE-256 v0.4.0 End-to-End Authenticated IoT Telemetry](examples/esp32c3_mqtt/plaque256_iot_example.svg)

## Other build systems

```sh
cmake -S . -B build/host -DPLAQUE256_TESTS=ON
cmake --build build/host
ctest --test-dir build/host --output-on-failure
```

CMake consumers can use `add_subdirectory` and link `plaque256::plaque256`.
Select a matching cross-toolchain and one backend. Sizes refer to the
permutation object alone.

| Target | Make | CMake options | Bytes |
|---|---|---|---:|
| Cortex-M0 Compact | `make m0` | `-DPLAQUE256_CORTEX_M0=ON` | 396 |
| Cortex-M0 Fast | `make m0-fast` | `-DPLAQUE256_CORTEX_M0=ON -DPLAQUE256_M0_FAST=ON` | 2,544 |
| Cortex-M4 | `make m4` | `-DPLAQUE256_CORTEX_M4=ON` | 5,412 |
| RV32I | `make rv32 PLAQUE256_RV_ARCH=rv32i` | `-DPLAQUE256_RISCV32=ON -DPLAQUE256_RV_ARCH=rv32i` | 10,588 |
| RV32IM | `make rv32 PLAQUE256_RV_ARCH=rv32im` | `-DPLAQUE256_RISCV32=ON -DPLAQUE256_RV_ARCH=rv32im` | 3,288 |
| RV32IMC (ESP32-C3 fast) | `make rv32-c3` | — (`src/plaque256_rv32_c3.S`, 0 B `.data`/`.rodata`) | 6,412 |
| RV32IM + Zbb | `make rv32` | `-DPLAQUE256_RISCV32=ON` | 2,072 |

The Cortex-M sizes are from the v0.4.0 Make builds with Arm GCC 13.2.1, the
RV32 sizes from `riscv64-unknown-elf-gcc` (`make check-rv32`) and the ESP32-C3
fast size from `riscv32-esp-elf-gcc` (Arduino-ESP32 4.0.0). In v0.3.0
the Cortex-M objects were 316, 2,524 and 4,252 bytes. Under Unicorn,
`map119` takes 1,280 / 1,912 instructions at R = 8 / 12 in Compact,
1,138 / 1,731 in Fast and 980 / 1,485 on Cortex-M4 (v0.3.0: 1,015, 805
and 719 / 1,096 at R = 8 and 12). The Cortex-M4 build unrolls all twelve
rounds.

### ESP32-C3 (RV32IMC @ 160 MHz) measurements

Hardware cycle counts measured on an ESP32-C3 SuperMini at 160 MHz
(Arduino-ESP32 4.0.0, `-Os` for C99, interrupts disabled per timed call,
timer overhead subtracted, minimum of 64 iterations, 16-byte AAD,
4-byte-aligned buffers, code in flash):

| Operation | C99 portable (`-Os`) | Compact `plaque256_rv32.S` | Fast `plaque256_rv32_c3.S` |
|---|---:|---:|---:|
| `map119` (R = 8, `normal`) | 2,353 cyc | 1,580 cyc | **1,356 cyc** (1.74x vs C99) |
| `map119` (R = 12, `extra_safe`) | 3,517 cyc | 2,337 cyc | **2,005 cyc** (1.75x vs C99) |
| AEAD `normal`, 64 B `seal` | 12,677 cyc (0.81 MB/s) | 8,812 cyc (1.16 MB/s) | **7,692 cyc** (1.33 MB/s) |
| AEAD `normal`, 1,024 B `seal` | 85,577 cyc (83.57 cpb) | 58,522 cyc (57.15 cpb) | **50,682 cyc** (49.49 cpb, **3.23 MB/s**) |
| AEAD `normal`, 1,024 B `open_private` | 85,376 cyc (83.38 cpb) | 58,321 cyc (56.95 cpb) | **50,481 cyc** (49.30 cpb, **3.25 MB/s**) |
| AEAD `extra_safe`, 1,024 B `seal` | 126,312 cyc (123.35 cpb) | 85,012 cyc (83.02 cpb) | **73,392 cyc** (71.67 cpb, **2.23 MB/s**) |
| Permutation `.text` / `.data` | 342 B / 0 B | 2,924 B / 0 B | 6,412 B / 0 B |

Notes for ESP32-C3 / RV32IMC builds:
- Keep message and output buffers 4-byte aligned for full speed on long messages;
  unaligned buffers take the byte-wise fallback in `src/plaque256.c`.
- Define `-DPLAQUE256_RV32_IRAM` when assembling `src/plaque256_rv32_c3.S` to
  place `map119` in `.iram1` for deterministic zero-jitter execution when the
  flash instruction cache is shared with Wi-Fi / RTOS tasks.

[PlatformIO](library.json) selects portable C99. Use
`-DPLAQUE256_PORTABLE=ON` in CMake for explicit little-endian conversion.

## SUPERCOP / eBAEAD interface

Wrappers for both v0.4.0 profiles live under
[supercop/](supercop/crypto_aead): `crypto_aead/plaque256v40normal/ref`
(8-round normal profile, domain `PLQ4-n08`) and
`crypto_aead/plaque256v40extrasafe/ref` (12-round extra_safe profile,
domain `PLQ4-x12`). Both use `CRYPTO_ABYTES 32` for the 32-byte tag.
Each directory is self-contained (`api.h`, `encrypt.c` and pinned copies of
the v0.4.0 C99 sources `src/plaque256.c`, `src/plaque256_perm.c` and
`include/plaque256.h`) and compiles directly with
`gcc -O3 -march=native *.c` under a standard SUPERCOP/eBAEAD driver.
`make supercop` cross-checks both wrappers against the official
`vectors/LWC_AEAD_KAT_256_96_v040_*.txt` files (1,089 vectors per profile)
with ASan/UBSan, including tamper rejection. The v0.3.0 and v0.2.0 wrappers
(`plaque256v30*`, `plaque256v20*`) are preserved at the git tags of the
same name.

## Buffer validation update

The following build figures are historical v0.1.x results.

At commit `8baf70f` with Arm GCC 13.2.1, the full library test ELF used
4,692 bytes and the packet benchmark uses 4,148 bytes. Emulated stack writes
for open, work and private remain 168, 160 and 160 bytes respectively.
The archived 157 and 158 timings predate this change.

### Experiment 160

An empty message still authenticates the header and tag. Work and private
now handle it directly without nesting an ordinary open. The Thumb take
adapter uses a 16-byte frame. The full ARM library links 4,032 bytes and
the packet image links 4,000 bytes. The SDK and USB harness are separate.

With 16 bytes of AAD, emulated XIP and SRAM packet stack watermarks were
168 / 160 / 160 bytes for open / work / private at 0, 8, 64 and 1,024 bytes.
For empty work without scratch and empty private this saves 112 bytes.
Nonempty private in-place and work without scratch still delegate to open
and can exceed this budget. The cycle model predicts 0.06–3.68% savings
over experiment 159 in the 16 packet cases. Board timings are pending.

### Experiment 159

The revised build shares the AAD absorption code and processes four words
per iteration on the aligned message path. Take reuses private opening with
additional capacity and alias checks. The eight-round core is unchanged.
Both the seven-function test ELF and the separate packet benchmark link
4,064 bytes with the Makefile and Arm GCC 13.2.1. The UF2 also contains
the Pico SDK, USB serial support and the benchmark harness.

For 8, 64 and 1,024 bytes with 16-byte AAD, the packet wrappers still use
168 / 160 / 160 stack bytes for open / work / private. These are measurements
of specific paths. Empty packets using the fallback reached 272 bytes in
both builds. A Cortex-M0 zero-wait model predicts 0.81–5.46% fewer cycles
across the twelve seal and opening cases compared with `8baf70f`. Actual
RP2040 timings for experiment 159 are pending.

## Release verification

For v0.4.0 the host suite (`make normal`, `make portable`, `make sanitize`)
passes with native and portable C99, ASan and UBSan, including the
20 JSON cases and a forgery sweep that rejects 72,897 modified packets per
corpus. The Cortex-M0 Compact and Fast builds (`make m0`, `make m0-fast`)
pass 2,178/2,178 vectors, ABI, rejection and stack checks, 1,024 random
permutation states per profile against the Python model, identical PC
and memory address traces for 16 inputs, and a check that every assembly
return leaves `r1`–`r3` and `ip` zero (`lr` too after `pop {pc}`; leaf
functions that return with `bx lr` keep the return address in `lr`).
`make check-m4` passes the same permutation, trace, register and
2,178-vector checks. `make check-rv32` passes 2,178/2,178 vectors under
`qemu-riscv32` for rv32i, rv32im and rv32im_zbb. `make supercop` and
`make check-pico` pass for all four firmware images. [CRYPTANALYSIS.md](CRYPTANALYSIS.md#8-v030-routing-final-and-initialization-experiments)
summarizes the v0.3.0 experiments; they are not a security proof.
Independent review remains open.

## Citation

The v0.4.0 paper is
[Cryptology ePrint Archive, Paper 2026/3621](https://eprint.iacr.org/2026/3621).
It describes the repository state tagged `v0.4.0`. Results added to
[CRYPTANALYSIS.md](CRYPTANALYSIS.md) after that tag (sections 9.5–9.7) are
not in the paper. Citation metadata is also in [CITATION.cff](CITATION.cff).

```bibtex
@misc{cryptoeprint:2026/3621,
  author       = {Kai Plaketti},
  title        = {{PLAQUE-256}: A Dual-Profile Authenticated Encryption
                  Construction for Resource-Constrained Microcontrollers},
  howpublished = {Cryptology {ePrint} Archive, Paper 2026/3621},
  year         = {2026},
  url          = {https://eprint.iacr.org/2026/3621}
}
```

## License

[MIT](LICENSE) · Copyright © 2026 Kai Plaketti. The Pico SDK and TinyUSB
are external build dependencies. Their notices are included under
[examples/pico/licenses](examples/pico/licenses) for firmware distribution.
