# PLAQUE-256 v0.2.0

**PLAKETTI-256** · Experimental AEAD · MIT

V2_C supports `normal` (8 rounds) and `extra_safe` (12 rounds). The C99
library, Python model and Thumb-1 builds share **2,178 known-answer vectors**.
Both endpoints must choose the same profile. Packets from v0.1.x are
incompatible. Rebuild callers for the 48-byte context.

[Release notes](CHANGELOG.md) · [Cortex-M0 estimates](#cortex-m0-estimates) · [Archived v0.1.0 paper](paper/plaque256_v0.1.0.pdf)

> **Research software for public test data.** The project has no established
> security level. The number 256 identifies the key length. Use a reviewed,
> standardized AEAD for real secrets.

[Specification](SPEC.md) · [C API](include/plaque256.h) · [Cryptanalysis](CRYPTANALYSIS.md) · [Python model](ref/plaque256_ref.py) · [Pico example](examples/pico/main.c) · [License](LICENSE)

| Key | Nonce | Detached tag | State | Rate / capacity | Permutation |
|---:|---:|---:|---:|---:|---|
| 256 bits | 96 bits | 128 bits | 512 bits | 256 / 256 bits | V2_C countdown, 8 or 12 rounds |

The duplex construction uses a Feistel-style ADD/XOR row update with data-selected
rotations of cross-coupled sums derived from eight de Bruijn words. The [specification](SPEC.md) defines every
constant, the routing between rounds, byte order, padding and tag computation.

## Build and test

On Linux or WSL with GNU Make, GCC, ASan/UBSan and Python 3.9 or later, the
host suite needs no third-party Python packages.

```sh
make                 # build/libplaque256.a
make test            # Python, C99, explicit byte order and ASan/UBSan
                     # both normal (8) and extra_safe (12) v0.2.0 corpora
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
| [normal](vectors/LWC_AEAD_KAT_256_96_v020_normal.txt) | 1,089 | Every message and AAD length pair from 0 to 32 bytes |
| [extra_safe](vectors/LWC_AEAD_KAT_256_96_v020_extra_safe.txt) | 1,089 | Same lengths with the twelve-round profile |
| [Additional JSON cases](vectors/wycheproof_plaque256_v020.json) | 20 | Valid and invalid packets |
| [C API tests](tests/test_aead.c) | 504 combinations | Lengths, alignments, in-place operation, wiping, error handling and quotas |

`python3 -B vectors/check.py` verifies the Python model. The LWC-style
records store ciphertext followed by the 16-byte tag in `CT`. Test inputs
are public and deliberately reused.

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
    uint8_t ct[sizeof msg], pt[sizeof msg], tag[16];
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

These v0.2.0 figures use Unicorn instruction traces and a zero-wait-state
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

**Archived v0.1.0 hardware measurements.** Experiments 157 and 158 used
the earlier 155C core. Physical v0.2.0 results are pending.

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
| Cortex-M0 Compact | `make m0` | `-DPLAQUE256_CORTEX_M0=ON` | 368 |
| Cortex-M0 Fast | `make m0-fast` | `-DPLAQUE256_CORTEX_M0=ON -DPLAQUE256_M0_FAST=ON` | 2,564 |
| Cortex-M4 | `make m4` | `-DPLAQUE256_CORTEX_M4=ON` | 1,640 |
| RV32I | `make rv32 PLAQUE256_RV_ARCH=rv32i` | `-DPLAQUE256_RISCV32=ON -DPLAQUE256_RV_ARCH=rv32i` | 6,812 |
| RV32IM | `make rv32 PLAQUE256_RV_ARCH=rv32im` | `-DPLAQUE256_RISCV32=ON -DPLAQUE256_RV_ARCH=rv32im` | 1,944 |
| RV32IM + Zbb | `make rv32` | `-DPLAQUE256_RISCV32=ON` | 1,560 |

[PlatformIO](library.json) selects portable C99. Use
`-DPLAQUE256_PORTABLE=ON` in CMake for explicit little-endian conversion.

## Buffer validation update

The following build figures are historical v0.1.x results.

At commit `8baf70f` with Arm GCC 13.2.1, the full library test ELF used
4,692 bytes and the packet benchmark uses 4,148 bytes. Emulated stack writes
for open, work and private remain 168, 160 and 160 bytes respectively.
The board timings above predate this change. A new board run is pending.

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

The host suite checks native and portable C99, ASan and UBSan. Both
Cortex-M0 builds passed 2,178/2,178 vectors, ABI checks, rejection tests
and stack checks. The [archived report](CRYPTANALYSIS.md) concerns the
previous format. Independent review of V2_C remains open.

## License

[MIT](LICENSE) · Copyright © 2026 Kai Plaketti. The Pico SDK and TinyUSB
are external build dependencies. Their notices are included under
[examples/pico/licenses](examples/pico/licenses) for firmware distribution.
