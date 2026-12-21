# PLAQUE-256

**PLAKETTI-256** in Finnish · Experimental authenticated encryption with associated data (AEAD) · MIT

This branch implements the eight-round packet format in C99 and Thumb-1.
[Experiment 167](#experiment-167-private-context-profile) moves the 64-byte
replay state into a private context. Its Cortex-M0 timings are estimates.
The [RP2040 results](#rp2040-results) are physical measurements of earlier
builds from experiments 157 and 158.

> **Research software for public test data.** The project has no established
> security level. The number 256 identifies the key length. Use a reviewed,
> standardized AEAD for real secrets.

[Specification](SPEC.md) · [C API](include/plaque256.h) · [Cryptanalysis](CRYPTANALYSIS.md) · [Paper (PDF)](paper/plaque256_v0.1.0.pdf) · [Python model](ref/plaque256_ref.py) · [Pico example](examples/pico/main.c) · [License](LICENSE)

The paper records the `v0.1.0` algorithm, Experiments 157–159 and the
original board measurements. `v0.1.1` keeps that algorithm, packet format
and 1,103 known-answer vectors. Current Cortex-M0 flash, context and
stack figures are in [Experiment 167](#experiment-167-private-context-profile).

| Key | Nonce | Detached tag | State | Rate / capacity | Permutation |
|---:|---:|---:|---:|---:|---|
| 256 bits | 96 bits | 128 bits | 512 bits | 256 / 256 bits | map119, 8 rounds |

The duplex construction uses a Feistel-style ADD/XOR row update with data-selected
rotations of eight de Bruijn words. The [specification](SPEC.md) defines every
constant, the routing between rounds, byte order, padding and tag computation.

## Build and test

On Linux or WSL with GNU Make, GCC, ASan/UBSan and Python 3.9 or later, the
host suite needs no third-party Python packages.

```sh
make                 # build/libplaque256.a
make test            # Python, C99, explicit byte order and ASan/UBSan
```

The Cortex-M0 target also needs Arm GNU Toolchain and two Python packages.
From a clean checkout, run

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r tests/requirements.txt
make m0
```

This builds `build/m0/libplaque256.a`, executes all seven entry points in a
Cortex-M0 emulator and checks the Thumb core against the archived 155C image.
Run the extended stack checks with the same Python environment.

```sh
.venv/bin/python -B tests/test_stack167.py
.venv/bin/python -B tests/test_blocks.py
.venv/bin/python -B tests/test_replay.py
```

The [benchmark guide](benchmarks/m0/README.md) explains how to reproduce
the cycle estimates and read the stack measurements.

### Known-answer tests

| Corpus | Cases | What is checked |
|---|---:|---|
| [LWC-style vectors](vectors/LWC_AEAD_KAT_256_96.txt) | 1,089 | Every pair of message and AAD lengths from 0 to 32 bytes |
| [Experiment fixtures](vectors/experiment_158.txt) | 14 | Eleven original J7-146 cases and three Pico packets through 1,024 bytes |
| [C API tests](tests/test_aead.c) | 504 combinations | Length boundaries, four alignments, in-place operation, wiping, error handling and quotas |

Run `python3 -B vectors/check.py` to check both files. Use `--write` to
regenerate only the first file. Each group uses `Count, Key, Nonce, PT, AD, CT`.
CT contains ciphertext followed by the 16-byte tag. LWC describes the file
convention. These are project vectors. Public fixtures deliberately repeat
test inputs and must never be used for traffic.

## Using the library

Include [plaque256.h](include/plaque256.h) and link the appropriate archive.
For the archive built by `make m0`, compile **every** client translation unit
with `-DPLAQUE256_CTX_REPLAY`. Omit that flag for the default host archive.
The example keeps both contexts outside the stack and uses public inputs
for one packet. The static contexts belong to this single caller.

```c
#include <stdint.h>
#include <string.h>
#include "plaque256.h"

int main(void) {
    const uint8_t key[32] = {0}, nonce[12] = {0};
    const uint8_t msg[] = {1, 2, 3}, ad[] = {0x42};
    uint8_t ct[sizeof msg], pt[sizeof msg], tag[16];
    static plaque256_ctx tx, rx;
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

The table excludes context storage and the call stack. Here `n` is the message length.

| Opening function | Caller workspace | When to use it |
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

## RP2040 results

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

The output is `build/pico/pico_167.uf2`. Installing it replaces the program on
the board. Connect while holding BOOTSEL, copy the UF2 to RPI-RP2 and open
the USB CDC serial port. Each run reports 24 opening rows and eight
sealing rows for XIP and SRAM. The fallback and in-place stack probes run
outside the timing loop. Check the peak against 168 B and the packet image
against the strict limit of 4,096 B. The program repeats after a three-second
pause. This focused example builds just the PLAQUE variants. The historical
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
With an ARM bare-metal toolchain, pass `-DPLAQUE256_CORTEX_M0=ON` to select
Thumb-1. Set `-DPLAQUE256_PORTABLE=ON` to force explicit little-endian word
conversion on the host. [PlatformIO](library.json) selects only the two C99
files for portability. Use `lib_deps = symlink://../plaque256-aead` in a
neighboring project. Do not link both permutation backends together.

## Experiment 167: private context profile

The default open verifies the tag before writing plaintext. Keeping a copy
of the post-AAD state avoids repeating initialization. Experiment 167 stores
that copy in the context. The packet format and known-answer vectors are
unchanged.

| Build | Context | Client configuration |
|---|---:|---|
| Host Make and default host CMake | 40 B | Leave `PLAQUE256_CTX_REPLAY` undefined |
| `make m0` and Pico example | 104 B | Define `PLAQUE256_CTX_REPLAY` |
| CMake with `PLAQUE256_CORTEX_M0=ON` | 104 B by default | Link the CMake target to inherit its setting |

CMake offers `-DPLAQUE256_CTX_REPLAY=OFF` for the smaller context. Rebuild
the library and all clients together. The extended profile exports
`plaque256_r_*` symbols. Use the same public C names in either profile.
See [context layout and ownership](SPEC.md#context-layout-and-ownership).

**RAM trade-off.** For a nonempty default open through the packet wrapper,
the stack fell from 224 to 160 B and the context grew from 40 to 104 B.
The sum stayed at 264 B. Budget one private context per concurrent user.
For paths that already used little stack, the larger context can increase
total RAM. Caller buffers, optional workspace and interrupt frames are extra.

### Modeled Cortex-M0 cycles per packet

The baseline is experiment 165 rebased on v0.1.1 (`33efc7a`). The table
uses aligned, disjoint buffers, 16 B of AAD and the fast multiplier model.
Initialization of the key context is excluded.

| Packet operation | 8 B | 64 B | 1,024 B |
|---|---:|---:|---:|
| Seal | 5,041 | 6,601 | 33,481 |
| Open | 5,144 | 7,962 | 62,862 |
| Open with workspace | 5,442 | 7,098 | 35,748 |
| Open to private output | 5,273 | 6,847 | 33,937 |

The largest observed stack writes were 144 B for direct library calls
and 168 B for packet wrappers, including the null-workspace fallback.
With Arm GCC 13.2.1 the complete library ELF used 4,088 B and the packet
image used 4,092 B. These are separate link targets. Neither size includes
the Pico SDK or USB harness. See the [full comparison](benchmarks/m0/experiment167.csv)
and [test procedure](benchmarks/m0/README.md). Physical RP2040 timings
for experiment 167 are pending.

## Earlier builds

### Experiment 165 on the v0.1.1 base

This performance branch retains a 64-byte state after processing associated
data. Default opening still authenticates before writing plaintext. Both
states are cleared. The Thumb adapter selects the replay path before
allocating a C stack frame for a missing workspace or in-place private open.

The original 168-byte packet stack target is exceeded on nonempty default
open. The Pico example reports that target separately from the experiment
profile. With Arm GCC 13.2.1 the emulated packet stack peaks were 224 bytes
for default open, 168 for open with a workspace and 152 for disjoint private
open. The null-workspace fallback needs 232 bytes including its packet wrapper.
The linked packet image occupies 4,092 bytes. These figures exclude caller
buffers and interrupt stack use. See [the benchmark scripts](benchmarks/m0/README.md).

### Maintenance release v0.1.1 (2026-12-21)

`v0.1.1` keeps the `v0.1.0` algorithm, packet format and all 1,103 test
vectors byte-identical. It is a maintenance release from review findings:

- `plaque256_open_work` with a NULL workspace and `plaque256_open_private`
  with an empty or exact in-place message now enter the shared internal
  two-pass helper directly instead of nesting the public `plaque256_open()`.
  This removes 272 B stack spikes so every open path stays within the 168 B
  stack cap, including empty packets.
- The static-archive recipes delete the previous `.a` before `ar rcs`, so a
  rebuild can never inherit object files from another branch.
- The Pico/Unicorn verification now measures and enforces the 168 B stack
  watermark for 0 / 8 / 64 / 1,024 B messages on all six open paths, and the
  Unicorn M0 suite additionally exercises empty-packet seal/open success,
  rejection and stack use on all four open entry points. The packet wrappers
  in the measurement image keep the same 168 B cap by sending empty or
  in-place packets through the two-pass open path.
- Version identifiers: `PLAQUE256_VERSION_*` macros in
  [plaque256.h](include/plaque256.h), `library.json` and `CMakeLists.txt`.

The recorded RP2040 board tables above remain `v0.1.0` measurements; this
release changes no permutation, padding or tag computation, but the M0 call
graph differs, so fresh on-board cycle counts may differ slightly. Re-run
`make pico && make check-pico` on hardware before citing new numbers.

## Buffer validation update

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

## Historical release checks (6fa17c1)

The experiment 157 and 158 tables preserve the original board runs. The release-candidate
checks below were run on commit `6fa17c1bfce9f71d7908eb6f8c2804069af35a08`
(`make test` and `make m0`). An emulated run cannot fill the physical board
row.

| Release check | Version or commit | Result | Evidence |
|---|---|---|---|
| Final C99, Python and KAT run | Commit `6fa17c1`, host `cc` GCC 16.2.0, Python `.venv` | PASS | Python model and C99 (native + `-DPLAQUE256_PORTABLE`) match all 1,089 LWC KAT and 14 experiment KAT vectors (1,103 total); 504 length/alignment combinations plus API checks pass in both C99 builds; both KAT files regenerate byte-identically and reject forged tags |
| Final ASan and UBSan run | Same commit, `-O1 -fsanitize=address,undefined -fno-sanitize-recover=all` | PASS | `san_aead` (504 combinations + API) and `san_kat` (1,103 vectors, all entry points and rejection checks) completed with zero sanitizer reports |
| Final Thumb-1 interoperability run | Same commit, `arm-none-eabi-gcc` 13.2.1, Unicorn 2.1.4 Cortex-M0 | PASS | Assembly `map119` is the exact 696-byte 155C core (32 B stack) and matches Python and C99 on all 1,103 KAT vectors through all seven API entry points, ABI checks and rejection; `library.elf` links 4,576 B Flash (`text` 4,576, `data`/`bss` 0), `measured.elf` 4,020 B |
| Final RP2040 board run | — | Pending | Not re-run on physical hardware; recorded 125 MHz board results remain in the tables above |
| Independent review | — | Pending | — |

Flash, stack and emulator measurements from `make m0` (GCC 13.2.1 flags
`-Os -mcpu=cortex-m0 -mthumb -ffreestanding -frename-registers
-fno-tree-loop-distribute-patterns`, assembly core 696 B / 32 B stack):

- Linked Flash: `build/m0/library.elf` = 4,576 B (`text`), `build/m0/measured.elf`
  = 4,020 B (`data` and `bss` are 0 in both). SHA-256 of `measured.bin` is
  `8a04c948aaa9e5fc8b24a437d2a09f768716e1397c069f714c35dfbd5fe31fb6`
  (matches the experiment 158 golden image) and of the LWC KAT file
  `2f2f8436c5499572bc0c460eab36553c288078bdf2be675628c0293ac141cace`.
- Maximum stack observed by direct calls to `library.elf` (16 B AAD, 8 / 64 /
  1,024 B messages): `seal` 136 B, `open` 144 B, `open_work` 168 B,
  `open_private` 152 B. The `measured.elf` packet wrappers used 168 B for
  `open` and 160 B for `open_work` / `open_private` at all three sizes.
- Unicorn is not cycle-accurate, so `make m0` reports no hardware clock cycles.
  Retired Thumb instructions per call (`library.elf`, 16 B AAD) for
  seal / open / open_work / open_private: 8 B = 4,087 / 6,497 / 4,345 / 4,129;
  64 B = 5,399 / 9,183 / 5,803 / 5,433; 1,024 B = 27,239 / 52,413 / 30,283 /
  27,273. Board cycle figures are the recorded warm-XIP minima in the tables
  above.

The release suite checks packet compatibility, error handling and memory
behavior. It establishes no cryptographic security level.

## Future work and cryptanalysis

PLAQUE-256 `v0.1.0` is released in its original eight-round form for independent
cryptanalysis. Whether the findings support the design or reveal its limits,
they will guide development of `v0.2.0` and later releases.

The [Experiment 159 cryptanalysis report](CRYPTANALYSIS.md) and
reproducible OpenMP test suite in `cryptanalysis/` record cube-summation,
differential/parity and wordwise boomerang measurements of the eight-round
`map119` core. In those tests the six-round boomerang signal attenuates to
the random noise floor at round seven. This narrow two-round margin informs
the planned `v0.2.0` 12-round (`4+4+4`) profile. These self-tests do not
replace independent security review. Adoption of the proposed profile
depends on the review findings.

## License

[MIT](LICENSE) · Copyright © 2026 Kai Plaketti. The Pico SDK and TinyUSB
are external build dependencies. Their notices are included under
[examples/pico/licenses](examples/pico/licenses) for firmware distribution.
