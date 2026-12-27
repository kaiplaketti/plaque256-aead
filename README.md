# PLAQUE-256 v0.4.0

**PLAKETTI-256** · Experimental AEAD · MIT

PLAQUE-256 is a duplex AEAD with a 512-bit ADD/XOR permutation, two
profiles (`normal`, 8 rounds; `extra_safe`, 12 rounds) and a 32-byte tag.
The C99 library, Python model and the Cortex-M0, Cortex-M4 and RV32 back ends
share 2,178 known-answer vectors. v0.4.0 packets are incompatible with
v0.3.0, v0.2.0 and v0.1.x; the C API, ABI and 48-byte context are unchanged
from v0.3.0.

> **Research software, no security claims.** The project has no established
> security level. The number 256 identifies the key length. Use a reviewed,
> standardized AEAD for real secrets.

Documents: [Paper: ePrint 2026/3621](https://eprint.iacr.org/2026/3621) · [Specification](SPEC.md) · [Interactive walkthrough](https://kaiplaketti.github.io/plaque256-aead/) · [Cryptanalysis](CRYPTANALYSIS.md) · [Roadmap](ROADMAP_v0.4.md) · [Benchmarks](benchmarks/BENCHMARKS.md) · [Release notes](CHANGELOG.md)

Code: [C API](include/plaque256.h) · [Python model](ref/plaque256_ref.py) · [Pico example](examples/pico/main.c) · [ESP32-C3 MQTT example](examples/esp32c3_mqtt/README.md) · [License](LICENSE)

| Key | Nonce | Detached tag | State | Rate / capacity | Permutation |
|---:|---:|---:|---:|---:|---|
| 256 bits | 96 bits | 256 bits | 512 bits | 256 / 256 bits | V2 countdown, 8 or 12 rounds, `g2_best` routing |

Each round is an ADD/XOR row update with data-selected rotations (`V04_Y2`,
[selection](cryptanalysis/V04_CANDIDATE_EVAL.md)) and a fixed word routing;
domains `PLQ4-n08` and `PLQ4-x12`, and both endpoints must use the same
profile. Row formulas, `ORDER`, constants, padding and the tag are in
[SPEC.md](SPEC.md). A pass makes `3 + floor(a/32) + floor(n/32)` permutation
calls for `a` AAD bytes and `n` message bytes.

## Build and test

On Linux or WSL with GNU Make, GCC, ASan/UBSan and Python 3.9 or later, the
host suite needs no third-party Python packages.

```sh
make                 # build/libplaque256.a
make test            # Python, C99, byte order, ASan/UBSan; both v0.4.0 corpora
```

The Cortex-M0 target also needs Arm GNU Toolchain and the packages in
`tests/requirements.txt` (in `.venv`); `make m0` builds Compact in `build/m0`,
`make m0-fast` Fast in `build/m0-fast`, both with both profiles. For v0.4.0,
`make test` (including a forgery sweep of 72,897 packets per corpus),
`make m0`, `make m0-fast`, `make check-m4`, `make check-rv32` (rv32i, rv32im,
rv32im_zbb under `qemu-riscv32`), `make supercop` and `make check-pico` pass.

### Known-answer tests

| Corpus | Cases | Coverage |
|---|---:|---|
| [normal](vectors/LWC_AEAD_KAT_256_96_v040_normal.txt) | 1,089 | Every message and AAD length pair from 0 to 32 bytes |
| [extra_safe](vectors/LWC_AEAD_KAT_256_96_v040_extra_safe.txt) | 1,089 | Same lengths with the twelve-round profile |
| [Additional JSON cases](vectors/wycheproof_plaque256_v040.json) | 20 | Valid and invalid packets |
| [C API tests](tests/test_aead.c) | 504 combinations | Lengths, alignments, in-place operation, wiping, error handling and quotas |

`python3 -B vectors/check.py` verifies the Python model. The LWC-style
records store ciphertext followed by the 32-byte tag in `CT`. Test inputs
are public and deliberately reused. The `*_v020_*` and `*_v030_*` corpora
remain for the archived releases.

## Using the library

`plaque256_init(&ctx, key, already_used)` selects `normal`;
`plaque256_init_extra_safe` selects `extra_safe`, and
`plaque256_init_ex(&ctx, key, already_used, rounds)` takes 8 or 12. The
counter tracks AAD and message bytes. The example uses public test inputs.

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

Use a unique nonce for every encryption under the same key; the caller
manages nonces and usage counts. Keep inputs stable throughout a call,
including the second pass. Exact in-place or disjoint buffers are accepted;
partial overlap returns `-2` before any output. Check the return value.

| Opening function | Extra working storage | When to use it |
|---|---:|---|
| `plaque256_open` | 0 | Default. Verifies first, then writes plaintext. |
| `plaque256_open_work` | n bytes | A private scratch buffer is available. Copies to the destination after verification. |
| `plaque256_open_private` | 0 | The destination stays exclusively private. In-place calls fall back to ordinary open. |
| `plaque256_open_take` | n bytes retained on success | The caller takes the verified work buffer directly. Returns NULL on failure. |

**Buffer ownership matters.** Private, work and take can write tentative
plaintext before verification. Exclude all other readers, including DMA,
interrupts and other cores, from that storage until success. On
authentication failure the library clears the destination, including
in-place ciphertext. See [API behavior](SPEC.md#4-api-behavior) for the full
contract. The `j7_*` source aliases can be disabled with `PLAQUE256_NO_J7`.

## Performance (v0.4.0)

Raspberry Pi Pico (RP2040, 125 MHz, GCC 13.2.1, 16 B AAD, warm XIP, `open_private`):

| Build | Packet image (Flash) | Peak stack | 1,024 B normal | 1,024 B extra_safe |
|---|---:|---:|---:|---:|
| Compact | 3,884 B | 168 B | 2.09 MB/s | 1.44 MB/s |
| Fast | 6,404 B | 168 B | 2.44 MB/s | 1.64 MB/s |

ESP32-C3 SuperMini (RV32IMC, 160 MHz, code in flash, 16 B AAD):

| Operation | C99 (`-Os`) | Compact `plaque256_rv32.S` | Fast `plaque256_rv32_c3.S` |
|---|---:|---:|---:|
| `map119` (R = 8, `normal`) | 2,353 cyc | 1,580 cyc | 1,356 cyc |
| `normal`, 1,024 B `seal` | 85,577 cyc | 58,522 cyc | 50,682 cyc (3.23 MB/s) |
| `extra_safe`, 1,024 B `seal` | 126,312 cyc | 85,012 cyc | 73,392 cyc (2.23 MB/s) |

On the Pico, warm cache favours Fast and cold XIP favours Compact. Cold XIP
times, all 48 opening rows, ESP32-C3 notes, Cortex-M0 estimates and archived
v0.1.0–v0.3.0 results are in [benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md).

## Cryptanalysis status

[CRYPTANALYSIS.md](CRYPTANALYSIS.md) records each experiment with its
commands, logs and limitations: cube, differential, boomerang, PractRand,
SAT/SMT trail searches and GPU correlation measurements on reduced rounds
(v0.4.0: sections 9.1–9.15). Trail weights are model estimates, not proven
bounds; none of this is a security proof, and independent review remains
open. Planned work: [ROADMAP_v0.4.md](ROADMAP_v0.4.md).

Side-channel scope: the permutation uses no table lookups, the branches in
the assembly `map119` depend only on the public round count, and `map119`
has identical Unicorn PC and memory-address traces on M0 and M4 (section
9.4). The C library has not been audited for secret-dependent branches.
On-device timing tests are pending. Nothing is masked: there is no
protection against power or EM analysis. The browser demo in the
walkthrough is not constant-time.

## Examples and build systems

### Raspberry Pi Pico example

Needs Pico SDK (tested 2.2.0) with TinyUSB, Arm GCC, CMake
and Ninja. With `PICO_SDK_PATH` set, `make pico check-pico` builds and checks
`build/pico/pico_160.uf2` (Compact, normal); add `PLAQUE256_M0_FAST=ON` and/or
`PICO_PROFILE=extra_safe` to both targets for the other images. The
[firmware](examples/pico/main.c) validates public fixtures and prints timing
rows and PASS or FAIL over USB serial; size and stack bounds and flashing
are described in [BENCHMARKS.md](benchmarks/BENCHMARKS.md#pico-firmware).

### ESP32-C3 + Raspberry Pi MQTT example

An end-to-end example over an untrusted MQTT broker with `(boot, seq)` replay
protection: [examples/esp32c3_mqtt/](examples/esp32c3_mqtt/README.md) and
[kaiplaketti/boiler2mqtt](https://github.com/kaiplaketti/boiler2mqtt).

![PLAQUE-256 v0.4.0 End-to-End Authenticated IoT Telemetry](examples/esp32c3_mqtt/plaque256_iot_example.svg)

### Other build systems

`cmake -S . -B build/host -DPLAQUE256_TESTS=ON`, `cmake --build build/host`
and `ctest --test-dir build/host` build and test on the host. CMake consumers
can use `add_subdirectory` and link `plaque256::plaque256`;
`-DPLAQUE256_PORTABLE=ON` gives explicit little-endian conversion and
[PlatformIO](library.json) selects portable C99. Sizes are for the permutation
object alone.

| Target | Make | CMake options | Bytes |
|---|---|---|---:|
| Cortex-M0 Compact | `make m0` | `-DPLAQUE256_CORTEX_M0=ON` | 396 |
| Cortex-M0 Fast | `make m0-fast` | `-DPLAQUE256_CORTEX_M0=ON -DPLAQUE256_M0_FAST=ON` | 2,544 |
| Cortex-M4 | `make m4` | `-DPLAQUE256_CORTEX_M4=ON` | 5,412 |
| RV32I | `make rv32 PLAQUE256_RV_ARCH=rv32i` | `-DPLAQUE256_RISCV32=ON -DPLAQUE256_RV_ARCH=rv32i` | 10,588 |
| RV32IM | `make rv32 PLAQUE256_RV_ARCH=rv32im` | `-DPLAQUE256_RISCV32=ON -DPLAQUE256_RV_ARCH=rv32im` | 3,288 |
| RV32IMC (ESP32-C3 fast) | `make rv32-c3` | — (`src/plaque256_rv32_c3.S`, 0 B `.data`/`.rodata`) | 6,412 |
| RV32IM + Zbb | `make rv32` | `-DPLAQUE256_RISCV32=ON` | 2,072 |

### SUPERCOP / eBAEAD interface

[supercop/crypto_aead](supercop/crypto_aead) holds
`plaque256v40normal/ref` and `plaque256v40extrasafe/ref` (`CRYPTO_ABYTES 32`).
`make supercop` checks both against the v0.4.0 KAT files with ASan/UBSan.

## Citation

[Cryptology ePrint Archive, Paper 2026/3621](https://eprint.iacr.org/2026/3621)
describes the state tagged `v0.4.0`; CRYPTANALYSIS.md sections 9.5 and later
were added after it. Metadata is also in [CITATION.cff](CITATION.cff).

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
