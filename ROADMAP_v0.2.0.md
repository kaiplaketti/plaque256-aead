# PLAQUE-256 v0.2.0 roadmap

Branch: `v0.2.0-dev`. This note records the `v0.2.0` packet implementation
that follows Experiment 163. It is a development record, not a security
certification.

## Landed on this branch

- `SPEC.md` defines the `v0.2.0` map:
  - domain literals `J7077-v3` (`normal`, 8 rounds) and `J7077-x3`
    (`extra_safe`, 12 rounds);
  - countdown round index `r = R-1 … 0`;
  - initialization pre-mix `w[k] += ROR32(w[k+8], 13)` before `step(0x71)`;
  - V2 row update and order-8 routing `P(j,h)`.
- Python reference `ref/plaque256_ref.py` and C99 library version `0.2.0`.
- Default API remains 8-round `normal`. `plaque256_init_extra_safe` and
  `plaque256_init_ex` store the round count in the 48-byte context.
- Compile-time flags: `-DPLAQUE256_DEFAULT_ROUNDS=12`,
  `-DPLAQUE256_ONLY_NORMAL`, `-DPLAQUE256_ONLY_EXTRA_SAFE`.
- Host builds keep `SAVE_STATE`, `SHORT_REPLAY` and `WORD_TAIL`.
- New vectors:
  - `vectors/LWC_AEAD_KAT_256_96_v020_normal.txt` (1,089 records);
  - `vectors/LWC_AEAD_KAT_256_96_v020_extra_safe.txt` (1,089 records);
  - `vectors/wycheproof_plaque256_v020.json` (20 valid/invalid cases).

## Native implementations and verification

The reference is the portable C99 implementation at `da4d837`. The two
profiles still share a single binary. The initialization pre-mix runs once
per setup, before domain 0x71. It is absent from the permutation. The
first row key for each public round is computed at assembly time. Each
next row adds one to rc and phi to the key. Two multiplications per row
remain for the specified data-dependent rotation counts.

### Cortex-M0

The default build fits in 4 KiB. For throughput, the fast build expands
eight rounds in two groups of four. It uses address offsets for the
half-exchange after four rounds, since the routing after eight rounds is
the identity. The 12-round profile runs a four-round prefix and exchanges halves
before entering the shared eight rounds.

| Build | Library B | Pico packet image B | Permutation object B | Maximum library stack B |
|---|---:|---:|---:|---:|
| Compact (make m0) | 4,004 | 3,932 | 368 | 160 |
| Fast (make m0-fast) | 6,580 | 6,524 | 2,564 | 168 |

Modeled cycles for direct library calls with aligned buffers, 16 B of
AAD, successful authentication and key setup excluded. The baseline uses
the original branch build. The last three columns use 1,024 B messages.

| Build and rounds | Seal 8 B | Seal 64 B | Seal 1,024 B | Open | Open private |
|---|---:|---:|---:|---:|---:|
| da4d837, 8 | 15,156 | 20,720 | 107,660 | 208,443 | 107,604 |
| Compact, 8 | 10,003 | 13,505 | 69,515 | 134,215 | 69,487 |
| Fast, 8 | 5,924 | 8,132 | 41,972 | 81,747 | 42,433 |
| da4d837, 12 | 22,056 | 30,380 | 158,720 | 307,803 | 158,664 |
| Compact, 12 | 14,283 | 19,497 | 101,187 | 195,847 | 101,159 |
| Fast, 12 | 8,753 | 12,093 | 62,913 | 122,497 | 63,374 |

The fastest 8-round seal still exceeds the 40,000-cycle target by 1,972
cycles. The instruction count for that call is 32,317. Instructions and
cycles differ because memory transfers and taken branches cost extra.

#### Fast permutation schedule

Rows in the same round are independent. Alternating ascending and
descending order lets the next round reuse six words in registers.
Constants follow the logical row index in either direction. The public
round count selects the entry point. The core uses no secret addresses.

| Modeled cycles per 8-round call | main 6f530ef | Previous Fast | Current Fast |
|---|---:|---:|---:|
| Loads and stores including LDM/STM | 284 | 530 | 362 |
| ADD and SUB | 74 | 202 | 176 |
| XOR | 128 | 160 | 160 |
| MULS, LSRS and RORS | 192 | 192 | 192 |
| Register moves and immediate loads (MOV) | 106 | 49 | 102 |
| Control, stack and other | 31 | 25 | 30 |
| Total | 815 | 1,158 | 1,022 |

The 12-round core fell from 1,793 to 1,588 cycles. The 8-byte normal
seal now uses 5 × 1,022 + 814 = 5,924 cycles. Inlining transform saved
72 cycles outside the core. The library grew by 920 bytes. Both M0
builds matched Python on 1,024 additional states per profile.
Run `python3 -B tests/core_costs.py build/m0-fast/library.elf` to
inspect a build. The figures exclude the caller's BL instruction.

#### Earlier Fast packet helper measurements

The Fast build adapts main's aligned block transfers, key injection, copy
and wipe routines. Seed now folds the V2 pre-mix into key loading. Aligned
tails consume whole words before the final bytes. A 16-byte aligned AAD
has a dedicated path. Neither the permutation nor the packet format changed.

For 8 bytes of plaintext and 16 bytes of AAD, the 8-round Fast seal
dropped from 7,143 to 6,676 cycles. Five calls to map119 still cost
5,790 cycles. The remaining work fell from 1,353 to 886 cycles, including
the calls into map119. The main baseline (6f530ef) was 4,075 + 943 =
5,018 cycles. The Fast library grew by 128 bytes. Both profiles passed
104 additional cases in total covering independent buffer alignments,
multi-block tails, in-place encryption and exact copy and wipe bounds.

Arm GNU GCC 13.2.1, Unicorn 2.1.4, zero wait states, one-cycle multiply.
The model charges 2 cycles per single transfer, N+1 per multiple transfer
(plus 2 when popping PC), 4 for BL, 3 for taken branches and 1 for other
instructions. [Compact CSV](benchmarks/v020_m0.csv) and
[fast CSV](benchmarks/v020_m0_fast.csv) include a 32-cycle multiplier
estimate. No physical board timings are claimed.

The direct API peak includes in-place and NULL-work fallbacks. Both now
verify within the current frame. The old nested fallback reached 260 B.
Fast now uses 8 B (take) + 128 B (private, transform inlined) + 32 B
(map119) on its deepest path. Observed library peaks for seal, open,
open_work, open_private and open_take were 136/152/152/160/168 B on
Fast and 128/144/144/152/160 B on Compact. These exclude caller storage,
incoming stack arguments, interrupts, context and external buffers.
The normal Pico packet wrappers used 160/168/168 B on Fast and
152/160/160 B on Compact for open/work/private.

Both M0 builds passed 2,178 KATs, ABI checks and authentication rejection.
Stack regression cases include lengths 0, 1, 31, 32, 33, 64 and 1,024,
four alignments, both profiles, valid and invalid tags. The M0 core uses
only public loop and profile decisions and public address offsets. PC
and memory address traces matched for 16 inputs per profile. This is a
regression check. No formal or physical constant-time proof is claimed.

### Cortex-M4 and RV32

The integer-only Thumb-2 core retains physical words 0, 4, 8 and 12 in
r4-r7. Each row accesses three other words directly in the state. The
14 registers r0-r12 and lr cannot hold 16 words. No state spills to the
stack are required. Variable counts use register ROR instructions.

RV32 keeps the state in x10-x25. RV32IM_Zbb uses MUL and ROR, RV32IM
uses MUL and variable shifts, and plain RV32I expands the constant
product into a fixed shift/add sequence. The M4 Unicorn run checked
2,178 KATs including the opening variants and ABI. QEMU 8.2.2 ran 2,178
seal/open/rejection cases for each RV32 build (GCC 13.2.0, ILP32).

### Reproduction

Use the Python dependencies in tests/requirements.txt, the corresponding
GNU cross compilers and qemu-riscv32 on PATH. Use the same Python
environment for measurement as for make.

```sh
make clean && make m0
make test
make m0-fast
python3 -B tests/measure_m0.py build/m0
python3 -B tests/measure_m0.py build/m0-fast
make check-m4
make check-rv32
make check-rv32 PLAQUE256_RV_ARCH=rv32im
make check-rv32 PLAQUE256_RV_ARCH=rv32i
```

For CMake use a matching bare-metal toolchain and select one of
`-DPLAQUE256_CORTEX_M0=ON`, `-DPLAQUE256_CORTEX_M4=ON` or
`-DPLAQUE256_RISCV32=ON`. Optional settings are
`-DPLAQUE256_M0_FAST=ON` and `-DPLAQUE256_RV_ARCH=rv32i` (default
`rv32im_zbb`). Make also accepts `make PLAQUE256_CORTEX_M4=ON` and
`make PLAQUE256_RISCV32=ON`. Host C99, portable C99, ASan/UBSan and
Python passed both 1,089-record KAT sets. Python also checked 20
valid/invalid JSON fixtures. Each profile uses its own vectors.

The embedded M0 builds retain two-pass opening. Host builds keep the
64-byte SAVE_STATE snapshot.

## Still open

- Physical RP2040 cycle measurements for the `v0.2.0` map.
- A Cortex-M0 `SAVE_STATE` schedule that stays inside 168 B.
- Independent review. PractRand on the countdown permutation was not a clean
  pass in Experiment 163; that result still stands.
- Historical `v0.1.0` board tables in `README.md` and `SPEC.md` are unchanged.
