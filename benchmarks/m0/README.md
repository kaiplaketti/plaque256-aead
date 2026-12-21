# Experiment 167 on Cortex-M0

The [comparison CSV](experiment167.csv) covers the rebased experiment 165
(`33efc7a`, old) and experiment 167 (new). Both runs used Arm GCC 13.2.1,
Unicorn 2.1.4, aligned buffers and 16 bytes of AAD. The model sums Thumb
instruction costs with zero memory wait states and a one-cycle multiplier.
It excludes key initialization. Physical Pico timings will depend on code
placement, flash cache state and the board.

## Reproduce the current packet rows

Run from the repository root on Linux or WSL with the Arm GNU toolchain.
Use a fresh build directory after switching versions or context profiles.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r tests/requirements.txt 'capstone>=5,<6'
make test m0
python3 -B tests/test_stack167.py
python3 -B tests/test_blocks.py
python3 -B tests/test_replay.py
python3 -B benchmarks/m0/variants.py
python3 -B benchmarks/m0/test_ops.py
python3 -B benchmarks/m0/arm.py > build/metrics.csv
cmp build/m0/measured.bin build/lab/3/measured.bin
arm-none-eabi-size build/m0/library.elf build/m0/measured.elf
```

All four variants use the extended context and grouped copies. Variant 0
recomputes initialization. Variant 1 saves the state after AAD. Variant 2
also skips the final rate update during replay. Variant 3 uses word XOR
for the aligned tail and is the Pico default. Variant 0 is a control within
this experiment. The historical baseline is a separate build.

Select `variant=3`, `offset=0` and `cycles_mul1` in `build/metrics.csv` to
compare against `path=pico` and `new_cycles` in the archived CSV. The
`cycles_mul32` column models a 32-cycle multiplier. The script runs both
models from the same instruction trace. Direct API cycle counts and the
older build are archived separately from this regeneration procedure.

## Reading the comparison

- `api` calls the library ELF directly. `pico` runs the packet adapters from
  the measured ELF in the emulator. These use different link settings.
- `bytes` is the payload length. The two cycle columns count modeled cycles
  per call. The two stack columns report bytes below the entry stack pointer.
- `fallback` calls `open_work` with NULL and zero capacity. `inplace` calls
  `open_private` with identical source and destination. Both authenticate
  before producing plaintext. `seal_inplace` uses identical buffers for seal.

## Opening stack checks

The separate stack test observed the following maximum writes in bytes
over 1,936 calls, including valid tags and rejection. It uses two fill
patterns and checks that the 64-byte replay area is cleared. Interrupt
frames, context storage, user buffers and workspace are outside this count.

| Route | Direct library | Packet wrapper |
|---|---:|---:|
| Default open | 136 | 160 |
| Work with scratch | 136 | 160 |
| Private, separate output | 128 | 152 |
| Work without scratch | 136 | 168 |
| Private, in place | 136 | 160 |
| Take | 144 | No wrapper |

The 104-byte context must be private and outside the task stack to obtain
these stack savings. The largest wrapper case uses 168 + 104 = 272 bytes
for stack and context combined. Allow additional memory for the packet,
interrupts and any workspace. See the [API contract](../../SPEC.md#4-api-behavior)
and [Pico instructions](../../README.md#raspberry-pi-pico-example).
