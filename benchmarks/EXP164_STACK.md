# Experiment 164 · Cortex-M0 stack measurements

Source excerpt from the [v0.2.0 full audit](../cryptanalysis/EXP164_V020_FULL_AUDIT.md), section 7.2,
for [release c991cb8](https://github.com/kaiplaketti/plaque256-aead/tree/c991cb8).
These are reported emulator results. The physical Pico measurements use
Arm GCC 13.2.1 and the later Pico harness. The library source under
`src/` and `include/` is unchanged between the release and `4e39078`.
The harness and compiler differ, so the comparison does not isolate a
compiler-only effect. The Clang figures are overall peaks. The report
does not identify a corresponding packet-only peak for Clang.

## Excerpt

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

## Addendum (2026-12-22): IPA-VRP mechanism and `-fno-ipa-vrp`

The 176-byte Fast packet frame under GCC 15.2.1 is caused by GCC 15's
interprocedural value-range propagation (IPA-VRP) enlarging the
inlined `open_private` frame (`push {r4-r7, lr}` 20 B + `sub sp, #124`
+ `map119` 32 B = 176 B). GCC 13.2.1 gives 168 B without any change.
Adding `-fno-ipa-vrp` to the Fast image recipe in
`examples/pico/build_image.py` restores the budget under both
compilers; the Compact recipe is unchanged. Measured with
`make m0` / `make m0-fast` and `tests/test_m0.py` (Unicorn stack
watermarks, packet peaks open_msg / open_work / open_private):

| Compiler | Compact | Fast |
|---|---|---|
| GCC 13.2.1 | PASS, image 3932 B, peaks [152, 160, 160] | PASS, image 6524 B, peaks [160, 168, 168] |
| GCC 15.2.1 | PASS, image 3928 B, peaks [160, 160, 160] | PASS, image 6512 B, peaks [160, 168, 168] |

Instruction cost (GCC 15, AAD 16, Unicorn): `seal` identical;
`open_private` +3 instructions at 8/64/1024 bytes, stack 176 -> 168 B;
`open_msg` stack 168 -> 160 B. Alternatives that did not work:
`noinline` on `open_private` (184 B), source-level
`#pragma GCC optimize` (184 B). Of 21 flags tried, only
`-fno-ipa-vrp` (-4 B image) and `-fno-gcse` (+24 B) restored the
budget. The flag covers this repository's measurement-image recipe;
a user's own LTO recipe with GCC 15 and without the flag can still
produce the 176-byte frame, so the 168-byte bound remains
recipe-specific. Clang is unaffected and still exceeds the budget.
