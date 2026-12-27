# Changelog

## v0.4.0 — unreleased (branch v0.4-dev)

**Breaks v0.3.0 wire compatibility.** v0.4.0 packets and tags do not
interoperate with v0.3.0 or earlier. The C API and ABI are unchanged.

- New row update (candidate `V04_Y2`, selected in
  [cryptanalysis/V04_CANDIDATE_EVAL.md](cryptanalysis/V04_CANDIDATE_EVAL.md)
  section 11): `a += ROR32(k + d + c, ((d + c + rc) * phi) >> 27)` and
  `c += REV32(b) + a`; the `b` and `d` assignments, routing, constants,
  pre-mix, padding, domain markers and tag are unchanged.
- New domain literals `PLQ4-n08` and `PLQ4-x12`.
- New vectors `LWC_AEAD_KAT_256_96_v040_normal.txt`,
  `..._v040_extra_safe.txt` (1,089 each) and `wycheproof_plaque256_v040.json`
  (20 cases). The v0.3.0 and v0.2.0 vectors remain for those releases.
- Cortex-M0 Compact, Cortex-M0 Fast, Cortex-M4 and RV32 back ends implement
  the new row. Every Cortex-M assembly return clears `r1..r3` and `ip`, and
  `lr` where the function returns with `pop {pc}`.
- RV32 is now built and tested locally (rv32im_zbb, rv32im, rv32i under
  qemu-riscv32). `tests/test_rv32.c` now checks the full 32-byte tag.
- SUPERCOP wrappers `plaque256v40normal` / `plaque256v40extrasafe` replace
  `plaque256v30*`.
- Packet image limits for the RP2040 checks: Compact 4,150 B, Fast 6,700 B.
- [benchmarks/rp2040_v040.csv](benchmarks/rp2040_v040.csv): 96 Raspberry
  Pi Pico records of the final PLQ4 images (Compact 3,884 B and Fast 6,404 B,
  normal and extra_safe, peak stack 168 B), all VERIFY, goals and RESULT
  checks PASS; made with the new `benchmarks/pico_csv.py`. Warm XIP
  `open_private` at 1,024 B normal: Compact 61,283 cycles (v0.3.0: 52,498),
  Fast 52,452 (39,607). See
  [benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md#physical-pico-measurements--v040).
- `examples/pico/build_image.py` recognises the four measured v0.4.0
  packet images (GOLDEN per build and profile).
- `tests/test_pico.py` expects the v0.4.0 banner and stops at the serial
  wait of `examples/pico/main.c`.
- The research selectors (`PLAQUE256_V04`, `src/v04/`) and the rejected
  V04_Y1 and V04_Y2_XOR cores are removed.
- No security claim is made.

## v0.3.0 — 2026-12-24

**Breaks v0.2.0 ABI and wire compatibility.** v0.3.0 packets and tags do
not interoperate with v0.2.0 or v0.1.x. Rebuild every endpoint and select
the same profile at both ends.

- The detached tag is now 32 bytes (`S[32:64] XOR K[0:32]`,
  `PLAQUE256_TAG_BYTES = 32`). Callers must provide 32-byte tag buffers.
- Locked the `g2_best` routing between rounds,
  `ORDER = (7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9)`
  (`new[i] = old[ORDER[i]]`).
- New domain literals `PLQ3-n08` (normal, 8 rounds) and `PLQ3-x12`
  (extra_safe, 12 rounds).
- Option A: one permutation call for initialization (`step(0x71)`, no
  `step(0x72)`) and one for finalization (`step(0x76)`, no `step(0x77)`).
  A packet now uses `3 + floor(a/32) + floor(n/32)` permutation calls.
  The round function, constants, pre-mix, zero words and padding are
  unchanged.
- New vectors: `LWC_AEAD_KAT_256_96_v030_normal.txt` and
  `..._v030_extra_safe.txt` (1,089 each) and `wycheproof_plaque256_v030.json`
  (20 cases). The v0.2.0 vectors remain for the archived v0.2.0 release
  and paper.
- Optimized assembly for the locked parameters:
  - Cortex-M0 Compact writes each row straight into its routed slot:
    `map119` 1,015 instructions at R = 8 (was 1,169), `perm.o` 316 B,
    packet image 3,804 B, peak stack 164 B.
  - Cortex-M0 Fast carries all four C words in registers between rounds:
    805 instructions at R = 8 (v0.2.0: 819), `perm.o` 2,524 B, packet image
    6,340 B, peak stack 168 B. `plaque_block` is 10 B smaller.
  - Cortex-M4 unrolls all twelve rounds with immediate round constants and
    no half swaps: 719 / 1,096 instructions at R = 8 / 12 (was 847 /
    1,263), `perm.o` 4,252 B.
  - Instruction counts are Unicorn traces; the RV32 back end was not built
    or tested locally.
- [benchmarks/rp2040_v030.csv](benchmarks/rp2040_v030.csv): 96 Raspberry
  Pi Pico records (Compact and Fast, normal and extra_safe), all VERIFY,
  goals and RESULT checks PASS. See
  [benchmarks/BENCHMARKS.md](benchmarks/BENCHMARKS.md#physical-pico-measurements--v030).
- `tests/test_pico.py` expects the v0.3.0 firmware banner.
- SUPERCOP wrappers `plaque256v30normal` and `plaque256v30extrasafe`
  replace the v0.2.0 `plaque256v20*` wrappers: `CRYPTO_ABYTES 32` and
  pinned v0.3.0 C99 sources. `make supercop` checks them against the v030
  vectors.
- [CRYPTANALYSIS.md, section 8](CRYPTANALYSIS.md#8-v030-routing-final-and-initialization-experiments)
  summarizes the v0.3.0 routing, final and initialization experiments.
  They make no security claim.

## v0.2.0 — 2026-12-21

- Introduced V2_C with a one-time initialization pre-mix, countdown rounds
  and distinct domains for `normal` (8 rounds) and `extra_safe` (12 rounds).
- Changed the packet format and context layout. Rebuild applications and
  select the same profile at both endpoints. Keep v0.1.x packets separate.
- Added explicit profile initialization, 2,178 known-answer vectors and
  20 additional Python cases.
- Added Cortex-M0 Compact and Fast builds, Cortex-M4 and RV32 backends.
  [Performance estimates](benchmarks/BENCHMARKS.md#cortex-m0-estimates) use emulated
  instruction traces. The archived Pico results and paper cover v0.1.0.
