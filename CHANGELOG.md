# Changelog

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
  [README](README.md#physical-pico-measurements--v030).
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
  [Performance estimates](README.md#cortex-m0-estimates) use emulated
  instruction traces. The archived Pico results and paper cover v0.1.0.
