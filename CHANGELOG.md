# Changelog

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
