# PLAQUE-256 v0.2.0 roadmap

Branch: `v0.2.0-dev`. This note records the `v0.2.0` packet implementation
that follows Experiment 163. It is a development record, not a security
certification.

## Landed on this branch

- Experiment 161–163 notes, including the V2_C countdown verification in
  `cryptanalysis/EXP163_V2C_COUNTDOWN.md`.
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

## Verification

`make clean && make test` passed on this branch:

- Python model: 1,089 + 1,089 LWC records and 20 Wycheproof cases.
- Native C99, `-DPLAQUE256_PORTABLE`, and ASan/UBSan: 504 length/alignment
  combinations plus both 1,089-record corpora.
- Python and C99 ciphertexts and tags match on every checked case.

`make m0` also passed in Unicorn:

- Thumb-1 `map119` matches the `v0.2.0` zero-input vectors for 8 and 12 rounds.
- 2,178 KAT records, both profiles, all seven API entry points.
- Cortex-M0 stack writes: `map119` 20 B; `library.elf` seal 124 B, open 140 B,
  open_work 152 B, open_private 152 B, open_take 168 B.
- The measured packet image used 164 / 168 / 160 B for open / work / private.

The Cortex-M0 Makefile build keeps the two-pass open. Host `SAVE_STATE` adds a
64-byte snapshot; with the current C frames that snapshot pushes the M0
`open` watermark above 168 B, so the embedded build leaves it off. Ciphertext
and tags are identical either way.

## Still open

- Physical RP2040 cycle measurements for the `v0.2.0` map.
- A Cortex-M0 `SAVE_STATE` schedule that stays inside 168 B.
- Independent review. PractRand on the countdown permutation was not a clean
  pass in Experiment 163; that result still stands.
- Historical `v0.1.0` board tables in `README.md` and `SPEC.md` are unchanged.
