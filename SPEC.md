# PLAQUE-256 / PLAKETTI-256 packet specification

This document fixes the `v0.4` packet format. The default `normal` profile
uses eight countdown rounds. The `extra_safe` profile uses twelve. The Python
model (`ref/plaque256_ref.py`), the portable C99 library and the Cortex-M0
Compact, Cortex-M0 Fast, Cortex-M4 and RV32 back ends in `src/` implement this
map. The SUPERCOP wrappers under `supercop/` pin copies of the same C99 sources.
The `v0.3.0` and `v0.2.0` formats are preserved at the git tags of the same
name and their vectors in `vectors/*_v030_*` and `vectors/*_v020_*`.
All examples use public data. Historical `v0.1.0` board measurements remain
in the appendices.

Changes from `v0.3.0`: the `a` and `c` assignments of the row update
(section 2, selected as candidate `V04_Y2` in
`cryptanalysis/V04_CANDIDATE_EVAL.md`) and the domain literals `PLQ4-n08` /
`PLQ4-x12` (section 3). Routing, constants, pre-mix, padding, domain markers,
tag and call counts are unchanged.

Changes from `v0.2.0` to `v0.3.0`: routing order (section 2), domain literals (section 3),
one permutation call in initialization (no `step(0x72)`), one permutation
call in finalization (no `step(0x77)`), and a 32-byte tag
`S[32:64] XOR K[0:32]`. The round function, constants, pre-mix, padding and
the domain markers `0x71`, `0x73`–`0x76` are unchanged.

## 1. Inputs and outputs

| Symbol | Meaning | Size in bytes |
|---|---|---:|
| K | key | 32 |
| N | public nonce, unique per encryption under K | 12 |
| A | associated data, authenticated and transmitted separately | a |
| M | plaintext | n |
| C | ciphertext | n |
| tag | detached authentication tag | 32 |
| S | internal byte array | 64 |

The one-shot interface accepts `0 ≤ a,n ≤ 2^32 − 1`. Every length below
counts bytes. Indexing starts at zero and slices exclude the end index.
`||` means concatenation. `LE32` and `LE64` encode unsigned integers in
little-endian order. XOR on byte strings acts byte by byte. The first 32
state bytes form the rate and the last 32 the capacity.

Generic sizes (not a security proof): the capacity is `c = 256` bits, so
generic attacks on the inner state of a duplex with an ideal permutation are
bounded by the birthday bound of about `2^(c/2) = 2^128` permutation calls
(128-bit generic collision resistance of the inner state). The key is 256
bits. These are generic bounds for an ideal permutation. They make no
statement about the PLAQUE-256 permutation itself, whose analysis is limited
to the tests in `CRYPTANALYSIS.md` and `cryptanalysis/`.

Seal returns the pair `(C, tag)`. Open returns M exactly when the recomputed
tag equals the supplied 32 bytes. Otherwise it returns failure. The KAT file
uses `CT = C || tag`. There is no implicit nonce, length header or AAD in CT.

## 2. The 512-bit V2_C countdown permutation

Read S as sixteen little-endian 32-bit words. Write them in row-major order
as `X[j,h]`, where j and h range from 0 to 3. In particular,
`S[4*(4*j+h):4*(4*j+h)+4] = LE32(X[j,h])`. The `normal` profile performs
eight rounds with countdown index `r = 7,6,5,4,3,2,1,0`. The `extra_safe`
profile performs twelve rounds with `r = 11,10,9,8,7,6,5,4,3,2,1,0`.
In both cases `r = R−1, …, 0`. Serialize the final matrix in the same order.

All word products and sums are reduced modulo `2^32`. Shifts are logical.
Each T word is a cyclic binary de Bruijn sequence of order five. Hexadecimal
words below are numeric values. Round `r` selects `T[r mod 8]`.

```text
T = [077cb531, fb98b520, a360ae4f, 65a9f710,
     98f95da0, 72df5310, ef89aca0, 05193adf]
phi = 9e3779b9
```

### Initialization pre-mix

Immediately after the 64-byte state is loaded, and before
`step(0x71)`, apply the eight-word ARX pre-mix for every `k` in `0..7`:

```text
w[k] = (w[k] + ROR32(w[k+8], 13)) mod 2^32
```

The pre-mix is part of initialization. It is not repeated inside later
`map119` calls.

### Row updates and routing

Round `r` uses the `v0.4` assignments in order on every row `j`. The right
side always uses the latest value. The row constants are decimal.
`rc = 65 + 4*r + j` and `k_{r,j} = T[r mod 8] + phi * rc`.
The rotation index is `i(x) = floor(((phi * (x XOR rc)) mod 2^32) / 2^27)`.
`REV32(x)` reverses the four bytes of the 32-bit word x.

```text
(a, b, c, d) = X[j,0..3]
s   = (d + c) mod 2^32
L_a = ROR32((k_{r,j} + s) mod 2^32, floor(((phi * ((s + rc) mod 2^32)) mod 2^32) / 2^27))
a   = (a + L_a) mod 2^32
L_b = ROR32((k_{r,j} + a + d) mod 2^32, i(a))
b   = (b + L_b) mod 2^32
c   = (c + REV32(b) + a) mod 2^32
L_d = ROR32((k_{r,j} + c + a) mod 2^32, i(c))
d   = d XOR L_d
Y[j,0..3] = (a, b, c, d)
```

The row is invertible: `d` follows from the outputs `(a, c, d)`, then
`c_in = c - REV32(b) - a`, then `b_in`, then `a_in = a - L_a(c_in, d_in)`.

`v0.3.0` used `a = a XOR d XOR rc` and `c = c XOR b`, with the same `b` and
`d` assignments.

Route all sixteen outputs simultaneously after every round, including the
last countdown round `r = 0`. With word index `i = 4*j + h`, the routed word
`i` is the row-update output word `ORDER[i]`:

```text
W_next[i] = Y_flat[ORDER[i]]   for i = 0..15, where Y_flat[4*j+h] = Y[j,h]
ORDER = (7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9)
```

`v0.2.0` used `ORDER = (1, 6, 11, 12, 5, 10, 15, 0, 9, 14, 3, 4, 13, 2, 7, 8)`,
that is `X_next[j,h] = Y[(j+h) mod 4, (h+1) mod 4]`.

### Permutation test vectors

These vectors apply the countdown permutation only. They do not include the
initialization pre-mix. For a zero input block the serialized 64 output bytes
are:

`normal` (8 rounds):
```text
550d873385d326581ba1244f692dec82d96f5ef35177d8a382cbd879530951c6
ada87a260119ab5a9ad9648fbc573ad00ee83af5b9bce7aaeefd6d1a1585c353
```

`extra_safe` (12 rounds):
```text
e9f8a6b58191595e7c09fe1811be615c83cf07304753b9a855b64da28fbc7abb
97560e1d0553fc6cd0210d5ae020d712abd8179ef6055b99f2ababe8191a2af2
```

## 3. Duplex processing

Define `step(d)` to XOR byte d into S[60], then replace all of S with
the profile permutation. Every step invokes either eight or twelve countdown
rounds. The domain markers below are hexadecimal bytes. `zeros(k)` means k
zero bytes.

| Profile | Rounds | Domain literal | Literal bytes |
|---|---:|---|---|
| `normal` | 8 | `PLQ4-n08` | `50 4c 51 34 2d 6e 30 38` |
| `extra_safe` | 12 | `PLQ4-x12` | `50 4c 51 34 2d 78 31 32` |

### Initialization and associated data

```text
S = ASCII(domain) || zeros(8) || N || zeros(4) || K
pre-mix: w[k] += ROR32(w[k+8], 13) for k = 0..7
step(0x71)
S[32:64] ^= K
p = 0
for byte u in A:
    S[p] ^= u
    p += 1
    if p == 32:
        step(0x73)
        p = 0
S[p] ^= 0x01
step(0x74)
```

The eight literal prefix bytes select the profile. There is no terminating
zero in either literal. The default profile is `normal`. In the C API,
`extra_safe` is selected by `plaque256_init_extra_safe` or
`plaque256_init_ex(..., 12)`.

### Message

```text
p = 0
for j in 0 .. n-1:
    sealing: C[j] = S[p] XOR M[j]
    opening: M[j] = S[p] XOR C[j]
    S[p] = C[j]
    p += 1
    if p == 32:
        step(0x75)
        p = 0
```

Only the line for the selected direction is executed. On opening, retain
the original ciphertext byte for the state update even when working in place.
A first pass that only verifies the tag can skip computing M.

### Finalization

```text
S[p] ^= 0x01
S[32:64] ^= K
S[32:40] ^= LE64(a)
S[40:48] ^= LE64(n)
step(0x76)
tag = S[32:64] XOR K[0:32]
```

The padding byte is always applied, including when input is empty or ends
on a 32-byte boundary. Then p is zero. The upper length bytes are zero for
this API. Sealing takes `3 + floor(a/32) + floor(n/32)` calls to the
profile permutation. The state is not used after the tag is output.

## 4. API behavior

The format is independent of buffer placement and the local usage counter.

- Initialize a context with a key, an existing usage count and a profile.
  The stored round count is 8 or 12. `-DPLAQUE256_DEFAULT_ROUNDS=12`
  changes the default. `-DPLAQUE256_ONLY_NORMAL` or
  `-DPLAQUE256_ONLY_EXTRA_SAFE` restricts profile selection at initialization. The local
  byte budget is `2^50 − 1`. A successful seal or open adds a+n once.
  A failed call does not increment the count. The budget is an implementation
  limit. It does not quantify security or manage nonces or replay.
- Keep the inputs stable throughout a call. Exact in-place operation is
  allowed for src and dst. Seal, open, open_work and open_private reject
  partial overlap with −2 before writing output or updating the byte count.
  Private open also checks dst against the context, nonce, AAD and tag,
  including on the in-place fallback. Take rejects any source overlap
  with its work buffer and returns NULL. All other regions,
  including the context, must be disjoint. The caller must enforce this
  precondition even if a particular overlap is not checked at runtime.
  Empty byte ranges never overlap. Use a properly aligned context object,
  never a packed member or a pointer into unaligned byte storage.
- The ordinary open authenticates before writing plaintext and replays
  nonempty messages after success. Work mode uses a private n-byte staging
  area and copies only on success. Its used bytes are cleared on success
  or authentication failure. A null workspace with capacity zero selects
  the ordinary open.
- Private mode writes tentative data directly into an exclusive destination.
  If src equals dst it uses the ordinary open. Take mode requires a non-null
  disjoint private buffer of at least n bytes and returns that pointer only
  on success. Keep all tentative data inaccessible until verification.
- Integer return values are 0 for success, −1 for authentication failure
  and −2 for detected argument or quota errors. Authentication failure
  clears n destination bytes, including in-place ciphertext. Discard output
  after any error. Take returns NULL for either error. Forget clears the
  context. Reinitialize it before further use.

## 5. Archived v0.1.0 board fixture

This packet predates V2_C. Use the v0.4 vectors `vectors/LWC_AEAD_KAT_256_96_v040_normal.txt`,
`vectors/LWC_AEAD_KAT_256_96_v040_extra_safe.txt` and `vectors/wycheproof_plaque256_v040.json`
for interoperability (`python3 -B vectors/check.py` verifies them).

The original 8-byte packet from experiment 158 is record 12 of
[the compatibility vectors](vectors/experiment_158.txt). Its values are hex.

```text
Key   = 0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9a
Nonce = 03203d5a7794b1ceeb082542
AD    = 01080f161d242b323940474e555c636a
PT    = 0b2a496887a6c5e4
C     = aa83e86a0eedf22a
Tag   = a1c2160458b2f77113f364ffd4cbc505
```

## Appendix A. Recorded v0.1.0 RP2040 performance

These implementation measurements are informational. The wire format in
sections 1–4 is independent of CPU, clock frequency and memory placement.
The original Raspberry Pi Pico ran at 125 MHz with software implementations,
16-byte AAD and 16-byte tags. Values are minimum cycles across 64 repetitions
with warm XIP, calibrated SysTick overhead removed and separately available
initialization excluded. Ascon and ChaCha20-Poly1305 include their per-packet
key handling.

### Experiment 157 · seal / open

| Implementation | 8 B | 64 B | 1,024 B | Linked bytes |
|---|---:|---:|---:|---:|
| PLAQUE-256 155C | 5,335 / 5,436 | 7,101 / 7,384 | 36,141 / 67,857 | 2,348 |
| Ascon-AEAD128, ascon-c ARMv6-M | 7,669 / 7,698 | 14,045 / 14,121 | 111,065 / 111,921 | 2,732 |
| ChaCha20-Poly1305 IETF, Monocypher | 15,288 / 15,483 | 19,315 / 19,510 | 154,495 / 154,690 | 3,276 |
| AES-256-GCM, BearSSL-based | 33,285 / 33,545 | 54,083 / 54,343 | 578,423 / 578,683 | 4,880 |

Source data for [experiment 157](benchmarks/rp2040_157.csv) includes both directions.
Ascon-AEAD128 uses a 16-byte key and nonce. The others use a 32-byte key
and a 12-byte nonce.

### Experiment 158 · open

| XIP function | 8 B | 64 B | 1,024 B | Stack at 1,024 B | Extra work at 1,024 B | AES cycles / cycles at 1,024 B |
|---|---:|---:|---:|---:|---:|---:|
| 157 open, control | 5,436 | 7,384 | 67,857 | 320 B | 0 B | 8.53× |
| 158 open | 8,590 | 12,000 | 67,530 | 168 B | 0 B | 8.57× |
| 158 open_work | 5,766 | 7,670 | 39,980 | 160 B | 1,024 B | 14.47× |
| 158 open_private | 5,500 | 7,166 | 35,396 | 160 B | 0 B | 16.35× |
| AES-256-GCM | 33,545 | 54,343 | 578,683 | 628 B | 0 B | 1.00× |

[Experiment 158](benchmarks/rp2040_158.csv) timed opening only. The table
uses stack watermarks, excluding caller buffers, context and interrupts.
At 1,024 bytes, `open_private` takes 35,396 cycles = 3.62 MB/s (283.168 µs) at
125 MHz with 160 B stack and 0 B extra workspace, matching the speed of 155C
sealing (36,141 cycles = 3.54 MB/s). The last column is a calculated ratio
of warm minima from this run. The
packet image with three opening paths used 4,020 bytes. The two builds
use the same packet format. Their exposed functions and buffer policies differ.

## Appendix B. Archived v0.1.0 release record

The following record describes commit `6fa17c1` before the overlap checks.
See [the buffer validation update](benchmarks/BENCHMARKS.md#buffer-validation-update) for
the revised build sizes. The
historical board tables in Appendix A are unchanged. The emulator checks
instructions and stack watermarks, not clock cycles; physical board cycles
remain those recorded in Appendix A.

| Field | Final result |
|---|---|
| Source revision, compiler and flags | Commit `6fa17c1bfce9f71d7908eb6f8c2804069af35a08`. Host `cc` (GCC 16.2.0): `-O2` and `-DPLAQUE256_PORTABLE`, ASan/UBSan `-O1 -fsanitize=address,undefined -fno-sanitize-recover=all`. ARM: `arm-none-eabi-gcc` 13.2.1, `-Os -mcpu=cortex-m0 -mthumb -ffreestanding -frename-registers -fno-tree-loop-distribute-patterns` |
| KAT corpus digest and case count | `LWC_AEAD_KAT_256_96.txt` (1,089 cases) SHA-256 `2f2f8436c5499572bc0c460eab36553c288078bdf2be675628c0293ac141cace`; `experiment_158.txt` (14 cases) SHA-256 `1d2d11b2736b811d31d8364df2b950f505d5328acf317008bdbb4c77fee777f8` — 1,103 cases total |
| C99, Python and Thumb-1 agreement | 100 % (1,103 / 1,103 vectors): Python `ref/plaque256_ref.py` model, native and portable C99 (`make test`), and Cortex-M0 Thumb-1 assembly in Unicorn (`make m0`) produce identical CT and tag; zero-input `map119` = `64ee1a61...517f09f` |
| Sanitizer and edge-case reports | 0 reports; 504 length/alignment combinations plus API/quota/wiping/rejection checks pass under normal, portable and ASan+UBSan builds; Thumb-1 stack writes: `map119` 32 B; `library.elf` seal 136 B, open 144 B, open_work 168 B, open_private 152 B. Flash (`text`): `library.elf` 4,576 B, `measured.elf` 4,020 B (`perm.o` 696 B) |
| Board, clock, firmware digest and raw log | Physical board not re-run (clock 125 MHz figures in Appendix A are historical). Unicorn `measured.bin` (4,020 B) SHA-256 `8a04c948aaa9e5fc8b24a437d2a09f768716e1397c069f714c35dfbd5fe31fb6` — identical to the experiment 158 golden image |
| Review scope and report | Independent security review still pending; automated suite covers format, KAT, API, rejection, memory and ABI only |

The cycle columns below cannot be filled from Unicorn, which is not
cycle-accurate. Instead, the table gives retired Thumb instruction counts from
`library.elf` (`make m0` setup, 16 B AAD, `init` excluded), and stack watermarks
measured in the same runs. Board cycles for 8 / 64 / 1,024 B are unchanged from
Appendix A (for example PLAQUE-256 155C seal/open 5,335/5,436, 7,101/7,384 and
36,141/67,857, and experiment 158 `open_private` at 1,024 B = 35,396 cycles =
3.62 MB/s with 160 B stack, on par with sealing).

| Message bytes | Seal instr. | Open instr. | Work instr. | Private instr. | Stack bytes by method (S / O / W / P) |
|---:|---:|---:|---:|---:|---|
| 8 | 4,087 | 6,497 | 4,345 | 4,129 | 136 / 144 / 168 / 152 B |
| 64 | 5,399 | 9,183 | 5,803 | 5,433 | 136 / 144 / 168 / 152 B |
| 1,024 | 27,239 | 52,413 | 30,283 | 27,273 | 136 / 144 / 168 / 152 B |

[Build and measurement guide](README.md) · [Python reference](ref/plaque256_ref.py)
