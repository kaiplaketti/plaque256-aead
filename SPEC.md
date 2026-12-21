# PLAQUE-256 / PLAKETTI-256 packet specification

This document fixes the eight-round ADD/XOR packet format used by experiments
157, 158 and 167. The C and Thumb-1 backends implement the same map. The Python
model is an independent executable description. All examples use public data.

## 1. Inputs and outputs

| Symbol | Meaning | Size in bytes |
|---|---|---:|
| K | key | 32 |
| N | public nonce, unique per encryption under K | 12 |
| A | associated data, authenticated and transmitted separately | a |
| M | plaintext | n |
| C | ciphertext | n |
| tag | detached authentication tag | 16 |
| S | internal byte array | 64 |

The one-shot interface accepts `0 ≤ a,n ≤ 2^32 − 1`. Every length below
counts bytes. Indexing starts at zero and slices exclude the end index.
`||` means concatenation. `LE32` and `LE64` encode unsigned integers in
little-endian order. XOR on byte strings acts byte by byte. The first 32
state bytes form the rate and the last 32 the capacity.

Seal returns the pair `(C, tag)`. Open returns M exactly when the recomputed
tag equals the supplied 16 bytes. Otherwise it returns failure. The KAT file
uses `CT = C || tag`. There is no implicit nonce, length header or AAD in CT.

## 2. The 512-bit map119 permutation

Read S as sixteen little-endian 32-bit words. Write them in row-major order
as `X[j,h]`, where j and h range from 0 to 3. In particular,
`S[4*(4*j+h):4*(4*j+h)+4] = LE32(X[j,h])`. Perform exactly eight rounds.
Serialize the final matrix in the same order.

All word products and sums are reduced modulo `2^32`. Shifts are logical.
Each T word is a cyclic binary de Bruijn sequence of order five. Its 32 cyclic
windows of width five contain each five-bit value once. Hexadecimal words
below are numeric values, in order from round 0 to round 7.

```text
T = [077cb531, fb98b520, a360ae4f, 65a9f710,
     98f95da0, 72df5310, ef89aca0, 05193adf]
phi = 9e3779b9
```

For word x, compute `m = (phi * x) mod 2^32`, then `i = floor(m / 2^27)`.
Define `L(r,x) = ROR32(T[r], i)`. Rotation by zero leaves its input unchanged.
The mask on the left shift in C keeps its count between 0 and 31.

### Row updates and routing

Round r uses the following four assignments in order on every row j. The
right side always uses the latest value. The row constants are decimal.

```text
(a, b, c, d) = X[j,0..3]
a = a XOR d XOR (65 + 4*r + j)
b = (b + L(r,a)) mod 2^32
c = c XOR b
d = d XOR L(r,c)
Y[j,0..3] = (a, b, c, d)
```

Route all sixteen outputs simultaneously, including after round 7.

```text
X_next[j,h] = Y[(j+h) mod 4, (h+1) mod 4]
```

This Feistel-style update uses addition, rotation and XOR with an additional
multiply for index selection. The C and assembly schedules group four rounds
at a time. Row numbering above is logical and applies to both schedules.

### Why the C implementation shifts the second pass by two rows

Let P map an output position to the source position read by the routing
step. All indices below are modulo 4. Since P(j,h) = (j+h,h+1), four
applications restore the column and add h + (h+1) + (h+2) + (h+3) = 4h+6
to the row. Thus **P⁴(j,h) = ((j+2) mod 4, h)** and P⁸ is the identity.
This describes the wiring alone, excluding the row arithmetic.

The C schedule leaves the words in their physical slots between passes.
Physical row j then represents logical row (j+2) mod 4. This shift commutes
with P, and the same row operation applies everywhere except for its row
constant. For rounds r = 4 through 7 the constant in slot j is therefore
`65 + 4*r + ((j+2) mod 4)`. Round 4 uses `83, 84, 81, 82`, and each
subsequent group adds four. The second pass restores the original layout
without a separate buffer shuffle.

The 155C Thumb-1 schedule compensates for P⁴ in the stores. Each word's
last write in a four-round pass targets the opposite half of the 16-word
state (row j moves to (j+2) mod 4). This cancels the two-row shift, so
the second pass can add 16 to each first-pass row constant. The C99
schedule instead shifts the row constants as shown above.

### Permutation test vector

For a zero input block the serialized 64 output bytes are

```text
64ee1a6160ccf50a30c59b33ff488f571c88c553ed5d669ee4293d4775d37dc7
f3301cb9d847f54111c551a3983cb1d969ded7dfc44cec82f19dc0643517f09f
```

## 3. Duplex processing

Define `step(d)` to XOR byte d into S[60], then replace all of S with
`map119(S)`. Every step invokes all eight rounds. The domain markers below
are hexadecimal bytes. `zeros(k)` means k zero bytes.

### Initialization and associated data

```text
S = ASCII("J7077-v2") || zeros(8) || N || zeros(4) || K
step(0x71)
step(0x72)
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

The eight literal prefix bytes are `4a 37 30 37 37 2d 76 32`. They preserve
wire compatibility with J7. There is no terminating zero in the literal.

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
step(0x77)
tag = S[32:48] XOR K[0:16]
```

The padding byte is always applied, including when input is empty or ends
on a 32-byte boundary. Then p is zero. The upper length bytes are zero for
this API. Sealing takes `5 + floor(a/32) + floor(n/32)` calls to map119.

## 4. API behavior

The format is independent of buffer placement and the local usage counter.

- Initialize a context with a key and an existing usage count. The local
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

### Context layout and ownership

Both layouts start with eight 32-bit key words and a 64-bit byte counter.
The standard context occupies 40 bytes. With `PLAQUE256_CTX_REPLAY` defined,
16 additional 32-bit words start at byte offset 40, for a total of 104 bytes.
Use `sizeof(plaque256_ctx)` or `PLAQUE256_CTX_BYTES` for the selected build.
Allocate a correctly aligned object. The context is private runtime storage
and has no wire encoding.

All translation units sharing a context must use the same profile. The
extended profile maps the public C names to distinct `plaque256_r_*` link
symbols. Keep each active context inaccessible to other calls, DMA,
interrupts and other cores. To obtain the documented stack savings, place
it outside the calling task's stack. Initialization clears the extended
replay area. `plaque256_forget` clears the entire selected context.

### Verify-first replay in experiment 167

For a nonempty ordinary open, save the 64-byte state immediately after
the associated-data transform marked `0x74`. Process the ciphertext and
check the entire tag. Only on success, use the saved state to produce
plaintext. For message length `n > 0`, process `floor((n - 1) / 32)` full
blocks and XOR the remaining 1–32 bytes with the current rate. No later
block consumes that state, so this second pass omits the last rate update
and finalization. The verification pass still performs both final transforms.

Clear the saved state after success or authentication failure. An empty
message still requires tag verification and has no plaintext replay.
This use of the term *replay* describes a second pass over stable input.
Network replay protection remains the caller's responsibility.

## 5. Board fixture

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

## Appendix A. Recorded RP2040 performance

These implementation measurements are informational. The wire format in
sections 1–5 is independent of CPU, clock frequency and memory placement.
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

## Appendix B. Historical release record (6fa17c1)

The following record describes commit `6fa17c1` before the overlap checks.
See [the buffer validation update](README.md#buffer-validation-update) for
the revised build sizes and the [experiment 167 guide](benchmarks/m0/README.md)
for the current profiles. The historical board tables in Appendix A are unchanged. The emulator checks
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
