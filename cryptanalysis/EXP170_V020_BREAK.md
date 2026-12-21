# Experiment 170 · Break attempts on PLAQUE-256 v0.2.0

Branch: `cursor/v020-break-170-7692` · Target: the `v0.2.0` countdown V2 permutation and duplex packet, not the `v0.1.0` `map119` core measured in Experiment 159. The large-sample 8- and 12-round audit is Experiment 164. This note only probes the reduced-round margin.

> **Research status.** These are the author's own tests on the public design. They are not an independent security certification. PLAQUE-256 remains experimental.

Reproducible harness: `cryptanalysis/koe170_v020_break.c`. Log: `cryptanalysis/koe170_v020_break.log`.

```sh
gcc -O3 -fopenmp -std=c11 -Wall -Wextra -o cryptanalysis/koe170_v020_break \
  cryptanalysis/koe170_v020_break.c -lm
./cryptanalysis/koe170_v020_break
```

The harness checks the published zero-input vectors, `100000` random inverse round-trips, and one Python KAT for each profile before any attack. That check passed.

## What was tried

| Attempt | Sample | Result |
|---|---:|---|
| Single-bit avalanche, rounds 1–8 | 512 input bits × 64 bases | Mean Hamming weight reaches ~256 at round 5 |
| Fixed input differences `w0` bit 0, `w0` MSB, `w8` bit 0 | `2^20` pairs per round, rounds 1–8 | Deterministic bits through round 3; none over the 4.5σ threshold at rounds 4–8 |
| Boomerang quartet, `Δ = 0x80000000` in `w0` | `2^18` random states, rounds 1–6 | Probability 1 at 1 and 2 rounds; 0 returns at rounds 3–6 |
| Output cubes, dimension 8, 12, 16 and 20 | 4 or 2 cubes | No zero-sum, including 1 round |
| Nonce reuse on the duplex | one key, shared 7-byte prefix | Prefix ciphertext matches; the first changed byte is the plaintext XOR; tags differ |
| Tag bit flip | recomputed tag | The flipped tag does not match |
| Length grid, normal profile | all AAD and message lengths 0..31 | 0 pairs with the same ciphertext and tag |
| `normal` vs `extra_safe` | 256 random keys | 0 equal tags |
| AAD-only vs message-only | same 256 keys, 16-byte string | Mean tag Hamming distance 64.44 / 128 |
| Nonce bit 0, empty-message tag | `2^18` keys, 1–6, 8 and 12 rounds per step | No tag bit over 4.5σ |
| Long zero-plaintext keystream | `2^18` bytes, 8 and 12 rounds | Byte χ² inside noise (`z = -0.54` and `-1.54`, df 255) |

The 4.5σ threshold for a bit is `4.5 / (2 sqrt(N))`.

## Reduced-round permutation

A one-round single-bit difference does not diffuse into the whole state. For `2^20` pairs:

| Rounds | Constant-bias output bits | Notes for `w0` MSB |
|---:|---:|---|
| 1 | 416 | 13 words fixed, including a copy of the input MSB |
| 2 | 128 | four words fixed: `w3`, `w8`, `w11`, `w15` |
| 3 | 32 | `w15` still has bias 1/2 |
| 4–8 | 0 above 4.5σ | largest `|p-0.5|` about 0.0017, threshold 0.0022 |

The boomerang is stronger than the marginal bit bias. With `Δ` equal to the high bit of word 0, all `2^18` quartets returned that exact 512-bit difference after 1 round and after 2 rounds. Python recomputed 1,000 of those quartets independently and agreed. At 3, 4, 5 and 6 rounds the same quartet returned 0 times. A random 32-bit return would be expected about `0.0001` times in this sample, so the two-round probability is a structural property, and the three-round sample shows no leftover of it.

That is a break of a 1-round or 2-round reduced permutation. It is not a break of the `v0.2.0` packet. `normal` runs 8 rounds inside every `step`, and `extra_safe` runs 12. The naked-permutation signal is gone by round 3, four rounds before the shortest full step of the 8-round profile. The full step also chains several permutations (`0x71`, `0x72`, `0x74`, `0x76`, `0x77` for an empty packet), which is why the AEAD tag differential stays inside noise even when each step is cut to one or two rounds.

## Full profiles

No tested attack produced a forgery, a cross-profile collision, a cube zero-sum, or a keystream byte bias on the 8-round or 12-round packet.

Nonce reuse still leaks a shared plaintext prefix, because the duplex writes ciphertext back into the rate. After the messages differ, the tags differ. That is a misuse property of this construction, not a nonce-respecting forgery.

## Margin

Against the attacks in this run, the 8-round profile has a gap of at least four rounds after the last positive permutation distinguisher (the round-3 constant word, and the round-2 probability-1 boomerang). The 12-round profile is the same permutation with four further rounds. This does not rule out a higher-order, related-key or boomerang-switch attack that was not tried here.
