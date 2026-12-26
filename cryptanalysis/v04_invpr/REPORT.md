# PLAQUE-256 v0.4.0 (V04_Y2): `inv` R = 4 PractRand FAIL follow-up `v04_invpr` – results

Preregistration `PREREG.md` and code `istream.c`, `run_all.sh` (commit
`4363d1a`, before the full run), branch `v0.4-inv-practrand`.
Run: `./cryptanalysis/v04_invpr/run_all.sh`, 2026-12-26T18:17:09Z –
20:17:36Z, exit code 0; PractRand 0.96, gcc 13.3.0.
Seeds: SEED1 `0x7630346900000001`, SEED2 `0x7630346900000002` (bases `s1`,
`s2`); `orig` has no seed (v04_night constants).
Logs in `logs/` (not in git), sha256:

| File | sha256 |
|---|---|
| `start.txt` | `7105cf573d3ab0813813be9aeaf6ab4d74ce5e5ef9602ebf66b8ee6f6e84744e` |
| `selftest.txt` | `8ce86bd4ff0372b6d3ab42eb7052325fc385c3a8b7bb199173eb4077a6e2a684` |
| `j2_list.txt` | `4f1128fc8451377fc1614f8573edd6cdfb998889d027f4af74cd666597d44069` |
| `j1_orig_p0.txt` | `1ea5e4bcd0336083afed6a64d8b36dec3c8209245f35fb97dbf5d2e9e1d7e588` |
| `j1_orig_p4.txt` | `4335623791f1707701c9d6d2de280a95f9b7e0ae111a28fda80250e1f0f5d22e` |
| `j1_orig_p8.txt` | `06b0e6d33821551bd77c8cc1706845707f74a5131cacfa97c910dbaaf5f46671` |
| `j1_orig_p12.txt` | `8d10b072c097a90b9405419c8b58d36a163e85c9dc68784b888c699d1ee31320` |
| `j1_s1_p0.txt` | `5d02700beb8d03623356694b0d3f27a984824f67331dfb5bdd7debc086f3d824` |
| `j1_s1_p4.txt` | `6012f60fb7938c2fbc7ef16d593def56344bf40a4bd5268b21bbc49c33e92c43` |
| `j1_s1_p8.txt` | `cf951637757d5e3af06ff24546a602089bd0d419a6cd8d9bc20bc4a3c4153076` |
| `j1_s1_p12.txt` | `665231fe5214c37965c6d11e4297e7f86b65b9b83429961ba4d93c07847a8d48` |
| `j1_s2_p0.txt` | `16a543019fb61e76d6f8404d6997cf2f329e231d0cab76313b4eb8eb30f6bda2` |
| `j1_s2_p4.txt` | `1b1727d0b52e7f090da1f324804c3bd88b0929c1cb8b65a21cf7a5deff899e13` |
| `j1_s2_p8.txt` | `602019c1a3f82c22e5f4525d5572bc042d4e5162fa505755ce5192b28f93fbcc` |
| `j1_s2_p12.txt` | `53c72a3ac2a3e43400cebd7bfab1716ee2a8b9ba0aac357c948fd71bc298f683` |
| 192 files `j2_*_w*.txt`, concatenated in `ls` order | `61cfa3d12d6141309b75e784956ed3827bf80adbb04a1175536e78742e31a13f` |

These are statistical test results on the keyless inverse permutation with
structured counter inputs; the inverse is not used by the AEAD mode. **They
are not an attack and not a security proof.**

## 1. Errors and limitations (first)

- No run failed; J0 PASS: `ref_check` REF4 / REF5 / REF8, `orig` P = 0 state
  equal to v04_night `state_i`, first 64 MiB of `istream orig 0 4`
  byte-identical to `v04_night/stream inv 4`.
- PractRand stops a stream at its first FAIL, so each J1 stream is reported
  only up to its FAIL length.
- Only R = 4 and only counter inputs (a 32-bit counter in one word, the other
  15 words fixed per stream) were tested. Fully random inputs, R = 5 with
  these layouts and the forward direction with these layouts were not run.
- J2 per-word streams are folded by `stdin64` as word k of two consecutive
  blocks, whereas the full stream's 64-bit units are two adjacent words of
  one block. A per-word null result therefore does not exclude a deviation
  carried by several words of one block; this was not tested.
- No family-wise correction; PractRand p-values as printed. In J2, 57
  results over 192 streams were marked "unusual" or "mildly suspicious"
  (none "suspicious" or worse, none FAIL); they are not individually
  interpreted.

## 2. J1: input layouts (AJETTU)

All 12 streams FAIL, every time with the same test `mod3n(5):(2,9-0)`.
First mark of this test and FAIL:

| Base | Counter word | First mark (length, p, label) | FAIL (length, p) |
|---|---|---|---|
| orig | w0 | 2 GiB, 4.5e-8, very suspicious | **4 GiB**, 6.2e-16 |
| orig | w4 | 4 GiB, 3.0e-7, suspicious | **8 GiB**, 1.2e-12 |
| orig | w8 | 8 GiB, 1.0e-6, suspicious | **16 GiB**, 4.9e-15 |
| orig | w12 | 4 GiB, 1.4e-6, suspicious | **16 GiB**, 4.4e-23 |
| s1 | w0 | 4 GiB, 6.5e-6, mildly suspicious | **8 GiB**, 2.9e-16 |
| s1 | w4 | 8 GiB, 1.7e-8, very suspicious | **16 GiB**, 6.5e-18 |
| s1 | w8 | 8 GiB, 4.1e-7, suspicious | **16 GiB**, 1.3e-17 |
| s1 | w12 | 2 GiB, 5.8e-5, unusual | **8 GiB**, 1.1e-18 |
| s2 | w0 | 8 GiB, 9.7e-9, very suspicious | **16 GiB**, 4.7e-16 |
| s2 | w4 | 8 GiB, 3.2e-6, mildly suspicious | **16 GiB**, 1.9e-13 |
| s2 | w8 | 4 GiB, 2.0e-5, unusual | **16 GiB**, 1.5e-13 |
| s2 | w12 | 4 GiB, 6.0e-8, very suspicious | **8 GiB**, 2.8e-12 |

- **Reproduction:** `orig` w0 FAILs at 4 GiB with `mod3n(5):(2,9-0)`,
  p = 6.2e-16. Its test lines are identical to
  `v04_night/logs/pr_inv_r4_64g.txt` (compared without the timing and date
  lines).
- **Classification (rule 3 of PREREG.md): (b)**. Streams of both new seeds
  FAIL, so the FAIL is not specific to the `orig` base constants. It occurs
  with the counter in each of w0, w4, w8, w12. The FAIL length (4–16 GiB)
  varies with base and counter word.
- Other marks in J1 (not FAIL): `[Low1/64]DC6-9x1Bytes-1` (orig w12),
  `[Low4/64]DC6-9x1Bytes-1` (orig w4), `[Low4/64]Gap-16:A` (s1 w0),
  `[Low16/64]BCFN(2+0,13-0U)` (s2 w0), each "unusual" or "mildly
  suspicious".

## 3. J2: per-output-word streams (AJETTU)

Since all 12 J1 streams FAILed, J2 ran all 12 × 16 = 192 per-word streams to
4 GiB (2^30 blocks each). **No per-word stream FAILed, and none reached
`mod3n(5):(2,9-0)` at any mark.** The strongest marks were "mildly
suspicious": `BRank(12)` (orig w12, word 3) and
`[Low16/64]BCFN(2+4,13-3U)` p = 6.2e-6 (s2 w0, word 2).

Per the rule: for every J1 stream the set of failing words is empty, i.e.
"not localized to a single word at this length".

## 4. Reading

The `inv` R = 4 FAIL of 9.7 is reproduced exactly and is not an artefact of
the fixed base constants or of the counter being in w0: the same PractRand
test fails for two new random bases and for counters in w0, w4, w8, w12,
between 4 and 16 GiB. It is not seen in any single output word to 4 GiB
(16× the blocks of the original FAIL). Within these tests the deviation
appears only in the full 64-byte output; whether it is carried by pairs of
words of one block (section 1) is untested. Inputs varying in one word only
are a low-entropy family; the result is a property of 4 inverse rounds on
such inputs and says nothing about the AEAD mode or about R ≥ 5.
