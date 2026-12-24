/* PLAQUE-256 v0.4 candidate evaluation: bijectivity and four red-team tests.
 * SPDX-License-Identifier: MIT
 *
 * Variants (row j of round r, q = 65 + 4r + j, k = T_TAB[r&7] + PHI*q,
 * i(x) = ((x ^ q) * PHI) >> 27, all arithmetic mod 2^32):
 *   V03   a1 = a0 ^ d0 ^ q                       c1 = c0 ^ b1        (v0.3.0 control)
 *   V04_A a1 = rev16(a0 + rev32(d0)) ^ q         c1 = c0 + rev32(b1)
 *   V04_B a1 = rev32(a0 + rev16(d0)) ^ q         c1 = rev16(c0 + b1)
 *   V04_C a1 = (a0 + ROR32(d0, 16)) ^ q          c1 = c0 + ROR32(b1, 8)
 *   all   b1 = b0 + ROR32(k + a1 + d0, i(a1))    d1 = d0 ^ ROR32(k + c1 + a1, i(c1))
 *   V04_ADCS a1 = rev16(lo32(a0 + rev32(d0)) + q + carry)  c1 = lo32(c0 + rev32(b1)) + q + carry
 *          (added 2026-12-24 at the user's request; carry = bit 32 of the sum. Not
 *          injective: see bij. Backward steps use a canonical preimage.)
 *   V04_Y1 u = rev32(d0) + c0 + q;  a1 = a0 + rev32(u * PHI)
 *   V04_Y2 u = d0 + c0 + q;         a1 = a0 + ROR32(k + d0 + c0, (u * PHI) >> 27)
 *          both: b1, d1 as above, c1 = c0 + rev32(b1) + a1. Inverse: d0 from
 *          (a1,c1,d1), c0 = c1 - rev32(b1) - a1, b0, then a0 = a1 - F(c0,d0).
 *          (Y1, Y2 added 2026-12-24 at the user's request, same criteria and seed.
 *          Peel for Y: c0 needs (a1,b1,c1), a0 needs (a1,c0,d0); a known a1
 *          without them gives the exact relation a1 = a0 + F(c0,d0). Its bit t
 *          is read with the six GF(2)-linear predictions a1[t] = a0[t] ^ l,
 *          l in {0, c0[t], d0[t], c0[t]^d0[t], rev32(d0)[t], rev32(d0)[t]^c0[t]};
 *          a bit counts as recovered if any prediction exceeds the threshold.
 *          Word classes: x * PHI maps 0->0, MSB->MSB, other exact->nonzero.)
 *   V04_Y2_XOR  as V04_Y2, but c1 = (c0 + rev32(b1)) ^ a1. Inverse:
 *          c0 = (c1 ^ a1) - rev32(b1). Peel and word-class rules as for Y
 *          (c0 needs a1, b1, c1). (Added 2026-12-24 at the user's request,
 *          same criteria and seed; definitions fixed before any run.)
 * Routing g2_best ORDER, new[i] = old[ORDER[i]]; rounds r = R-1 .. 0.
 * V03 is checked against ref/plaque256_ref.py vectors before every run.
 *
 * Seed 0x20261224 for everything. Inputs are counter-based SplitMix64
 * functions of (seed, test, sub-index, sample index), so all four variants
 * see the same inputs and results do not depend on the thread count.
 *
 * Operational definitions fixed before any run (2026-12-24); see
 * cryptanalysis/V04_CANDIDATE_EVAL.md section 1 for the reasons:
 *  bij     100,000 random rows (random r in 0..11, j in 0..3) per variant:
 *          row_inv(row_fwd(x)) == x and row_fwd(row_inv(x)) == x; plus
 *          100,000 random states perm_inv(perm_fwd(s, 8), 8) == s.
 *  peel    Attack 1. N = 10,000 random S_{R-2}; rounds r = 1, 0 give S_0.
 *          Known: S_0 w8..w15 (tag) or w0..w7 (KS). Generic exact peeling
 *          with the row's inverse equations, applied when their inputs are
 *          known: d0 <- (a1,c1,d1); c0 <- (b1,c1); a0 <- (a1,d0);
 *          b0 <- (a1,b1,d0). A known a1 with unknown d0 also gives the exact
 *          relation V = a0 op h(d0) (op = XOR for V03, ADD otherwise). Each
 *          relation is read out bitwise as the GF(2)-linear prediction
 *          a0[t] ^ h(d0)[t] = V[t]. FAIL if any recovered word bit or any
 *          predicted relation bit is correct with frequency
 *          > 0.5 + 4.5 / (2 sqrt N). The strict reading (single words or
 *          bits of S_{R-2} only) is printed separately.
 *  init    Attack 2. R = 4. Per pair: random 256-bit K and 96-bit N, raw
 *          state magic "PLQ3-n08" | 0^8 | N | 0^4 | K, pre-mix
 *          w_k += ROR32(w_{k+8}, 13), byte 60 ^= 0x71, R = 4 permutation.
 *          The second state flips nonce bits b1 < b2 (bit b = byte b>>3,
 *          mask 1 << (b&7); N[7]^=0x80, N[11]^=0x80 is (63, 95)). All 4,560
 *          pairs, 10^5 pairs each. Cell (difference, word pair i<j) hit:
 *          dw_i == dw_j. FAIL if any cell has P(X >= hits | N * 2^-20) <
 *          0.01 / (4560 * 120) (Poisson, Bonferroni): the 2^-20 limit at 1%
 *          family-wise error. Single-word dw_i == 0 hits are reported only.
 *  impdiff Attack 3. R = 6, input MSB differences in one word (16) or two
 *          words (120), 10^7 pairs each. After every round t = 1..6 the
 *          program tracks whether dw_j or dw_j ^ dw_k is the same in all
 *          pairs (Pr = 1 propagation). Zero-hit counts at t = 6 are printed.
 *          Miss-in-the-middle: word classes {0, exact, nonzero, any} are
 *          propagated forward t rounds from the 136 inputs and backward
 *          6 - t rounds from 136 MSB outputs, 16 one-word and 120 two-word
 *          nonzero outputs, t = 1..5 (t = 3 is the 3R + 3R split). Every
 *          forward exact or zero class is checked against the sampled data.
 *          FAIL if any contradiction (a proven 6R impossible differential
 *          in this model) or any Pr = 1 propagation at t >= 3.
 *  zerosum Attack 4a. R = 8 inside-out: a d = 20 cube in the middle state
 *          (after rounds 7..4), 4 rounds inverse and 4 rounds forward.
 *          8 cube designs, 2 base states. FAIL if a cube gives all-zero
 *          sums on both sides, or zero sum bits with z >= 4.5 on both sides
 *          for both base states.
 *  cube20  Attack 4b. 20D top-bit cube (bit 31 of w0..w15, bit 30 of
 *          w0..w3) on the raw input, R = 3..5, 4 base states (ranking only).
 *  dl      Attack 4c. DL MSB pair: the 120 two-word MSB input differences,
 *          N = 5 * 10^6 pairs, R = 4, 5; max |p - 0.5| over 512 output-bit
 *          differences in sd = 0.5/sqrt(N). FAIL if > 5.0 sd at R = 5.
 *  sac3    (added 2026-12-24 at the user's request, before any run; not
 *          part of the original four attacks.) 3R SAC: for each of the 512
 *          input bits, N = 2^16 random states (skey(7, bit)); flip the bit,
 *          R = 3 permutation, count flips of each of the 512 output bits.
 *          z = (count - N/2) / (sqrt(N)/2) per cell, 262,144 cells.
 *          FAIL if any |z| > 5.6 (the user's stated 1 % family-wise
 *          Bonferroni limit; the exact two-sided value is printed too).
 *  dl4     (added 2026-12-24 at the user's request, before any run.) 4R
 *          differential-linear: input differences dw1 = 0x00000001 and
 *          dw1 = 0x80000000 (state word 1 only), N = 2^22 random states
 *          (skey(8, d)), R = 4 permutation. For each row j = 0..3 of the
 *          output state (a = w4j, b = w4j+1, c = w4j+2) and bit t = 0..31,
 *          the mask bit c[t] ^ b[(t+24)&31] ^ a[t] is XORed between the two
 *          outputs; z = (#zero - N/2) / (sqrt(N)/2), 2 x 128 = 256 cells.
 *          FAIL if any |z| > 5.0 (the user's stated limit; the exact 1 %
 *          Bonferroni value for 256 cells is printed too).
 *  dl4r    (added 2026-12-24 at the user's request, before any run.) dl4 with
 *          the row outputs followed through the final routing: row j's
 *          (a, b, c) of round 0 are output words (w INV[4j], w INV[4j+1],
 *          w INV[4j+2]) with new[i] = old[ORDER[i]], i.e. (w10, w7, w1),
 *          (w6, w11, w13), (w2, w15, w9), (w14, w3, w5). Input difference
 *          dw1 = 0x00000001 only, N = 2^22 random states (skey(9, 0)),
 *          R = 4. Two masks per row and bit t = 0..31:
 *          M1 c[t] ^ b[(t+24)&31] ^ a[t] (dl4 shape), M2 c[t] ^ b[t] ^ a[t];
 *          z as in dl4, 2 x 128 = 256 cells. Reported with the dl4 limit
 *          |z| <= 5.0 (and the exact 1 % Bonferroni value); not a criterion.
 *  stream  Attack 4d. PractRand stream, mode "perm" of
 *          cryptanalysis/v03_routing/src/practrand_stream.c with the variant.
 *          Run: v04_redteam stream V 4 5368709120 |
 *               RNG_test stdin64 -tlmin 256MB -tlmax 4GB
 *          FAIL if PractRand reports FAIL by 4 GiB.
 *
 * Build: gcc -O3 -march=native -fopenmp cryptanalysis/v04_redteam.c -lm \
 *            -o cryptanalysis/v04_redteam
 * Usage: v04_redteam TEST VARIANT   (TEST in selftest bij peel init impdiff
 *                                    zerosum cube20 dl idcheck sac3 dl4 dl4r;
 *                                    VARIANT in V03 V04_A V04_B V04_C
 *                                    V04_ADCS V04_Y1 V04_Y2 V04_Y2_XOR all)
 *        v04_redteam stream VARIANT ROUNDS BYTES
 * Statistical tests at the stated sample sizes; not a security proof.
 */
#include <math.h>
#include <omp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t W;
typedef uint64_t U64;

#define PHI 0x9E3779B9u
#define SEED 0x20261224ULL
#define MSB 0x80000000u

enum { V03, V04A, V04B, V04C, V04ADCS, V04Y1, V04Y2, V04Y2X, NVAR };
static const char *VNAME[NVAR] = {"V03", "V04_A", "V04_B", "V04_C", "V04_ADCS", "V04_Y1", "V04_Y2", "V04_Y2_XOR"};
#define ISY(v) ((v) == V04Y1 || (v) == V04Y2 || (v) == V04Y2X)

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};
static const int ORDER[16] = {7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9};
static int INV_ORDER[16];

static inline W ror32(W v, unsigned i) { i &= 31u; return (v >> i) | (v << ((0u - i) & 31u)); }
static inline W rev32(W x) { return __builtin_bswap32(x); }
static inline W rev16(W x) { return ((x & 0x00FF00FFu) << 8) | ((x >> 8) & 0x00FF00FFu); }
static inline W idx(W x, W q) { return ((x ^ q) * PHI) >> 27; }

/* h(d0) inside a1, G outside, and the c-update, per variant */
static inline W hfun(int v, W d) {
    switch (v) { case V04A: case V04ADCS: return rev32(d); case V04B: return rev16(d);
                 case V04C: return ror32(d, 16); default: return d; }
}
static inline W gfun(int v, W x) {   /* G, an involution or identity */
    switch (v) { case V04A: case V04ADCS: return rev16(x); case V04B: return rev32(x); default: return x; }
}

/* end-around-carry add of V04_ADCS: lo32(x + y) + q + carry_out(x + y) */
static inline W eac(W x, W y, W q) { U64 s = (U64)x + y; return (W)s + q + (W)(s >> 32); }
/* canonical preimage x with eac(x, y, q) == t (V04_ADCS is not injective) */
static inline W eac_inv(W t, W y, W q) {
    W u = t - q, x = u - y;                   /* no carry */
    if ((U64)x + y < 0x100000000ULL) return x;
    return u - 1 - y;                         /* carry */
}
static inline W inv_a(int v, W a1, W d0, W q) {
    if (v == V03) return a1 ^ q ^ d0;
    if (v == V04ADCS) return eac_inv(rev16(a1), rev32(d0), q);
    return gfun(v, a1 ^ q) - hfun(v, d0);
}
static inline W inv_c(int v, W c1, W b1, W q) {
    switch (v) { case V03: return c1 ^ b1; case V04A: return c1 - rev32(b1);
                 case V04B: return rev16(c1) - b1; case V04ADCS: return eac_inv(c1, rev32(b1), q);
                 default: return c1 - ror32(b1, 8); }
}
/* value V of the exact a-relation a0 op h(d0) = V given a1 only */
static inline W rel_V(int v, W a1, W q) {
    if (v == V03) return a1 ^ q;
    if (v == V04ADCS) return rev16(a1) - q;   /* = lo32(a0 + h) + carry */
    return gfun(v, a1 ^ q);
}

/* nonlinear a-term of V04_Y1 / V04_Y2 */
static inline W yF(int v, W c0, W d0, W q, W k) {
    if (v == V04Y1) { W u = rev32(d0) + c0 + q; return rev32(u * PHI); }
    W u = d0 + c0 + q;
    return ror32(k + d0 + c0, (u * PHI) >> 27);
}

static inline void row_fwd(int v, int r, int j, W p[4]) {
    W q = (W)(65 + 4 * r + j), k = T_TAB[r & 7] + PHI * q;
    W a = p[0], b = p[1], c = p[2], d = p[3];
    if (ISY(v)) {
        a = a + yF(v, c, d, q, k);
        b = b + ror32(k + a + d, idx(a, q));
        c = v == V04Y2X ? (c + rev32(b)) ^ a : c + rev32(b) + a;
        d = d ^ ror32(k + c + a, idx(c, q));
        p[0] = a; p[1] = b; p[2] = c; p[3] = d;
        return;
    }
    if (v == V03) a = a ^ d ^ q;
    else if (v == V04ADCS) a = rev16(eac(a, rev32(d), q));
    else          a = gfun(v, a + hfun(v, d)) ^ q;
    b = b + ror32(k + a + d, idx(a, q));
    switch (v) {
        case V03:  c = c ^ b; break;
        case V04A: c = c + rev32(b); break;
        case V04B: c = rev16(c + b); break;
        case V04ADCS: c = eac(c, rev32(b), q); break;
        default:   c = c + ror32(b, 8); break;
    }
    d = d ^ ror32(k + c + a, idx(c, q));
    p[0] = a; p[1] = b; p[2] = c; p[3] = d;
}

static inline void row_inv(int v, int r, int j, W p[4]) {
    W q = (W)(65 + 4 * r + j), k = T_TAB[r & 7] + PHI * q;
    W a = p[0], b = p[1], c = p[2], d = p[3];
    W d0 = d ^ ror32(k + c + a, idx(c, q));
    if (ISY(v)) {
        W c0y = v == V04Y2X ? (c ^ a) - rev32(b) : c - rev32(b) - a;
        W b0y = b - ror32(k + a + d0, idx(a, q));
        p[0] = a - yF(v, c0y, d0, q, k); p[1] = b0y; p[2] = c0y; p[3] = d0;
        return;
    }
    W c0 = inv_c(v, c, b, q);
    W b0 = b - ror32(k + a + d0, idx(a, q));
    W a0 = inv_a(v, a, d0, q);
    p[0] = a0; p[1] = b0; p[2] = c0; p[3] = d0;
}

static inline void round_fwd(int v, int r, W s[16]) {
    for (int j = 0; j < 4; j++) row_fwd(v, r, j, s + 4 * j);
    W t[16];
    for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
    memcpy(s, t, sizeof t);
}
static inline void round_inv(int v, int r, W s[16]) {
    W t[16];
    for (int i = 0; i < 16; i++) t[i] = s[INV_ORDER[i]];
    memcpy(s, t, sizeof t);
    for (int j = 0; j < 4; j++) row_inv(v, r, j, s + 4 * j);
}
static void perm_fwd(int v, W s[16], int R) { for (int r = R - 1; r >= 0; r--) round_fwd(v, r, s); }
static void perm_inv(int v, W s[16], int R) { for (int r = 0; r < R; r++) round_inv(v, r, s); }

/* ---- randomness -------------------------------------------------------- */
#define GOLDEN 0x9E3779B97F4A7C15ULL
static inline U64 mix64(U64 z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
static U64 skey(unsigned test, unsigned sub) {
    return mix64(SEED ^ mix64((((U64)test << 40) | sub) + GOLDEN));
}
static inline U64 rnd(U64 sk, U64 i, unsigned k) { return mix64(sk + (i * 16 + k + 1) * GOLDEN); }
static inline void fill_state(W s[16], U64 sk, U64 i) {
    for (int k = 0; k < 8; k++) { U64 x = rnd(sk, i, (unsigned)k); s[2 * k] = (W)x; s[2 * k + 1] = (W)(x >> 32); }
}

static U64 SPREAD[256];
static double norm_tail2(double z) { return erfc(z / sqrt(2.0)); }
static double poisson_sf(U64 k, double lam) {
    if (k == 0) return 1.0;
    if ((double)k <= lam) {
        double term = exp(-lam), cdf = 0.0;
        for (U64 x = 0; x < k; x++) { cdf += term; term *= lam / (double)(x + 1); }
        return cdf >= 1.0 ? 0.0 : 1.0 - cdf;
    }
    double term = exp(-lam + (double)k * log(lam) - lgamma((double)k + 1.0)), sf = 0.0;
    for (U64 x = k; term > 0.0 && term > sf * 1e-17; x++) { sf += term; term *= lam / (double)(x + 1); }
    return sf;
}

/* ---- self-test --------------------------------------------------------- */
static const W REF5[16] = {
    0xcb5671f4u, 0xee3b17d4u, 0x8c40a02du, 0xa3b0aff8u, 0x4a864cf2u, 0x2531142cu,
    0xb7250452u, 0x3c58eae5u, 0x76ca1512u, 0xec15d1c5u, 0xf9e53b2fu, 0xf62d8cf8u,
    0x0b2421edu, 0x9cc53d92u, 0x992c51edu, 0xe92cf06bu};
static const W REF8[16] = {
    0xf801a2f8u, 0x1e47f2a8u, 0x8763fb5du, 0x4881f7e9u, 0xc69d50c0u, 0x6260b0e6u,
    0x03a1d6b8u, 0xd232f036u, 0x1a331cd2u, 0xb4861294u, 0x11204567u, 0x215663bdu,
    0x2eb4b506u, 0xb3912971u, 0x6280ce3du, 0x270b284du};

static int selftest(void) {
    int ok = 1;
    for (int t = 0; t < 2; t++) {
        W s[16];
        for (int i = 0; i < 16; i++)
            s[i] = (W)(4 * i) | (W)(4 * i + 1) << 8 | (W)(4 * i + 2) << 16 | (W)(4 * i + 3) << 24;
        perm_fwd(V03, s, t ? 8 : 5);
        int m = !memcmp(s, t ? REF8 : REF5, sizeof s);
        printf("  V03 perm(bytes(range(64)), %d) == ref/plaque256_ref.py : %s\n", t ? 8 : 5, m ? "PASS" : "FAIL");
        ok &= m;
    }
    W x = 0x01234567u;
    int rv = rev32(x) == 0x67452301u && rev16(x) == 0x23016745u;
    printf("  rev32(0x01234567) = 0x%08x, rev16 = 0x%08x : %s\n", rev32(x), rev16(x), rv ? "PASS" : "FAIL");
    return ok && rv;
}

/* ---- bijectivity ------------------------------------------------------- */
static void run_bij(int v) {
    const U64 N = 100000;
    U64 bad_row = 0, bad_row2 = 0, bad_perm = 0;
    U64 sk = skey(0, 0);
    #pragma omp parallel for reduction(+:bad_row, bad_row2, bad_perm)
    for (U64 i = 0; i < N; i++) {
        U64 x0 = rnd(sk, i, 0), x1 = rnd(sk, i, 1), x2 = rnd(sk, i, 2);
        int r = (int)(x2 % 12), j = (int)((x2 >> 8) & 3);
        W p[4] = {(W)x0, (W)(x0 >> 32), (W)x1, (W)(x1 >> 32)}, o[4];
        memcpy(o, p, sizeof o);
        row_fwd(v, r, j, o); row_inv(v, r, j, o);
        bad_row += memcmp(o, p, sizeof o) != 0;
        memcpy(o, p, sizeof o);
        row_inv(v, r, j, o); row_fwd(v, r, j, o);
        bad_row2 += memcmp(o, p, sizeof o) != 0;
        W s[16], t[16];
        fill_state(s, skey(0, 1), i);
        memcpy(t, s, sizeof t);
        perm_fwd(v, t, 8); perm_inv(v, t, 8);
        bad_perm += memcmp(t, s, sizeof t) != 0;
    }
    /* targeted: a0 = 0 vs 0xFFFFFFFF, and c0 = 0 vs 0xFFFFFFFF, other words equal */
    U64 coll_a = 0, coll_c = 0; const U64 NC = 1000;
    for (U64 i = 0; i < NC; i++) {
        U64 x0 = rnd(skey(0, 2), i, 0), x1 = rnd(skey(0, 2), i, 1);
        int r = (int)(x1 % 12), j = (int)((x1 >> 8) & 3);
        W p[4] = {0u, (W)x0, (W)(x0 >> 32), (W)(x1 >> 16)}, o[4];
        memcpy(o, p, sizeof o); o[0] = 0xFFFFFFFFu;
        row_fwd(v, r, j, p); row_fwd(v, r, j, o);
        coll_a += !memcmp(p, o, sizeof o);
        /* c0 collision needs the same b1: keep a0, b0, d0 equal */
        W s1[4] = {(W)x0, (W)(x0 >> 32), 0u, (W)(x1 >> 16)}, s2[4];
        memcpy(s2, s1, sizeof s2); s2[2] = 0xFFFFFFFFu;
        row_fwd(v, r, j, s1); row_fwd(v, r, j, s2);
        coll_c += !memcmp(s1, s2, sizeof s2);
    }
    printf("  %-8s targeted row collisions: a0 in {0, 0xFFFFFFFF} %llu / %llu, c0 in {0, 0xFFFFFFFF} %llu / %llu\n",
           VNAME[v], (unsigned long long)coll_a, (unsigned long long)NC, (unsigned long long)coll_c, (unsigned long long)NC);
    if (coll_a | coll_c) bad_row += 0;   /* reported separately: random rows cannot find these */
    printf("  %-5s rows inv(fwd(x)) mismatches %llu / %llu | fwd(inv(x)) %llu / %llu | "
           "perm_inv(perm_fwd(s,8),8) %llu / %llu -> %s\n",
           VNAME[v], (unsigned long long)bad_row, (unsigned long long)N,
           (unsigned long long)bad_row2, (unsigned long long)N, (unsigned long long)bad_perm,
           (unsigned long long)N, (bad_row | bad_row2 | bad_perm | coll_a | coll_c) ? "NOT BIJECTIVE" : "PASS");
}

/* ---- attack 1: 2R exact peeling --------------------------------------- */
/* One backward round of knowledge: in[16] flags/values of round output S_out
 * (after routing) -> flags/values of round input; plus a-relations. */
typedef struct { int row; W V; } Rel;

static void peel_round(int v, int r, const int kout[16], const W sout[16],
                       int kin[16], W sin_[16], Rel rel[4], int *nrel) {
    int kr[16]; W vr[16];
    for (int i = 0; i < 16; i++) { kr[ORDER[i]] = kout[i]; vr[ORDER[i]] = sout[i]; }
    *nrel = 0;
    for (int j = 0; j < 4; j++) {
        W q = (W)(65 + 4 * r + j), k = T_TAB[r & 7] + PHI * q;
        int ka = kr[4*j], kb = kr[4*j+1], kc = kr[4*j+2], kd = kr[4*j+3];
        W a = vr[4*j], b = vr[4*j+1], c = vr[4*j+2], d = vr[4*j+3];
        int kd0 = ka && kc && kd, kc0 = kb && kc, ka0 = 0, kb0 = 0;
        W d0 = 0, c0 = 0, a0 = 0, b0 = 0;
        if (ISY(v)) {
            kc0 = ka && kb && kc;
            if (kd0) d0 = d ^ ror32(k + c + a, idx(c, q));
            if (kc0) c0 = v == V04Y2X ? (c ^ a) - rev32(b) : c - rev32(b) - a;
            if (ka && kb && kd0) { kb0 = 1; b0 = b - ror32(k + a + d0, idx(a, q)); }
            if (ka && kc0 && kd0) { ka0 = 1; a0 = a - yF(v, c0, d0, q, k); }
            if (ka && !ka0) { rel[*nrel].row = j; rel[*nrel].V = a; (*nrel)++; }
            kin[4*j] = ka0; kin[4*j+1] = kb0; kin[4*j+2] = kc0; kin[4*j+3] = kd0;
            sin_[4*j] = a0; sin_[4*j+1] = b0; sin_[4*j+2] = c0; sin_[4*j+3] = d0;
            continue;
        }
        if (kd0) d0 = d ^ ror32(k + c + a, idx(c, q));
        if (kc0) c0 = inv_c(v, c, b, q);
        if (ka && kd0) { ka0 = 1; a0 = inv_a(v, a, d0, q); }
        if (ka && kb && kd0) { kb0 = 1; b0 = b - ror32(k + a + d0, idx(a, q)); }
        if (ka && !kd0) { rel[*nrel].row = j; rel[*nrel].V = rel_V(v, a, q); (*nrel)++; }
        kin[4*j] = ka0; kin[4*j+1] = kb0; kin[4*j+2] = kc0; kin[4*j+3] = kd0;
        sin_[4*j] = a0; sin_[4*j+1] = b0; sin_[4*j+2] = c0; sin_[4*j+3] = d0;
    }
}

static int run_peel(int v) {
    const U64 N = 10000;
    const double thr = 0.5 + 4.5 / (2.0 * sqrt((double)N));
    int fail_any = 0;
    for (int side = 0; side < 2; side++) {          /* 0 = tag w8..w15, 1 = KS w0..w7 */
        U64 wordok[16] = {0}, relbit[4][32] = {{0}};
        static U64 relbitY[4][6][32];
        memset(relbitY, 0, sizeof relbitY);
        int relrow_seen[4] = {0}, wknown[16] = {0}, s1known[16] = {0};
        U64 sk = skey(1, 0);
        for (U64 i = 0; i < N; i++) {
            W s2[16], s[16];
            fill_state(s2, sk, i);
            memcpy(s, s2, sizeof s);
            round_fwd(v, 1, s);
            round_fwd(v, 0, s);
            int k0[16], k1[16], k2[16]; W v1[16], v2[16];
            for (int w = 0; w < 16; w++) k0[w] = side == 0 ? (w >= 8) : (w < 8);
            Rel rel0[4], rel1[4]; int n0, n1;
            peel_round(v, 0, k0, s, k1, v1, rel0, &n0);
            peel_round(v, 1, k1, v1, k2, v2, rel1, &n1);
            for (int w = 0; w < 16; w++) {
                s1known[w] = k1[w];
                if (k2[w]) { wknown[w] = 1; wordok[w] += (v2[w] == s2[w]); }
            }
            for (int m = 0; m < n1; m++) {
                int j = rel1[m].row;
                relrow_seen[j] = 1;
                W pred = rel1[m].V, act = s2[4 * j] ^ hfun(v, s2[4 * j + 3]);
                W eq = ~(pred ^ act);
                if (ISY(v)) {
                    W a0 = s2[4 * j], c0 = s2[4 * j + 2], d0 = s2[4 * j + 3];
                    W L[6] = {0, c0, d0, c0 ^ d0, rev32(d0), rev32(d0) ^ c0};
                    for (int l = 0; l < 6; l++) {
                        W e = ~(pred ^ a0 ^ L[l]);
                        for (int t = 0; t < 32; t++) relbitY[j][l][t] += (e >> t) & 1u;
                    }
                    continue;
                }
                for (int t = 0; t < 32; t++) relbit[j][t] += (eq >> t) & 1u;
            }
        }
        printf("  %-5s %s: S_{R-1} words known:", VNAME[v], side == 0 ? "tag w8..w15" : "KS  w0..w7 ");
        for (int w = 0; w < 16; w++) if (s1known[w]) printf(" w%d", w);
        printf(" | S_{R-2} words recovered:");
        int nw = 0;
        for (int w = 0; w < 16; w++) if (wknown[w]) { printf(" w%d(%llu/%llu)", w, (unsigned long long)wordok[w], (unsigned long long)N); nw++; }
        if (!nw) printf(" none");
        printf("\n");
        int over = 0;
        double maxp = 0.0;
        if (ISY(v))   /* best of the six linear predictions per bit */
            for (int j = 0; j < 4; j++) for (int t2 = 0; t2 < 32; t2++) {
                U64 m = 0;
                for (int l = 0; l < 6; l++) {
                    U64 x = relbitY[j][l][t2], y = N - x;   /* a prediction or its complement */
                    if (x > m) m = x;
                    if (y > m) m = y;
                }
                relbit[j][t2] = m;
            }
        for (int j = 0; j < 4; j++) {
            if (!relrow_seen[j]) continue;
            int ov = 0, run1 = 0;
            for (int t = 0; t < 32; t++) {
                double p = (double)relbit[j][t] / (double)N;
                if (p > thr) ov++;
                if (p > maxp) maxp = p;
                if (relbit[j][t] == N) run1++;
            }
            printf("        relation row %d (w%d %s h(w%d)): bits > %.4f: %2d / 32, bits exact (%llu/%llu): %2d; "
                   "Pr bit0..4 = %.4f %.4f %.4f %.4f %.4f\n",
                   j, 4 * j, v == V03 ? "^" : "+", 4 * j + 3, thr, ov, (unsigned long long)N,
                   (unsigned long long)N, run1,
                   (double)relbit[j][0] / N, (double)relbit[j][1] / N, (double)relbit[j][2] / N,
                   (double)relbit[j][3] / N, (double)relbit[j][4] / N);
            over += ov;
        }
        int fail = over > 0 || nw > 0;
        printf("        -> relation bits over threshold %d, strict reading (single words) %s, verdict %s\n",
               over, nw ? "FAIL" : "pass", fail ? "FAIL" : "PASS");
        fail_any |= fail;
    }
    return fail_any;
}

/* ---- attack 2: 4R init distinguisher ---------------------------------- */
/* index of word pair (a < b) in the a-major order used by the counters */
static int pidx(int a, int b) { int c = 0; for (int x = 0; x < a; x++) c += 15 - x; return c + (b - a - 1); }

static void init_state(W s[16], const uint8_t key[32], const uint8_t nonce[12]) {
    uint8_t raw[64] = {'P', 'L', 'Q', '3', '-', 'n', '0', '8'};
    memcpy(raw + 16, nonce, 12);
    memcpy(raw + 32, key, 32);
    for (int i = 0; i < 16; i++)
        s[i] = (W)raw[4*i] | (W)raw[4*i+1] << 8 | (W)raw[4*i+2] << 16 | (W)raw[4*i+3] << 24;
    for (int k = 0; k < 8; k++) s[k] += ror32(s[k + 8], 13);
    s[15] ^= 0x71u;                                   /* byte 60 */
}

static int run_init(int v) {
    const U64 N = 100000;
    const int R = 4, ND = 96 * 95 / 2;
    const double lam = (double)N / 1048576.0;
    const double alpha = 0.01 / ((double)ND * 120.0);
    U64 maxhit = 0, maxsingle = 0, tot = 0;
    int maxd = -1, maxpair = -1, maxsd = -1, maxsw = -1, nfail = 0;
    U64 hit6395[120] = {0}; U64 single6395[16] = {0};
    double minp = 1.0;
    double t0 = omp_get_wtime();
    #pragma omp parallel for schedule(dynamic, 8) reduction(+:tot, nfail)
    for (int d = 0; d < ND; d++) {
        int b1 = 0, rem = d;
        while (rem >= 95 - b1) { rem -= 95 - b1; b1++; }
        int b2 = b1 + 1 + rem;
        U64 sk = skey(2, (unsigned)d);
        U64 hits[120] = {0}, sing[16] = {0};
        for (U64 i = 0; i < N; i++) {
            uint8_t key[32], n1[12], n2[12];
            for (int k = 0; k < 4; k++) { U64 x = rnd(sk, i, (unsigned)k); memcpy(key + 8 * k, &x, 8); }
            U64 x4 = rnd(sk, i, 4), x5 = rnd(sk, i, 5);
            memcpy(n1, &x4, 8); memcpy(n1 + 8, &x5, 4);
            memcpy(n2, n1, 12);
            n2[b1 >> 3] ^= (uint8_t)(1u << (b1 & 7));
            n2[b2 >> 3] ^= (uint8_t)(1u << (b2 & 7));
            W s[16], t[16], D[16];
            init_state(s, key, n1); init_state(t, key, n2);
            perm_fwd(v, s, R); perm_fwd(v, t, R);
            for (int w = 0; w < 16; w++) { D[w] = s[w] ^ t[w]; sing[w] += D[w] == 0; }
            int c = 0;
            for (int a = 0; a < 16; a++) for (int b = a + 1; b < 16; b++) hits[c++] += D[a] == D[b];
        }
        U64 lmax = 0; int lp = 0;
        int lfail = 0;
        for (int c = 0; c < 120; c++) {
            tot += hits[c];
            if (hits[c] > lmax) { lmax = hits[c]; lp = c; }
            if (poisson_sf(hits[c], lam) < alpha) lfail++;
        }
        nfail += lfail;
        #pragma omp critical
        {
            if (lmax > maxhit || maxd < 0) { maxhit = lmax; maxd = d; maxpair = lp; }
            for (int w = 0; w < 16; w++) if (sing[w] > maxsingle || maxsd < 0) { maxsingle = sing[w]; maxsd = d; maxsw = w; }
            if (b1 == 63 && b2 == 95) { memcpy(hit6395, hits, sizeof hits); memcpy(single6395, sing, sizeof sing); }
        }
    }
    minp = poisson_sf(maxhit, lam);
    int pi_[120], pj_[120], c = 0;
    for (int a = 0; a < 16; a++) for (int b = a + 1; b < 16; b++) { pi_[c] = a; pj_[c] = b; c++; }
    int db1 = 0, rem = maxd; while (rem >= 95 - db1) { rem -= 95 - db1; db1++; }
    int db2 = db1 + 1 + rem;
    printf("  %-5s R=4, %d differences x %llu pairs: total pair-hits %llu (null %.2f); max cell %llu hits at "
           "bits (%d,%d) pair w%d^w%d (p vs 2^-20 = %.3g); cells failing %d -> %s (%.1f s)\n",
           VNAME[v], ND, (unsigned long long)N, (unsigned long long)tot,
           (double)ND * 120.0 * (double)N / 4294967296.0, (unsigned long long)maxhit, db1, db2,
           pi_[maxpair], pj_[maxpair], minp, nfail, nfail ? "FAIL" : "PASS", omp_get_wtime() - t0);
    printf("        N[7]^=0x80,N[11]^=0x80 (bits 63,95): w1^w7 %llu, w9^w15 %llu, max pair ",
           (unsigned long long)hit6395[pidx(1, 7)], (unsigned long long)hit6395[pidx(9, 15)]);
    U64 m = 0; int mi = 0;
    for (int k = 0; k < 120; k++) if (hit6395[k] > m) { m = hit6395[k]; mi = k; }
    printf("w%d^w%d %llu / %llu; single-word dw==0 max %llu (w%d at diff %d)\n",
           pi_[mi], pj_[mi], (unsigned long long)m, (unsigned long long)N,
           (unsigned long long)maxsingle, maxsw, maxsd);
    (void)single6395;
    return nfail > 0;
}

/* ---- attack 3: 6R impossible differentials ----------------------------- */
enum { CZ, CE, CN, CA };
typedef struct { int t; W v; } Cls;
enum { L_ID, L_REV32, L_REV16, L_ROR16, L_ROR8 };
static W lapply(int op, W x) {
    switch (op) { case L_REV32: return rev32(x); case L_REV16: return rev16(x);
                  case L_ROR16: return ror32(x, 16); case L_ROR8: return ror32(x, 8); default: return x; }
}
static Cls mk(int t, W v) { Cls c = {t, v}; return c; }
static Cls cx(Cls x, Cls y) {
    if (x.t == CA || y.t == CA) return mk(CA, 0);
    if (x.t == CZ) return y;
    if (y.t == CZ) return x;
    if (x.t == CE && y.t == CE) return (x.v ^ y.v) ? mk(CE, x.v ^ y.v) : mk(CZ, 0);
    return mk(CA, 0);
}
static Cls cadd(Cls x, Cls y) {               /* also subtraction */
    if (x.t == CA || y.t == CA) return mk(CA, 0);
    if (x.t == CZ && y.t == CZ) return mk(CZ, 0);
    if (x.t == CZ || y.t == CZ) {
        Cls o = x.t == CZ ? y : x;
        if (o.t == CE && o.v == MSB) return o;
        return mk(CN, 0);
    }
    if (x.t == CE && y.t == CE && x.v == MSB && y.v == MSB) return mk(CZ, 0);
    return mk(CA, 0);
}
static Cls cconst(Cls x) { return cadd(x, mk(CZ, 0)); }   /* + key constant */
static Cls clin(Cls x, int op) { if (x.t == CE) x.v = lapply(op, x.v); return x; }
static Cls cF(Cls rot, Cls sum) {
    if (rot.t != CZ) return mk(CA, 0);
    if (sum.t == CE) return mk(CN, 0);
    return sum;
}
static int HOP[NVAR] = {L_ID, L_REV32, L_REV16, L_ROR16, L_REV32, L_ID, L_ID, L_ID};
static int GOP[NVAR] = {L_ID, L_REV16, L_REV32, L_ID, L_REV16, L_ID, L_ID, L_ID};
/* x * PHI (PHI odd): bijective; MSB difference passes exactly */
static Cls cmul(Cls x) {
    if (x.t == CE) return x.v == MSB ? x : mk(CN, 0);
    return x;
}
/* class of the Y a-term F(c0, d0) */
static Cls cyF(int v, Cls c0, Cls d0) {
    if (v == V04Y1) return clin(cmul(cconst(cadd(clin(d0, L_REV32), c0))), L_REV32);
    Cls u = cconst(cadd(d0, c0));                 /* rotation source */
    return cF(u, cconst(cadd(d0, c0)));
}
/* V04_ADCS end-around-carry add, forward: injective in each argument
 * except for the pair {0, 0xFFFFFFFF}; the carry breaks exact MSB passing. */
static Cls ceac(Cls x, Cls y) {
    if (x.t == CA || y.t == CA) return mk(CA, 0);
    if (x.t == CZ && y.t == CZ) return mk(CZ, 0);
    if (x.t == CZ || y.t == CZ) {
        Cls o = x.t == CZ ? y : x;
        if (o.t == CE && o.v != 0xFFFFFFFFu) return mk(CN, 0);
        return mk(CA, 0);
    }
    return mk(CA, 0);
}
/* backward: two preimages for some outputs, so a zero output difference
 * does not force a zero input difference: only "any" is sound. */
static Cls ceac_bwd(Cls x, Cls y) { (void)x; (void)y; return mk(CA, 0); }

static void crow_fwd(int v, Cls p[4]) {
    Cls a = p[0], b = p[1], c = p[2], d = p[3];
    if (ISY(v)) {
        a = cadd(a, cyF(v, c, d));
        b = cadd(b, cF(a, cconst(cadd(a, d))));
        c = v == V04Y2X ? cx(cadd(c, clin(b, L_REV32)), a) : cadd(cadd(c, clin(b, L_REV32)), a);
        d = cx(d, cF(c, cconst(cadd(c, a))));
        p[0] = a; p[1] = b; p[2] = c; p[3] = d;
        return;
    }
    a = v == V03 ? cx(a, d) : v == V04ADCS ? clin(ceac(a, clin(d, L_REV32)), L_REV16)
                             : clin(cadd(a, clin(d, HOP[v])), GOP[v]);
    b = cadd(b, cF(a, cconst(cadd(a, d))));
    switch (v) {
        case V03:  c = cx(c, b); break;
        case V04A: c = cadd(c, clin(b, L_REV32)); break;
        case V04B: c = clin(cadd(c, b), L_REV16); break;
        case V04ADCS: c = ceac(c, clin(b, L_REV32)); break;
        default:   c = cadd(c, clin(b, L_ROR8)); break;
    }
    d = cx(d, cF(c, cconst(cadd(c, a))));
    p[0] = a; p[1] = b; p[2] = c; p[3] = d;
}
static void crow_bwd(int v, Cls p[4]) {
    Cls a = p[0], b = p[1], c = p[2], d = p[3];
    Cls d0 = cx(d, cF(c, cconst(cadd(c, a))));
    if (ISY(v)) {
        Cls c0y = v == V04Y2X ? cadd(cx(c, a), clin(b, L_REV32)) : cadd(cadd(c, clin(b, L_REV32)), a);
        Cls b0y = cadd(b, cF(a, cconst(cadd(a, d0))));
        p[0] = cadd(a, cyF(v, c0y, d0)); p[1] = b0y; p[2] = c0y; p[3] = d0;
        return;
    }
    Cls c0;
    switch (v) {
        case V03:  c0 = cx(c, b); break;
        case V04A: c0 = cadd(c, clin(b, L_REV32)); break;
        case V04B: c0 = cadd(clin(c, L_REV16), b); break;
        case V04ADCS: c0 = ceac_bwd(c, b); break;
        default:   c0 = cadd(c, clin(b, L_ROR8)); break;
    }
    Cls b0 = cadd(b, cF(a, cconst(cadd(a, d0))));
    Cls a0 = v == V03 ? cx(a, d0) : v == V04ADCS ? ceac_bwd(a, d0) : cadd(clin(a, GOP[v]), clin(d0, HOP[v]));
    p[0] = a0; p[1] = b0; p[2] = c0; p[3] = d0;
}
static void cround_fwd(int v, Cls s[16]) {
    for (int j = 0; j < 4; j++) crow_fwd(v, s + 4 * j);
    Cls t[16]; for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]]; memcpy(s, t, sizeof t);
}
static void cround_bwd(int v, Cls s[16]) {
    Cls t[16]; for (int i = 0; i < 16; i++) t[i] = s[INV_ORDER[i]]; memcpy(s, t, sizeof t);
    for (int j = 0; j < 4; j++) crow_bwd(v, s + 4 * j);
}
static int contra(Cls f, Cls b) {
    if (f.t == CZ && (b.t == CE || b.t == CN)) return 1;
    if ((f.t == CE || f.t == CN) && b.t == CZ) return 1;
    return f.t == CE && b.t == CE && f.v != b.v;
}
/* input/output MSB patterns: 0..15 one word, 16..135 two words (pidx order) */
static void msb_pattern(int d, W D[16]) {
    memset(D, 0, 16 * sizeof(W));
    if (d < 16) { D[d] = MSB; return; }
    int c = d - 16;
    for (int a = 0; a < 16; a++) for (int b = a + 1; b < 16; b++) if (pidx(a, b) == c) { D[a] = MSB; D[b] = MSB; }
}

static int run_impdiff(int v) {
    const U64 N = 10000000ULL;
    const int R = 6, ND = 136;
    double t0 = omp_get_wtime();
    static unsigned char cst[136][7][136];   /* [diff][t][item] constant over all pairs */
    static W cval[136][7][16];               /* constant word values (items 0..15) */
    static U64 zhit[136][136];
    for (int d = 0; d < ND; d++) {
        W D[16]; msb_pattern(d, D);
        U64 sk = skey(3, (unsigned)d);
        /* reference values from sample 0 */
        W refw[7][16], refp[7][120];
        {
            W s[16], t[16]; fill_state(s, sk, 0);
            for (int w = 0; w < 16; w++) t[w] = s[w] ^ D[w];
            for (int tt = 1; tt <= R; tt++) {
                round_fwd(v, R - tt, s); round_fwd(v, R - tt, t);
                for (int w = 0; w < 16; w++) refw[tt][w] = s[w] ^ t[w];
                for (int a = 0; a < 16; a++) for (int b = a + 1; b < 16; b++)
                    refp[tt][pidx(a, b)] = refw[tt][a] ^ refw[tt][b];
            }
        }
        unsigned char alive[7][136];
        memset(alive, 1, sizeof alive);
        U64 zh[136] = {0};
        #pragma omp parallel
        {
            unsigned char la[7][136];
            memcpy(la, alive, sizeof la);
            int nal[7]; for (int tt = 0; tt < 7; tt++) nal[tt] = 136;
            U64 lz[136] = {0};
            #pragma omp for schedule(static)
            for (U64 i = 0; i < N; i++) {
                W s[16], t[16], X[16];
                fill_state(s, sk, i);
                for (int w = 0; w < 16; w++) t[w] = s[w] ^ D[w];
                for (int tt = 1; tt <= R; tt++) {
                    round_fwd(v, R - tt, s); round_fwd(v, R - tt, t);
                    if (nal[tt] == 0 && tt < R) continue;
                    for (int w = 0; w < 16; w++) X[w] = s[w] ^ t[w];
                    if (nal[tt]) {
                        for (int w = 0; w < 16; w++)
                            if (la[tt][w] && X[w] != refw[tt][w]) { la[tt][w] = 0; nal[tt]--; }
                        for (int c = 0; c < 120 && nal[tt]; c++) {
                            if (!la[tt][16 + c]) continue;
                            int a = 0, rem = c; while (rem >= 15 - a) { rem -= 15 - a; a++; }
                            int b = a + 1 + rem;
                            if ((X[a] ^ X[b]) != refp[tt][c]) { la[tt][16 + c] = 0; nal[tt]--; }
                        }
                    }
                    if (tt == R) {
                        for (int w = 0; w < 16; w++) lz[w] += X[w] == 0;
                        int c = 0;
                        for (int a = 0; a < 16; a++) for (int b = a + 1; b < 16; b++) lz[16 + c++] += X[a] == X[b];
                    }
                }
            }
            #pragma omp critical
            {
                for (int tt = 0; tt < 7; tt++) for (int k = 0; k < 136; k++) alive[tt][k] &= la[tt][k];
                for (int k = 0; k < 136; k++) zh[k] += lz[k];
            }
        }
        for (int tt = 1; tt <= R; tt++) {
            for (int k = 0; k < 136; k++) cst[d][tt][k] = alive[tt][k];
            for (int w = 0; w < 16; w++) cval[d][tt][w] = refw[tt][w];
        }
        memcpy(zhit[d], zh, sizeof zh);
    }
    /* Pr = 1 propagation per round */
    int det_ge3 = 0;
    printf("  %-5s R=6, 136 MSB input differences x %llu pairs (%.1f s)\n", VNAME[v], (unsigned long long)N, omp_get_wtime() - t0);
    printf("        Pr=1 items (dw_j or dw_j^dw_k constant in all pairs), summed over inputs, t = 1..6:");
    for (int tt = 1; tt <= R; tt++) {
        int n = 0;
        for (int d = 0; d < ND; d++) for (int k = 0; k < 136; k++) n += cst[d][tt][k];
        printf(" %d", n);
        if (tt >= 3) det_ge3 += n;
    }
    printf("\n");
    if (det_ge3) {
        int shown = 0;
        for (int tt = 3; tt <= R && shown < 6; tt++)
            for (int d = 0; d < ND && shown < 6; d++)
                for (int k = 0; k < 136 && shown < 6; k++)
                    if (cst[d][tt][k]) {
                        printf("          e.g. t=%d input %d item %d%s\n", tt, d, k, k < 16 ? " (word)" : " (pair)");
                        shown++;
                    }
    }
    U64 zmax = 0; int zz = 0;
    for (int d = 0; d < ND; d++) for (int k = 0; k < 136; k++) { if (zhit[d][k] > zmax) zmax = zhit[d][k]; zz += zhit[d][k] == 0; }
    printf("        t=6 zero hits (dw_j==0 or dw_j==dw_k): cells with 0 hits %d / %d (null per cell %.4f), max cell %llu\n",
           zz, ND * 136, (double)N / 4294967296.0, (unsigned long long)zmax);
    /* miss-in-the-middle */
    int unsound = 0, checked = 0;
    for (int d = 0; d < ND; d++) {
        W D[16]; msb_pattern(d, D);
        Cls s[16]; for (int w = 0; w < 16; w++) s[w] = D[w] ? mk(CE, D[w]) : mk(CZ, 0);
        for (int tt = 1; tt <= R; tt++) {
            cround_fwd(v, s);
            for (int w = 0; w < 16; w++) {
                if (s[w].t == CZ || s[w].t == CE) {
                    checked++;
                    W want = s[w].t == CZ ? 0 : s[w].v;
                    if (!cst[d][tt][w] || cval[d][tt][w] != want) unsound++;
                }
            }
        }
    }
    int nid = 0, ex_in = -1, ex_out = -1, ex_t = -1;
    const int NOUT = 136 + 16 + 120;
    for (int tt = 1; tt < R; tt++) {
        static Cls F[136][16];
        for (int d = 0; d < ND; d++) {
            W D[16]; msb_pattern(d, D);
            for (int w = 0; w < 16; w++) F[d][w] = D[w] ? mk(CE, D[w]) : mk(CZ, 0);
            for (int x = 0; x < tt; x++) cround_fwd(v, F[d]);
        }
        for (int o = 0; o < NOUT; o++) {
            Cls B[16];
            for (int w = 0; w < 16; w++) B[w] = mk(CZ, 0);
            if (o < 136) { W D[16]; msb_pattern(o, D); for (int w = 0; w < 16; w++) if (D[w]) B[w] = mk(CE, D[w]); }
            else if (o < 152) B[o - 136] = mk(CN, 0);
            else { W D[16]; msb_pattern(16 + (o - 152), D); for (int w = 0; w < 16; w++) if (D[w]) B[w] = mk(CN, 0); }
            for (int x = 0; x < R - tt; x++) cround_bwd(v, B);
            for (int d = 0; d < ND; d++) {
                int c = 0;
                for (int w = 0; w < 16 && !c; w++) c = contra(F[d][w], B[w]);
                if (c) { nid++; if (ex_in < 0) { ex_in = d; ex_out = o; ex_t = tt; } }
            }
        }
    }
    printf("        miss-in-the-middle (t = 1..5, 136 inputs x %d outputs): contradictions %d", NOUT, nid);
    if (nid) printf(" (e.g. input %d, output %d, split %d+%d)", ex_in, ex_out, ex_t, R - ex_t);
    printf("; model check vs samples: %d forward exact/zero classes, %d mismatches%s\n",
           checked, unsound, unsound ? " (MODEL UNSOUND)" : "");
    int fail = nid > 0 || det_ge3 > 0;
    printf("        -> %s\n", fail ? "FAIL" : "PASS");
    return fail;
}

/* ---- attack 3 check: sample both sides of every contradiction --------- */
/* Added 2026-12-24 after the first impdiff run, to test the backward class
 * rules, which run_impdiff checks only in the forward direction. For each
 * contradiction (input d, output o, split t, first contradicting word w):
 * 10^5 random pairs forward t rounds from the input difference and 10^5
 * random pairs backward 6 - t rounds from the output difference (nonzero
 * class words get random nonzero differences). A class holds if every pair
 * fits it (Z: diff 0, E(v): diff v, N: diff != 0; A is not tested). */
static int cls_ok(Cls c, W x) {
    if (c.t == CZ) return x == 0;
    if (c.t == CE) return x == c.v;
    if (c.t == CN) return x != 0;
    return 1;
}
static void out_pattern(int o, Cls B[16]) {
    for (int w = 0; w < 16; w++) B[w] = mk(CZ, 0);
    W D[16];
    if (o < 136) { msb_pattern(o, D); for (int w = 0; w < 16; w++) if (D[w]) B[w] = mk(CE, D[w]); }
    else if (o < 152) B[o - 136] = mk(CN, 0);
    else { msb_pattern(16 + (o - 152), D); for (int w = 0; w < 16; w++) if (D[w]) B[w] = mk(CN, 0); }
}
static int run_idcheck(int v) {
    const int R = 6, ND = 136, NOUT = 136 + 16 + 120;
    const U64 NS = 100000;
    int ncon = 0, fok = 0, bok = 0, both = 0, shown = 0;
    double t0 = omp_get_wtime();
    for (int tt = 1; tt < R; tt++) {
        for (int o = 0; o < NOUT; o++) {
            Cls B0[16], B[16];
            out_pattern(o, B0);
            memcpy(B, B0, sizeof B);
            for (int x = 0; x < R - tt; x++) cround_bwd(v, B);
            for (int d = 0; d < ND; d++) {
                W D[16]; msb_pattern(d, D);
                Cls F[16];
                for (int w = 0; w < 16; w++) F[w] = D[w] ? mk(CE, D[w]) : mk(CZ, 0);
                for (int x = 0; x < tt; x++) cround_fwd(v, F);
                int w = -1;
                for (int k = 0; k < 16 && w < 0; k++) if (contra(F[k], B[k])) w = k;
                if (w < 0) continue;
                ncon++;
                U64 fbad = 0, bbad = 0;
                U64 skf = skey(7, (unsigned)(d * 8 + tt)), skb = skey(8, (unsigned)(o * 8 + tt));
                #pragma omp parallel for reduction(+:fbad, bbad)
                for (U64 i = 0; i < NS; i++) {
                    W s[16], u[16];
                    fill_state(s, skf, i);
                    for (int k = 0; k < 16; k++) u[k] = s[k] ^ D[k];
                    for (int x = 0; x < tt; x++) { round_fwd(v, R - 1 - x, s); round_fwd(v, R - 1 - x, u); }
                    fbad += !cls_ok(F[w], s[w] ^ u[w]);
                    W y[16], z[16], e[16];
                    fill_state(y, skb, i);
                    fill_state(e, skb ^ 0x5555555555555555ULL, i);
                    for (int k = 0; k < 16; k++) {
                        W dk = 0;
                        if (B0[k].t == CE) dk = B0[k].v;
                        else if (B0[k].t == CN) dk = e[k] ? e[k] : 1u;
                        z[k] = y[k] ^ dk;
                    }
                    for (int x = 0; x < R - tt; x++) { round_inv(v, x, y); round_inv(v, x, z); }
                    bbad += !cls_ok(B[w], y[w] ^ z[w]);
                }
                fok += fbad == 0; bok += bbad == 0; both += (fbad == 0 && bbad == 0);
                if (shown < 4) {
                    static const char *CN_[4] = {"0", "E", "N", "A"};
                    printf("        input %d, output %d, split %d+%d, word w%d: fwd %s%s%08x (%llu/%llu bad), "
                           "bwd %s%s%08x (%llu/%llu bad)\n", d, o, tt, R - tt, w,
                           CN_[F[w].t], F[w].t == CE ? "=" : " ", F[w].v, (unsigned long long)fbad, (unsigned long long)NS,
                           CN_[B[w].t], B[w].t == CE ? "=" : " ", B[w].v, (unsigned long long)bbad, (unsigned long long)NS);
                    shown++;
                }
            }
        }
    }
    printf("  %-5s contradictions %d: forward class holds in all samples %d, backward %d, both %d (%.1f s)\n",
           VNAME[v], ncon, fok, bok, both, omp_get_wtime() - t0);
    return ncon > 0 && both < ncon;
}

/* ---- attack 4a: 8R inside-out zero sums -------------------------------- */
static int cube_bits(int c, int bits[20]) {
    int n = 0;
    switch (c) {
        case 0: for (int w = 0; w < 16; w++) bits[n++] = 32 * w + 31;
                for (int w = 0; w < 4; w++) bits[n++] = 32 * w + 30;
                break;
        case 1: for (int b = 12; b < 32; b++) bits[n++] = b;
                break;
        case 2: for (int b = 0; b < 20; b++) bits[n++] = b;
                break;
        case 3: for (int b = 12; b < 32; b++) bits[n++] = 32 * 5 + b;
                break;
        case 4: for (int b = 12; b < 32; b++) bits[n++] = 32 * 10 + b;
                break;
        case 5: for (int b = 12; b < 32; b++) bits[n++] = 32 * 15 + b;
                break;
        case 6: for (int w = 0; w < 4; w++) for (int b = 27; b < 32; b++) bits[n++] = 32 * w + b;
                break;
        default: {
            U64 sk = skey(4, 999); U64 i = 0;
            while (n < 20) {
                int p = (int)(rnd(sk, i++, 0) % 512), dup = 0;
                for (int k = 0; k < n; k++) dup |= bits[k] == p;
                if (!dup) bits[n++] = p;
            }
        }
    }
    return n;
}
static const char *CUBENAME[8] = {"top: b31 w0..15 + b30 w0..3", "w0 b12..31", "w0 b0..19", "w5 b12..31",
                                  "w10 b12..31", "w15 b12..31", "b27..31 w0..3", "random 20 bits"};

/* XOR of f over the cube; mode 0: forward R rounds from input;
 * mode 1: inside-out, in = inverse rounds 4..7, out = rounds 3..0 */
static void cube_sum(int v, int mode, int R, const W base[16], const int bits[20], W accin[16], W accout[16]) {
    memset(accin, 0, 64); memset(accout, 0, 64);
    const int split = 8, low = 20 - split;
    #pragma omp parallel
    {
        W li[16] = {0}, lo[16] = {0};
        #pragma omp for schedule(static)
        for (int h = 0; h < (1 << split); h++) {
            W cur[16]; memcpy(cur, base, 64);
            for (int b = 0; b < split; b++) if ((h >> b) & 1) cur[bits[low + b] >> 5] ^= 1u << (bits[low + b] & 31);
            for (uint32_t i = 0; i < (1u << low); i++) {
                if (i) { int b = __builtin_ctz(i); cur[bits[b] >> 5] ^= 1u << (bits[b] & 31); }
                W o[16]; memcpy(o, cur, 64);
                if (mode == 0) { perm_fwd(v, o, R); for (int k = 0; k < 16; k++) lo[k] ^= o[k]; }
                else {
                    W in[16]; memcpy(in, cur, 64);
                    for (int r = 4; r <= 7; r++) round_inv(v, r, in);
                    for (int r = 3; r >= 0; r--) round_fwd(v, r, o);
                    for (int k = 0; k < 16; k++) { li[k] ^= in[k]; lo[k] ^= o[k]; }
                }
            }
        }
        #pragma omp critical
        for (int k = 0; k < 16; k++) { accin[k] ^= li[k]; accout[k] ^= lo[k]; }
    }
}
static int zbits(const W a[16]) { int z = 512; for (int k = 0; k < 16; k++) z -= __builtin_popcount(a[k]); return z; }

static int run_zerosum(int v) {
    const double sd = sqrt(512.0) / 2.0;
    int fail = 0;
    double zmax = 0;
    for (int c = 0; c < 8; c++) {
        int bits[20]; cube_bits(c, bits);
        int both[2] = {0, 0}, full = 0;
        printf("  %-5s 8R inside-out cube %-28s:", VNAME[v], CUBENAME[c]);
        for (int b = 0; b < 2; b++) {
            W base[16], ai[16], ao[16];
            fill_state(base, skey(4, (unsigned)(c * 2 + b)), 0);
            cube_sum(v, 1, 8, base, bits, ai, ao);
            int zi = zbits(ai), zo = zbits(ao);
            double zin = (zi - 256) / sd, zout = (zo - 256) / sd;
            if (fabs(zin) > zmax) zmax = fabs(zin);
            if (fabs(zout) > zmax) zmax = fabs(zout);
            if (zi == 512 && zo == 512) full = 1;
            both[b] = zin >= 4.5 && zout >= 4.5;
            printf(" base%d in %3d/512 (z %+5.2f) out %3d/512 (z %+5.2f);", b, zi, zin, zo, zout);
        }
        int f = full || (both[0] && both[1]);
        printf(" %s\n", f ? "FAIL" : "ok");
        fail |= f;
    }
    printf("        -> max |z| %.2f, verdict %s\n", zmax, fail ? "FAIL" : "PASS");
    return fail;
}

/* ---- attack 4b: 20D top-bit cube on the raw input ---------------------- */
static int run_cube20(int v) {
    const double sd = sqrt(512.0) / 2.0;
    int bits[20]; cube_bits(0, bits);
    int rnoise = -1;
    for (int R = 3; R <= 5; R++) {
        double zm = 0;
        printf("  %-5s 20D top-bit cube R=%d zero sum bits:", VNAME[v], R);
        for (int b = 0; b < 4; b++) {
            W base[16], ai[16], ao[16];
            fill_state(base, skey(5, (unsigned)(R * 4 + b)), 0);
            cube_sum(v, 0, R, base, bits, ai, ao);
            int z = zbits(ao);
            double zz = (z - 256) / sd;
            if (fabs(zz) > zm) zm = fabs(zz);
            printf(" %3d (z %+6.2f)", z, zz);
        }
        printf(" | max |z| %.2f %s\n", zm, zm < 4.5 ? "noise" : "OUT OF NOISE");
        if (zm < 4.5 && rnoise < 0) rnoise = R;
    }
    printf("        -> cube R_noise (first R in 3..5 with max |z| < 4.5): %d\n", rnoise);
    return rnoise;
}

/* ---- attack 4c: DL MSB pair ------------------------------------------- */
static double median_max_absz(int m) {
    double lo = 0, hi = 10;
    for (int it = 0; it < 200; it++) { double mid = (lo + hi) / 2; if (pow(1 - norm_tail2(mid), m) < 0.5) lo = mid; else hi = mid; }
    return (lo + hi) / 2;
}
static int run_dl(int v) {
    const U64 N = 5000000ULL;
    const double sd = 0.5 / sqrt((double)N);
    int fail = 0;
    for (int R = 4; R <= 5; R++) {
        double t0 = omp_get_wtime(), best = 0; int bd = 0, bk = 0, over5 = 0;
        for (int dd = 0; dd < 120; dd++) {
            W D[16]; msb_pattern(16 + dd, D);
            U64 sk = skey(6, (unsigned)dd);
            U64 cnt[512] = {0};
            #pragma omp parallel
            {
                U64 lc[512] = {0}, acc8[64]; memset(acc8, 0, sizeof acc8); int pend = 0;
                #pragma omp for schedule(static)
                for (U64 i = 0; i < N; i++) {
                    W a[16], b[16]; fill_state(a, sk, i);
                    for (int w = 0; w < 16; w++) b[w] = a[w] ^ D[w];
                    perm_fwd(v, a, R); perm_fwd(v, b, R);
                    for (int w = 0; w < 16; w++) {
                        W x = a[w] ^ b[w];
                        acc8[4*w] += SPREAD[x & 0xFF]; acc8[4*w+1] += SPREAD[(x >> 8) & 0xFF];
                        acc8[4*w+2] += SPREAD[(x >> 16) & 0xFF]; acc8[4*w+3] += SPREAD[x >> 24];
                    }
                    if (++pend == 255) {
                        for (int q = 0; q < 64; q++) for (int y = 0; y < 8; y++) lc[q*8+y] += (acc8[q] >> (8*y)) & 0xFF;
                        memset(acc8, 0, sizeof acc8); pend = 0;
                    }
                }
                for (int q = 0; q < 64; q++) for (int y = 0; y < 8; y++) lc[q*8+y] += (acc8[q] >> (8*y)) & 0xFF;
                #pragma omp critical
                for (int k = 0; k < 512; k++) cnt[k] += lc[k];
            }
            for (int k = 0; k < 512; k++) {
                double z = fabs((double)cnt[k] / (double)N - 0.5) / sd;
                if (z > best) { best = z; bd = dd; bk = k; }
                if (z > 5.0) over5++;
            }
        }
        int a = 0, rem = bd; while (rem >= 15 - a) { rem -= 15 - a; a++; }
        printf("  %-5s DL MSB pair R=%d, 120 inputs x %llu pairs: max %.2f sd (input w%d,w%d; out w%d bit %d), "
               "cells > 5 sd: %d / 61440 (null median max %.2f sd) (%.1f s)\n",
               VNAME[v], R, (unsigned long long)N, best, a, a + 1 + rem, bk / 32, bk % 32, over5,
               median_max_absz(61440), omp_get_wtime() - t0);
        if (R == 5 && best > 5.0) fail = 1;
    }
    printf("        -> %s\n", fail ? "FAIL" : "PASS");
    return fail;
}

/* ---- sac3 / dl4 (added 2026-12-24, definitions in the header) ---------- */
static double bonf_z(double cells) {   /* two-sided z with 2 Q(z) = 0.01 / cells */
    double lo = 0, hi = 12;
    for (int it = 0; it < 200; it++) { double mid = (lo + hi) / 2; if (norm_tail2(mid) > 0.01 / cells) lo = mid; else hi = mid; }
    return (lo + hi) / 2;
}
static int run_sac3(int v) {
    const U64 N = 1ULL << 16;
    const double sd = sqrt((double)N) / 2.0, lim = 5.6;
    double t0 = omp_get_wtime(), zmax = 0, psum = 0; int over = 0, nfix = 0, bi = 0, bo = 0;
    for (int ib = 0; ib < 512; ib++) {
        U64 sk = skey(7, (unsigned)ib);
        U64 cnt[512] = {0};
        #pragma omp parallel
        {
            U64 lc[512] = {0}, acc8[64]; memset(acc8, 0, sizeof acc8); int pend = 0;
            #pragma omp for schedule(static)
            for (U64 i = 0; i < N; i++) {
                W a[16], b[16]; fill_state(a, sk, i);
                memcpy(b, a, sizeof b); b[ib >> 5] ^= 1u << (ib & 31);
                perm_fwd(v, a, 3); perm_fwd(v, b, 3);
                for (int w = 0; w < 16; w++) {
                    W x = a[w] ^ b[w];
                    acc8[4*w] += SPREAD[x & 0xFF]; acc8[4*w+1] += SPREAD[(x >> 8) & 0xFF];
                    acc8[4*w+2] += SPREAD[(x >> 16) & 0xFF]; acc8[4*w+3] += SPREAD[x >> 24];
                }
                if (++pend == 255) {
                    for (int q = 0; q < 64; q++) for (int y = 0; y < 8; y++) lc[q*8+y] += (acc8[q] >> (8*y)) & 0xFF;
                    memset(acc8, 0, sizeof acc8); pend = 0;
                }
            }
            for (int q = 0; q < 64; q++) for (int y = 0; y < 8; y++) lc[q*8+y] += (acc8[q] >> (8*y)) & 0xFF;
            #pragma omp critical
            for (int k = 0; k < 512; k++) cnt[k] += lc[k];
        }
        for (int k = 0; k < 512; k++) {
            /* cnt index q*8+y is byte q, bit y: word q/4, bit 8*(q%4)+y */
            int ob = (k >> 3) / 4 * 32 + 8 * ((k >> 3) % 4) + (k & 7);
            double z = fabs((double)cnt[k] - (double)N / 2) / sd;
            psum += (double)cnt[k] / (double)N;
            if (cnt[k] == 0 || cnt[k] == N) nfix++;
            if (z > lim) over++;
            if (z > zmax) { zmax = z; bi = ib; bo = ob; }
        }
    }
    printf("  %-5s 3R SAC, 512 x 512 cells x %llu states: max |z| %.2f (in w%d bit %d -> out w%d bit %d), "
           "cells |z| > %.1f: %d / 262144, cells p in {0,1}: %d, mean p %.5f, exact 1%% Bonferroni z %.2f (%.1f s)\n",
           VNAME[v], (unsigned long long)N, zmax, bi / 32, bi % 32, bo / 32, bo % 32, lim, over, nfix,
           psum / 262144.0, bonf_z(262144.0), omp_get_wtime() - t0);
    printf("        -> %s\n", over ? "FAIL" : "PASS");
    return over != 0;
}
static int run_dl4(int v) {
    const U64 N = 1ULL << 22;
    const double sd = sqrt((double)N) / 2.0, lim = 5.0;
    const W DIN[2] = {0x00000001u, 0x80000000u};
    double t0 = omp_get_wtime(), zmax = 0; int over = 0, bd = 0, bj = 0, bt = 0;
    for (int dd = 0; dd < 2; dd++) {
        U64 sk = skey(8, (unsigned)dd);
        U64 zero[128] = {0};
        #pragma omp parallel
        {
            U64 lz[128] = {0};
            #pragma omp for schedule(static)
            for (U64 i = 0; i < N; i++) {
                W a[16], b[16]; fill_state(a, sk, i);
                memcpy(b, a, sizeof b); b[1] ^= DIN[dd];
                perm_fwd(v, a, 4); perm_fwd(v, b, 4);
                for (int j = 0; j < 4; j++) {
                    W da = a[4*j] ^ b[4*j], db = a[4*j+1] ^ b[4*j+1], dc = a[4*j+2] ^ b[4*j+2];
                    W m = dc ^ ror32(db, 24) ^ da;   /* bit t = c[t] ^ b[(t+24)&31] ^ a[t] */
                    for (int t = 0; t < 32; t++) lz[32*j+t] += !((m >> t) & 1u);
                }
            }
            #pragma omp critical
            for (int k = 0; k < 128; k++) zero[k] += lz[k];
        }
        for (int k = 0; k < 128; k++) {
            double z = fabs((double)zero[k] - (double)N / 2) / sd;
            if (z > lim) over++;
            if (z > zmax) { zmax = z; bd = dd; bj = k / 32; bt = k % 32; }
        }
    }
    printf("  %-5s 4R DL, dw1 in {0x00000001, 0x80000000} x %llu states, 256 cells: max |z| %.2f "
           "(dw1 0x%08x, row %d bit %d), cells |z| > %.1f: %d / 256, exact 1%% Bonferroni z %.2f (%.1f s)\n",
           VNAME[v], (unsigned long long)N, zmax, DIN[bd], bj, bt, lim, over, bonf_z(256.0), omp_get_wtime() - t0);
    printf("        -> %s\n", over ? "FAIL" : "PASS");
    return over != 0;
}

static int run_dl4r(int v) {
    const U64 N = 1ULL << 22;
    const double sd = sqrt((double)N) / 2.0, lim = 5.0;
    int pos[4][3];
    for (int j = 0; j < 4; j++) for (int r = 0; r < 3; r++) pos[j][r] = INV_ORDER[4 * j + r];
    double t0 = omp_get_wtime(), zmax[2] = {0, 0}; int over[2] = {0, 0}, bj[2] = {0, 0}, bt[2] = {0, 0};
    U64 sk = skey(9, 0);
    U64 zero[256] = {0};
    #pragma omp parallel
    {
        U64 lz[256] = {0};
        #pragma omp for schedule(static)
        for (U64 i = 0; i < N; i++) {
            W a[16], b[16]; fill_state(a, sk, i);
            memcpy(b, a, sizeof b); b[1] ^= 0x00000001u;
            perm_fwd(v, a, 4); perm_fwd(v, b, 4);
            for (int j = 0; j < 4; j++) {
                W da = a[pos[j][0]] ^ b[pos[j][0]], db = a[pos[j][1]] ^ b[pos[j][1]], dc = a[pos[j][2]] ^ b[pos[j][2]];
                W m1 = dc ^ ror32(db, 24) ^ da, m2 = dc ^ db ^ da;
                for (int t = 0; t < 32; t++) { lz[32*j+t] += !((m1 >> t) & 1u); lz[128+32*j+t] += !((m2 >> t) & 1u); }
            }
        }
        #pragma omp critical
        for (int k = 0; k < 256; k++) zero[k] += lz[k];
    }
    for (int k = 0; k < 256; k++) {
        int m = k / 128;
        double z = fabs((double)zero[k] - (double)N / 2) / sd;
        if (z > lim) over[m]++;
        if (z > zmax[m]) { zmax[m] = z; bj[m] = (k % 128) / 32; bt[m] = k % 32; }
    }
    printf("  %-5s 4R DL routed, dw1 = 0x00000001 x %llu states, rows (a,b,c) = (w%d,w%d,w%d) (w%d,w%d,w%d) (w%d,w%d,w%d) (w%d,w%d,w%d)\n",
           VNAME[v], (unsigned long long)N, pos[0][0], pos[0][1], pos[0][2], pos[1][0], pos[1][1], pos[1][2],
           pos[2][0], pos[2][1], pos[2][2], pos[3][0], pos[3][1], pos[3][2]);
    for (int m = 0; m < 2; m++)
        printf("        M%d %s: max |z| %.2f (row %d bit %d), cells |z| > %.1f: %d / 128\n", m + 1,
               m ? "c[t]^b[t]^a[t]        " : "c[t]^b[(t+24)&31]^a[t]", zmax[m], bj[m], bt[m], lim, over[m]);
    printf("        exact 1%% Bonferroni z for 256 cells %.2f (%.1f s)\n", bonf_z(256.0), omp_get_wtime() - t0);
    printf("        -> %s\n", over[0] + over[1] ? "FAIL" : "PASS");
    return over[0] + over[1] != 0;
}

/* ---- PractRand stream -------------------------------------------------- */
static int run_stream(int v, int R, U64 total) {
    setvbuf(stdout, 0, _IOFBF, 1 << 20);
    U64 done = 0, counter = 0;
    while (done < total) {
        W st[16];
        for (int i = 0; i < 16; i++) st[i] = 0x9e3779b9u * (W)(i + 1) + 0x1234567u;
        st[0] = (W)counter; st[1] = (W)(counter >> 32);
        perm_fwd(v, st, R);
        uint8_t out[64];
        for (int i = 0; i < 16; i++) { out[4*i] = (uint8_t)st[i]; out[4*i+1] = (uint8_t)(st[i] >> 8);
                                       out[4*i+2] = (uint8_t)(st[i] >> 16); out[4*i+3] = (uint8_t)(st[i] >> 24); }
        U64 n = total - done < 64 ? total - done : 64;
        if (fwrite(out, 1, (size_t)n, stdout) != n) return 0;
        done += n; counter++;
    }
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 0; i < 16; i++) INV_ORDER[ORDER[i]] = i;
    for (int x = 0; x < 256; x++) { U64 s = 0; for (int b = 0; b < 8; b++) if ((x >> b) & 1) s |= 1ULL << (8 * b); SPREAD[x] = s; }
    if (argc < 3) { fprintf(stderr, "usage: %s TEST VARIANT | stream VARIANT ROUNDS BYTES\n", argv[0]); return 2; }
    int vsel = -1;
    for (int v = 0; v < NVAR; v++) if (!strcmp(argv[2], VNAME[v])) vsel = v;
    if (vsel < 0 && strcmp(argv[2], "all")) { fprintf(stderr, "bad variant\n"); return 2; }
    if (!strcmp(argv[1], "stream")) {
        if (argc < 5 || vsel < 0) { fprintf(stderr, "stream needs one variant, ROUNDS, BYTES\n"); return 2; }
        return run_stream(vsel, atoi(argv[3]), strtoull(argv[4], 0, 10));
    }
    printf("PLAQUE-256 v0.4 red-team harness (cryptanalysis/v04_redteam.c): test %s, variant %s, seed 0x%llx, %d threads\n",
           argv[1], argv[2], (unsigned long long)SEED, omp_get_max_threads());
    printf("SELF-TEST\n");
    if (!selftest()) { printf("SELF-TEST FAILED\n"); return 1; }
    int v0 = vsel < 0 ? 0 : vsel, v1 = vsel < 0 ? NVAR - 1 : vsel, rc = 0;
    double t0 = omp_get_wtime();
    printf("TEST %s\n", argv[1]);
    for (int v = v0; v <= v1; v++) {
        int f;
        if (!strcmp(argv[1], "selftest")) f = 0;
        else if (!strcmp(argv[1], "bij")) { run_bij(v); f = 0; }
        else if (!strcmp(argv[1], "peel")) f = run_peel(v);
        else if (!strcmp(argv[1], "init")) f = run_init(v);
        else if (!strcmp(argv[1], "impdiff")) f = run_impdiff(v);
        else if (!strcmp(argv[1], "zerosum")) f = run_zerosum(v);
        else if (!strcmp(argv[1], "cube20")) { run_cube20(v); f = 0; }
        else if (!strcmp(argv[1], "dl")) f = run_dl(v);
        else if (!strcmp(argv[1], "idcheck")) f = run_idcheck(v);
        else if (!strcmp(argv[1], "sac3")) f = run_sac3(v);
        else if (!strcmp(argv[1], "dl4")) f = run_dl4(v);
        else if (!strcmp(argv[1], "dl4r")) f = run_dl4r(v);
        else { fprintf(stderr, "bad test\n"); return 2; }
        rc |= f;
        fflush(stdout);
    }
    printf("DONE %s %s in %.1f s\n", argv[1], argv[2], omp_get_wtime() - t0);
    return 0;
}
