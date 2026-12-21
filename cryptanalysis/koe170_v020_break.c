/* Experiment 170. Break attempts against PLAQUE-256 v0.2.0.
 * Countdown V2 permutation, init pre-mix, and the duplex AEAD.
 * Public test data only. Not a security certification.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#ifdef _OPENMP
#include <omp.h>
#endif

static const uint32_t T[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};
static const int ORDER[16] = {
    1, 6, 11, 12, 5, 10, 15, 0, 9, 14, 3, 4, 13, 2, 7, 8
};
static const uint8_t MAGIC_N[8] = {0x4a, 0x37, 0x30, 0x37, 0x37, 0x2d, 0x76, 0x33};
static const uint8_t MAGIC_X[8] = {0x4a, 0x37, 0x30, 0x37, 0x37, 0x2d, 0x78, 0x33};
static const char *ZERO8 =
    "7e0743f0c25a6e54cd646505b50802189c0c0c3b9bce05c2acaab83d03f90ebb"
    "945e3d2de827e593c75ebfa6b708c1e24427f3a4fe4f7a3ad4ce37bbfadc4101";
static const char *ZERO12 =
    "7883f04daa0c13707228f48491f10321b624c1b0a44bfbf76c93f710aba6ed53"
    "2299551ecf91015501e046b262e859f430a79194a137a753ccd016e5b62c5508";

static inline uint32_t ror32(uint32_t v, unsigned i) {
    i &= 31u;
    return (v >> i) | (v << ((32u - i) & 31u));
}
static inline int pop32(uint32_t x) {
    return __builtin_popcount(x);
}
static uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}
static void fill_state(uint32_t s[16], uint64_t n) {
    for (int i = 0; i < 16; i += 2) {
        uint64_t z = mix64(n + (uint64_t)i * 0x9e3779b97f4a7c15ull);
        s[i] = (uint32_t)z;
        s[i + 1] = (uint32_t)(z >> 32);
    }
}
static void route(uint32_t s[16]) {
    uint32_t n[16];
    for (int i = 0; i < 16; i++)
        n[i] = s[ORDER[i]];
    memcpy(s, n, 64);
}
static void unroute(uint32_t s[16]) {
    uint32_t n[16];
    for (int i = 0; i < 16; i++)
        n[ORDER[i]] = s[i];
    memcpy(s, n, 64);
}
static void rows_fwd(uint32_t s[16], int r) {
    for (int j = 0; j < 4; j++) {
        uint32_t *p = s + 4 * j;
        uint32_t rc = (uint32_t)(65 + 4 * r + j);
        uint32_t k = T[r & 7] + 0x9e3779b9u * rc;
        uint32_t a = p[0] ^ p[3] ^ rc;
        uint32_t b = p[1] + ror32(k + a + p[3], ((a ^ rc) * 0x9e3779b9u) >> 27);
        uint32_t c = p[2] ^ b;
        uint32_t d = p[3] ^ ror32(k + c + a, ((c ^ rc) * 0x9e3779b9u) >> 27);
        p[0] = a;
        p[1] = b;
        p[2] = c;
        p[3] = d;
    }
}
static void rows_inv(uint32_t s[16], int r) {
    for (int j = 0; j < 4; j++) {
        uint32_t *p = s + 4 * j;
        uint32_t rc = (uint32_t)(65 + 4 * r + j);
        uint32_t k = T[r & 7] + 0x9e3779b9u * rc;
        uint32_t a = p[0], b = p[1], c = p[2], d = p[3];
        uint32_t od = d ^ ror32(k + c + a, ((c ^ rc) * 0x9e3779b9u) >> 27);
        uint32_t oc = c ^ b;
        uint32_t ob = b - ror32(k + a + od, ((a ^ rc) * 0x9e3779b9u) >> 27);
        uint32_t oa = a ^ od ^ rc;
        p[0] = oa;
        p[1] = ob;
        p[2] = oc;
        p[3] = od;
    }
}
static void perm(uint32_t s[16], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        rows_fwd(s, r);
        route(s);
    }
}
static void invperm(uint32_t s[16], int rounds) {
    for (int r = 0; r < rounds; r++) {
        unroute(s);
        rows_inv(s, r);
    }
}
static void premix(uint32_t w[16]) {
    for (int k = 0; k < 8; k++)
        w[k] += ror32(w[k + 8], 13);
}
static void step_bytes(uint8_t s[64], uint8_t mark, int rounds) {
    uint32_t w[16];
    s[60] ^= mark;
    memcpy(w, s, 64);
    perm(w, rounds);
    memcpy(s, w, 64);
}
static void seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, uint32_t an,
                 const uint8_t *pt, uint32_t n, uint8_t *ct, uint8_t tag[16], int rounds,
                 const uint8_t magic[8]) {
    uint8_t s[64];
    uint32_t w[16];
    memset(s, 0, 64);
    memcpy(s, magic, 8);
    memcpy(s + 16, nonce, 12);
    memcpy(s + 32, key, 32);
    memcpy(w, s, 64);
    premix(w);
    memcpy(s, w, 64);
    step_bytes(s, 0x71, rounds);
    step_bytes(s, 0x72, rounds);
    for (int i = 0; i < 32; i++)
        s[32 + i] ^= key[i];
    for (uint32_t j = 0; j < an; j++) {
        s[j % 32] ^= ad[j];
        if (j % 32 == 31)
            step_bytes(s, 0x73, rounds);
    }
    s[an % 32] ^= 1;
    step_bytes(s, 0x74, rounds);
    for (uint32_t j = 0; j < n; j++) {
        uint8_t out = pt[j] ^ s[j % 32];
        ct[j] = out;
        s[j % 32] = out;
        if (j % 32 == 31)
            step_bytes(s, 0x75, rounds);
    }
    s[n % 32] ^= 1;
    for (int i = 0; i < 32; i++)
        s[32 + i] ^= key[i];
    for (int i = 0; i < 4; i++) {
        s[32 + i] ^= (uint8_t)(an >> (8 * i));
        s[40 + i] ^= (uint8_t)(n >> (8 * i));
    }
    step_bytes(s, 0x76, rounds);
    step_bytes(s, 0x77, rounds);
    for (int i = 0; i < 16; i++)
        tag[i] = s[32 + i] ^ key[i];
}
static int hex_eq(const uint32_t s[16], const char *hex) {
    char out[129];
    uint8_t b[64];
    memcpy(b, s, 64);
    for (int i = 0; i < 64; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
    out[128] = 0;
    return strcmp(out, hex) == 0;
}
static double threshold(uint64_t n) {
    return 4.5 / (2.0 * sqrt((double)n));
}
static void count_diff(const uint32_t a[16], const uint32_t b[16], uint64_t ones[512]) {
    for (int w = 0; w < 16; w++) {
        uint32_t x = a[w] ^ b[w];
        for (int bit = 0; bit < 32; bit++)
            ones[w * 32 + bit] += (x >> bit) & 1u;
    }
}
static void report_bias(const char *name, int rounds, uint64_t n, const uint64_t *ones, int nbits) {
    double thr = threshold(n);
    double maxb = 0;
    int over = 0;
    for (int i = 0; i < nbits; i++) {
        double p = (double)ones[i] / (double)n;
        double b = fabs(p - 0.5);
        if (b > maxb)
            maxb = b;
        if (b > thr)
            over++;
    }
    printf("%s r=%d N=%llu thr=%.6f max|p-0.5|=%.6f bits_over=%d\n", name, rounds,
           (unsigned long long)n, thr, maxb, over);
    if (maxb > 0.4 && nbits == 512) {
        printf("    constant-bias words:");
        for (int w = 0; w < 16; w++) {
            int fixed = 0;
            for (int b = 0; b < 32; b++) {
                double p = (double)ones[w * 32 + b] / (double)n;
                if (fabs(p - 0.5) > 0.4)
                    fixed++;
            }
            if (fixed)
                printf(" w%d:%d", w, fixed);
        }
        printf("\n");
    }
}

static int self_check(void) {
    uint32_t s[16];
    uint8_t key[32], nonce[12], ad[4], pt[7], ct[7], tag[16];
    int bad = 0;
    memset(s, 0, 64);
    perm(s, 8);
    bad |= !hex_eq(s, ZERO8);
    memset(s, 0, 64);
    perm(s, 12);
    bad |= !hex_eq(s, ZERO12);
    for (uint64_t i = 0; i < 100000; i++) {
        uint32_t a[16], b[16];
        fill_state(a, 0x170000 + i);
        memcpy(b, a, 64);
        perm(a, 8);
        invperm(a, 8);
        if (memcmp(a, b, 64) != 0) {
            bad = 1;
            break;
        }
    }
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)i;
    for (int i = 0; i < 12; i++)
        nonce[i] = (uint8_t)i;
    for (int i = 0; i < 4; i++)
        ad[i] = (uint8_t)i;
    for (int i = 0; i < 7; i++)
        pt[i] = (uint8_t)i;
    seal(key, nonce, ad, 4, pt, 7, ct, tag, 8, MAGIC_N);
    bad |= memcmp(ct, (uint8_t[]){0x80, 0x2e, 0x29, 0xcb, 0x70, 0xea, 0xcf}, 7) != 0;
    bad |= memcmp(tag,
                  (uint8_t[]){0x83, 0x0c, 0xd7, 0x6b, 0x9a, 0xaa, 0xf4, 0xf6, 0xce, 0x00, 0xe4,
                              0x67, 0xf0, 0x01, 0x72, 0x44},
                  16) != 0;
    seal(key, nonce, ad, 4, pt, 7, ct, tag, 12, MAGIC_X);
    bad |= memcmp(ct, (uint8_t[]){0x86, 0xe2, 0x13, 0x80, 0xc6, 0x75, 0x42}, 7) != 0;
    printf("CHECK zero-input, inverse x100000, python KAT: %s\n", bad ? "FAIL" : "PASS");
    return bad;
}

static void avalanche(void) {
    printf("AVALANCHE single-bit input, 64 bases, mean output Hamming weight\n");
    for (int rounds = 1; rounds <= 8; rounds++) {
        double best = 512, worst = 0;
        int best_bit = -1;
        for (int bit = 0; bit < 512; bit++) {
            double sum = 0;
            for (int n = 0; n < 64; n++) {
                uint32_t a[16], b[16];
                int hw = 0;
                fill_state(a, 0xA11u + (uint64_t)n * 0x1000u + (unsigned)rounds);
                memcpy(b, a, 64);
                b[bit / 32] ^= 1u << (bit % 32);
                perm(a, rounds);
                perm(b, rounds);
                for (int w = 0; w < 16; w++)
                    hw += pop32(a[w] ^ b[w]);
                sum += hw;
            }
            sum /= 64.0;
            if (sum < best) {
                best = sum;
                best_bit = bit;
            }
            if (sum > worst)
                worst = sum;
        }
        printf("  r=%d best_bit=%d mean_hw=%.2f worst_mean_hw=%.2f\n", rounds, best_bit, best,
               worst);
    }
}

static void differential(void) {
    const uint64_t N = 1ull << 20;
    struct {
        const char *name;
        int word;
        uint32_t delta;
    } deltas[] = {{"w0bit0", 0, 1u}, {"w0msb", 0, 0x80000000u}, {"w8bit0", 8, 1u}};
    printf("DIFF permutation output bias\n");
    for (int rounds = 1; rounds <= 8; rounds++) {
        for (unsigned d = 0; d < 3; d++) {
            uint64_t ones[512];
            memset(ones, 0, sizeof ones);
#pragma omp parallel
            {
                uint64_t local[512];
                memset(local, 0, sizeof local);
#pragma omp for schedule(static)
                for (uint64_t i = 0; i < N; i++) {
                    uint32_t a[16], b[16];
                    fill_state(a, 0xD1FFull ^ (i * 0x9e3779b97f4a7c15ull) ^ ((uint64_t)rounds << 48));
                    memcpy(b, a, 64);
                    b[deltas[d].word] ^= deltas[d].delta;
                    perm(a, rounds);
                    perm(b, rounds);
                    count_diff(a, b, local);
                }
#pragma omp critical
                for (int b = 0; b < 512; b++)
                    ones[b] += local[b];
            }
            printf("  delta=%s ", deltas[d].name);
            report_bias("perm", rounds, N, ones, 512);
        }
    }
}

static void boomerang(void) {
    const uint64_t N = 1ull << 18;
    printf("BOOMERANG quartet, delta=w0 MSB, full 512-bit return and w0 return\n");
    for (int rounds = 1; rounds <= 6; rounds++) {
        uint64_t full = 0, w0 = 0;
#pragma omp parallel reduction(+ : full, w0)
        {
#pragma omp for schedule(static)
            for (uint64_t i = 0; i < N; i++) {
                uint32_t x0[16], x1[16], y0[16], y1[16];
                fill_state(x0, 0xB00u ^ (i * 0x9e3779b97f4a7c15ull));
                memcpy(x1, x0, 64);
                x1[0] ^= 0x80000000u;
                memcpy(y0, x0, 64);
                memcpy(y1, x1, 64);
                perm(y0, rounds);
                perm(y1, rounds);
                y0[0] ^= 0x80000000u;
                y1[0] ^= 0x80000000u;
                invperm(y0, rounds);
                invperm(y1, rounds);
                {
                    int eq = 1;
                    for (int w = 0; w < 16; w++) {
                        uint32_t d = y0[w] ^ y1[w];
                        uint32_t expect = w == 0 ? 0x80000000u : 0;
                        eq &= d == expect;
                    }
                    if ((y0[0] ^ y1[0]) == 0x80000000u)
                        w0++;
                    if (eq)
                        full++;
                }
            }
        }
        printf("  r=%d N=%llu w0_returns=%llu full_returns=%llu random_w0=%.4f\n", rounds,
               (unsigned long long)N, (unsigned long long)w0, (unsigned long long)full,
               (double)N / 4294967296.0);
    }
}

static int cube_sum(int rounds, int dim, uint64_t seed) {
    uint32_t sum[16];
    memset(sum, 0, sizeof sum);
    for (uint64_t m = 0; m < (1ull << dim); m++) {
        uint32_t s[16];
        fill_state(s, seed);
        s[0] ^= (uint32_t)m;
        if (dim > 32)
            s[1] ^= (uint32_t)(m >> 32);
        perm(s, rounds);
        for (int i = 0; i < 16; i++)
            sum[i] ^= s[i];
    }
    for (int i = 0; i < 16; i++)
        if (sum[i])
            return 0;
    return 1;
}
static void cubes(void) {
    printf("CUBE zero-sum of permutation outputs\n");
    for (int dim = 8; dim <= 16; dim += 4) {
        for (int rounds = 1; rounds <= 6; rounds++) {
            int z = 0;
            for (int c = 0; c < 4; c++)
                z += cube_sum(rounds, dim, 0xC0BEu + (uint64_t)c * 0x10000u + (unsigned)dim);
            printf("  d=%d r=%d zero=%d/4\n", dim, rounds, z);
        }
    }
    for (int rounds = 1; rounds <= 4; rounds++) {
        int z = 0;
        for (int c = 0; c < 2; c++)
            z += cube_sum(rounds, 20, 0x20u + (uint64_t)c * 0x1000u);
        printf("  d=20 r=%d zero=%d/2\n", rounds, z);
    }
}

static void aead_attacks(void) {
    uint8_t key[32], nonce[12], ct1[32], ct2[32], tag1[16], tag2[16];
    int collisions = 0, profile_equal = 0;
    double ham = 0;
    printf("AEAD structural attempts\n");
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)(i * 7 + 3);
    for (int i = 0; i < 12; i++)
        nonce[i] = (uint8_t)(0xa0 + i);
    seal(key, nonce, NULL, 0, (const uint8_t *)"abcdefgH", 8, ct1, tag1, 8, MAGIC_N);
    seal(key, nonce, NULL, 0, (const uint8_t *)"abcdefgX", 8, ct2, tag2, 8, MAGIC_N);
    {
        int prefix = memcmp(ct1, ct2, 7) == 0;
        int last = (ct1[7] ^ ct2[7]) == ('H' ^ 'X');
        int tags_differ = memcmp(tag1, tag2, 16) != 0;
        printf("  nonce_reuse shared_prefix_ct=%s last_byte_xor=%s tags_differ=%s\n",
               prefix ? "yes" : "NO", last ? "yes" : "NO", tags_differ ? "yes" : "NO");
    }
    tag2[0] = tag1[0] ^ 1;
    printf("  flipped_tag_matches_recomputed=%s\n", tag2[0] == tag1[0] ? "yes" : "no");
    for (int an = 0; an <= 31; an++) {
        for (int n = 0; n <= 31; n++) {
            uint8_t A[32], B[32], C[32], T[16];
            for (int i = 0; i < an; i++)
                A[i] = (uint8_t)(an + i);
            for (int i = 0; i < n; i++)
                B[i] = (uint8_t)(n * 3 + i);
            seal(key, nonce, A, an, B, n, C, T, 8, MAGIC_N);
            for (int an2 = 0; an2 <= an; an2++) {
                int nmax = an2 == an ? n : 31;
                for (int n2 = 0; n2 <= nmax; n2++) {
                    uint8_t A2[32], B2[32], C2[32], T2[16];
                    if (an2 == an && n2 == n)
                        continue;
                    for (int i = 0; i < an2; i++)
                        A2[i] = (uint8_t)(an2 + i);
                    for (int i = 0; i < n2; i++)
                        B2[i] = (uint8_t)(n2 * 3 + i);
                    seal(key, nonce, A2, an2, B2, n2, C2, T2, 8, MAGIC_N);
                    if (n == n2 && memcmp(C, C2, n) == 0 && memcmp(T, T2, 16) == 0)
                        collisions++;
                }
            }
        }
    }
    printf("  length_grid_32x32 same_ct_and_tag_collisions=%d\n", collisions);
    for (int i = 0; i < 256; i++) {
        uint8_t k[32], n12[12], m[16], c1[16], c2[16], t1[16], t2[16];
        int h = 0;
        for (int j = 0; j < 32; j++)
            k[j] = (uint8_t)(mix64(0x111u + i) >> (j % 8));
        for (int j = 0; j < 12; j++)
            n12[j] = (uint8_t)(i + j);
        for (int j = 0; j < 16; j++)
            m[j] = (uint8_t)(255 - j);
        seal(k, n12, m, 16, NULL, 0, c1, t1, 8, MAGIC_N);
        seal(k, n12, NULL, 0, m, 16, c2, t2, 8, MAGIC_X);
        if (memcmp(t1, t2, 16) == 0)
            profile_equal++;
        seal(k, n12, NULL, 0, m, 16, c2, t2, 8, MAGIC_N);
        for (int b = 0; b < 16; b++)
            h += pop32((uint32_t)(t1[b] ^ t2[b]));
        ham += h;
    }
    printf("  profile_tag_collisions_normal_vs_extra_safe=%d/256\n", profile_equal);
    printf("  ad_only_vs_msg_only mean_tag_hamming=%.2f (of 128)\n", ham / 256.0);
}

static void nonce_differential(void) {
    const uint64_t N = 1ull << 18;
    int rounds_list[] = {1, 2, 3, 4, 5, 6, 8, 12};
    printf("AEAD nonce-bit0 tag differential, empty message\n");
    for (unsigned ri = 0; ri < sizeof rounds_list / sizeof rounds_list[0]; ri++) {
        int rounds = rounds_list[ri];
        const uint8_t *magic = rounds == 12 ? MAGIC_X : MAGIC_N;
        uint64_t ones[128];
        memset(ones, 0, sizeof ones);
#pragma omp parallel
        {
            uint64_t local[128];
            memset(local, 0, sizeof local);
#pragma omp for schedule(static)
            for (uint64_t i = 0; i < N; i++) {
                uint8_t key[32], nonce[12], tag1[16], tag2[16];
                uint64_t z = mix64(0xAEu + i * 0x9e3779b97f4a7c15ull);
                for (int b = 0; b < 32; b++)
                    key[b] = (uint8_t)(mix64(z + b) >> 3);
                for (int b = 0; b < 12; b++)
                    nonce[b] = (uint8_t)(mix64(z + 100 + b) >> 9);
                seal(key, nonce, NULL, 0, NULL, 0, NULL, tag1, rounds, magic);
                nonce[0] ^= 1;
                seal(key, nonce, NULL, 0, NULL, 0, NULL, tag2, rounds, magic);
                for (int b = 0; b < 16; b++) {
                    uint8_t x = tag1[b] ^ tag2[b];
                    for (int bit = 0; bit < 8; bit++)
                        local[b * 8 + bit] += (x >> bit) & 1u;
                }
            }
#pragma omp critical
            for (int b = 0; b < 128; b++)
                ones[b] += local[b];
        }
        printf("  ");
        report_bias("tag", rounds, N, ones, 128);
    }
}

static void keystream(int rounds, const uint8_t magic[8]) {
    enum { N = 1 << 18 };
    uint8_t *pt = calloc(N, 1);
    uint8_t *ct = malloc(N);
    uint8_t key[32], nonce[12], tag[16];
    uint64_t bins[256];
    double chi = 0, z;
    memset(bins, 0, sizeof bins);
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)(1 + i);
    for (int i = 0; i < 12; i++)
        nonce[i] = (uint8_t)(9 + i);
    seal(key, nonce, (const uint8_t *)"aad-16-bytes!!!!", 16, pt, N, ct, tag, rounds, magic);
    for (int i = 0; i < N; i++)
        bins[ct[i]]++;
    for (int i = 0; i < 256; i++) {
        double d = (double)bins[i] - (N / 256.0);
        chi += d * d / (N / 256.0);
    }
    z = (chi - 255.0) / sqrt(2.0 * 255.0);
    printf("KEYSTREAM r=%d bytes=%d chi2=%.1f z=%.2f (df=255)\n", rounds, N, chi, z);
    free(pt);
    free(ct);
}

int main(void) {
#ifdef _OPENMP
    printf("threads=%d\n", omp_get_max_threads());
#endif
    if (self_check())
        return 1;
    avalanche();
    differential();
    boomerang();
    cubes();
    aead_attacks();
    nonce_differential();
    keystream(8, MAGIC_N);
    keystream(12, MAGIC_X);
    printf("DONE\n");
    return 0;
}
