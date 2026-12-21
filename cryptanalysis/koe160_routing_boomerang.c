#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <omp.h>

typedef uint32_t W;

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};

static const int ORDER[16] = {
    1, 6, 11, 12, 5, 10, 15, 0,
    9, 14, 3, 4, 13, 2, 7, 8
};

static const int INV_ORDER[16] = {
    7, 0, 13, 10, 11, 4, 1, 14,
    15, 8, 5, 2, 3, 12, 9, 6
};

static inline W lookup(W t, W x) {
    W m = x * 0x9E3779B9u;
    unsigned i = m >> 27;
    return (t >> i) | (t << ((0u - i) & 31u));
}

static void perm_fwd(W s[16], int rounds) {
    for (int r = 0; r < rounds; r++) {
        W t = T_TAB[r & 7];
        for (int j = 0; j < 4; j++) {
            W *p = s + 4 * j;
            p[0] ^= p[3] ^ (W)(65 + 4 * r + j);
            p[1] += lookup(t, p[0]);
            p[2] ^= p[1];
            p[3] ^= lookup(t, p[2]);
        }
        W tmp[16];
        for (int i = 0; i < 16; i++) tmp[i] = s[ORDER[i]];
        memcpy(s, tmp, 64);
    }
}

static void perm_inv(W s[16], int rounds) {
    for (int r = rounds - 1; r >= 0; r--) {
        W tmp[16];
        for (int i = 0; i < 16; i++) tmp[i] = s[INV_ORDER[i]];
        memcpy(s, tmp, 64);
        W t = T_TAB[r & 7];
        for (int j = 0; j < 4; j++) {
            W *p = s + 4 * j;
            p[3] ^= lookup(t, p[2]);
            p[2] ^= p[1];
            p[1] -= lookup(t, p[0]);
            p[0] ^= p[3] ^ (W)(65 + 4 * r + j);
        }
    }
}

static inline uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static int run_roundtrip(uint64_t trials) {
    uint64_t fails = 0;
    const int rounds_list[] = {1, 4, 6, 8, 10, 12};
    #pragma omp parallel for reduction(+:fails)
    for (uint64_t i = 0; i < trials; i++) {
        uint64_t seed = 0x9E3779B97F4A7C15ULL ^ i;
        W orig[16], st[16];
        for (int k = 0; k < 16; k++) orig[k] = st[k] = (W)splitmix64(&seed);
        int r = rounds_list[i % 6];
        perm_fwd(st, r);
        perm_inv(st, r);
        if (memcmp(orig, st, 64) != 0) fails++;
    }
    printf("=== 1. ROUND-TRIP CHECK (%llu random states, r in {1,4,6,8,10,12}) ===\n",
           (unsigned long long)trials);
    printf("  Mismatches: %llu / %llu (%.2f%% recovery)\n\n",
           (unsigned long long)fails, (unsigned long long)trials,
           100.0 * (1.0 - (double)fails / (double)trials));
    return fails != 0;
}

static void run_sac(int samples_per_bit) {
    printf("=== 2. SAC / AVALANCHE TEST (512x512 bits, %d random states per input bit) ===\n",
           samples_per_bit);
    for (int r = 1; r <= 8; r++) {
        uint64_t cnt[512] = {0};
        double ts = omp_get_wtime();
        #pragma omp parallel
        {
            uint64_t lcnt[512] = {0};
            uint64_t seed = 0xA5A5A5A512345678ULL ^ ((uint64_t)omp_get_thread_num() * 7919 + r * 131);
            #pragma omp for schedule(static)
            for (int b = 0; b < 512; b++) {
                for (int s = 0; s < samples_per_bit; s++) {
                    W base[16], flip[16];
                    for (int k = 0; k < 16; k++) base[k] = flip[k] = (W)splitmix64(&seed);
                    flip[b >> 5] ^= 1u << (b & 31);
                    perm_fwd(base, r);
                    perm_fwd(flip, r);
                    for (int w = 0; w < 16; w++) {
                        W d = base[w] ^ flip[w];
                        for (int bit = 0; bit < 32; bit++) lcnt[w * 32 + bit] += (d >> bit) & 1u;
                    }
                }
            }
            #pragma omp critical
            for (int k = 0; k < 512; k++) cnt[k] += lcnt[k];
        }
        double n = (double)samples_per_bit * 512.0;
        double sum_abs = 0.0, max_abs = 0.0, chi2 = 0.0;
        int over5 = 0;
        double thr5 = 5.0 / (2.0 * sqrt(n));
        for (int k = 0; k < 512; k++) {
            double bias = fabs((double)cnt[k] / n - 0.5);
            sum_abs += bias;
            if (bias > max_abs) max_abs = bias;
            if (bias > thr5) over5++;
            chi2 += ((double)cnt[k] - 0.5 * n) * ((double)cnt[k] - 0.5 * n) / (0.25 * n);
        }
        printf("  r=%d: mean|p-0.5|=%.5f max|p-0.5|=%.5f (5s=%.4f, over=%d/512) chi2/512=%.3f (%.1fs)\n",
               r, sum_abs / 512.0, max_abs, thr5, over5, chi2 / 512.0, omp_get_wtime() - ts);
        fflush(stdout);
    }
    printf("\n");
}

static void run_integral(void) {
    const uint64_t N = 65536ULL;
    printf("=== 3. INTEGRAL / SQUARE BALANCE TEST (2^16 inputs, r=1..6) ===\n");
    for (int mode = 0; mode < 2; mode++) {
        for (int r = 1; r <= 6; r++) {
            double ts = omp_get_wtime();
            uint64_t parity[16] = {0};
            #pragma omp parallel
            {
                uint64_t lpar[16] = {0};
                #pragma omp for schedule(static)
                for (uint64_t i = 0; i < N; i++) {
                    uint64_t seed = 0xDEADBEEFCAFEBABEULL ^ ((i >> 12) * 0x9E3779B9ULL);
                    W st[16];
                    for (int k = 0; k < 16; k++) st[k] = (W)splitmix64(&seed);
                    if (mode == 0) st[0] = (st[0] & 0xFFFF0000u) | (W)(i & 0xFFFFu);
                    else           st[0] = (W)(i * 0x9E3779B9u);
                    perm_fwd(st, r);
                    for (int w = 0; w < 16; w++) lpar[w] ^= (uint64_t)st[w];
                }
                #pragma omp critical
                for (int w = 0; w < 16; w++) parity[w] ^= lpar[w];
            }
            int nonzero = 0;
            for (int w = 0; w < 16; w++) if (parity[w]) nonzero++;
            printf("  mode=%s r=%d: unbalanced words %d/16 %s (%.2fs)\n",
                   mode == 0 ? "16-bit half-word" : "32-bit word    ", r, nonzero,
                   nonzero ? "(BALANCED=NO)" : "(BALANCED=YES)", omp_get_wtime() - ts);
            fflush(stdout);
        }
    }
    printf("\n");
}

static void run_boomerang(uint64_t N) {
    const W deltas[3] = {0x80000000u, 0x00000001u, 0xFFFFFFFFu};
    const char *names[3] = {"MSB XOR 0x80000000", "LSB XOR 0x00000001", "Full-word XOR 0xFFFFFFFF"};
    const int rlist[5] = {6, 7, 8, 10, 12};
    double exp_word = (double)N / 4294967296.0;
    double exp_rest = 15.0 * exp_word;
    double z99 = 2.5758293035489004; // 99% two-sided normal quantile

    printf("=== 4. EXTENDED BOOMERANG TEST (N=%llu pairs, expected w0=%.4f, w1..15=%.2f) ===\n",
           (unsigned long long)N, exp_word, exp_rest);
    for (int t = 0; t < 3; t++) {
        printf("  Input difference: %s\n", names[t]);
        for (int ri = 0; ri < 5; ri++) {
            int r = rlist[ri];
            double ts = omp_get_wtime();
            uint64_t hits_w0 = 0, hits_rest = 0;
            #pragma omp parallel reduction(+:hits_w0, hits_rest)
            {
                uint64_t seed = 0xF00DBEEF12345678ULL ^ ((uint64_t)omp_get_thread_num() * 10009 + r * 37 + t);
                #pragma omp for schedule(static)
                for (uint64_t i = 0; i < N; i++) {
                    W p1[16], p2[16];
                    for (int k = 0; k < 16; k++) p1[k] = p2[k] = (W)splitmix64(&seed);
                    p2[0] ^= deltas[t];
                    perm_fwd(p1, r);
                    perm_fwd(p2, r);
                    p1[0] ^= deltas[t];
                    p2[0] ^= deltas[t];
                    perm_inv(p1, r);
                    perm_inv(p2, r);
                    if ((p1[0] ^ p2[0]) == deltas[t]) hits_w0++;
                    W neq = 0;
                    for (int w = 1; w < 16; w++) neq |= p1[w] ^ p2[w];
                    if (neq == 0) hits_rest++;
                }
            }
            double lo_w = fmax(0.0, exp_word - z99 * sqrt(exp_word));
            double hi_w = exp_word + z99 * sqrt(exp_word);
            double lo_r = fmax(0.0, exp_rest - z99 * sqrt(exp_rest));
            double hi_r = exp_rest + z99 * sqrt(exp_rest);
            printf("    r=%2d: w0=%llu [99%% CI %.2f..%.2f] | w1..15 zero-return=%llu [99%% CI %.2f..%.2f] (%.1fs)\n",
                   r, (unsigned long long)hits_w0, lo_w, hi_w,
                   (unsigned long long)hits_rest, lo_r, hi_r, omp_get_wtime() - ts);
            fflush(stdout);
        }
    }
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--bench") == 0) {
        uint64_t N = 50000000ULL;
        for (int idx = 0; idx < 2; idx++) {
            int r = idx == 0 ? 6 : 12;
            double ts = omp_get_wtime();
            uint64_t sink = 0;
            #pragma omp parallel reduction(+:sink)
            {
                uint64_t seed = 12345 ^ omp_get_thread_num();
                #pragma omp for
                for (uint64_t i = 0; i < N; i++) {
                    W a[16], b[16];
                    for (int k = 0; k < 16; k++) a[k] = b[k] = (W)splitmix64(&seed);
                    b[0] ^= 0x80000000u;
                    perm_fwd(a, r); perm_fwd(b, r);
                    a[0] ^= 0x80000000u; b[0] ^= 0x80000000u;
                    perm_inv(a, r); perm_inv(b, r);
                    if ((a[0] ^ b[0]) == 0x80000000u) sink++;
                }
            }
            double dt = omp_get_wtime() - ts;
            printf("bench r=%d: %.0f pairs/s (sink=%llu)\n", r, (double)N / dt, (unsigned long long)sink);
        }
        return 0;
    }

    uint64_t N = (argc > 1) ? strtoull(argv[1], NULL, 10) : 2000000000ULL;
    double t0 = omp_get_wtime();
    if (run_roundtrip(1000000ULL)) return 1;
    run_sac(64);
    run_integral();
    if (argc > 1 && strcmp(argv[1], "--fast") == 0) return 0;
    run_boomerang(N);
    printf("\nExperiment 160 complete! Total time: %.1f s (%.2f h)\n",
           omp_get_wtime() - t0, (omp_get_wtime() - t0) / 3600.0);
    return 0;
}
