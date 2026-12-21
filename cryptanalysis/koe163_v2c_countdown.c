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

#define PHI32 0x9E3779B9u

static inline W ror32(W v, unsigned i) {
    return (v >> i) | (v << ((0u - i) & 31u));
}

static inline uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void premix(W s[16]) {
    for (int k = 0; k < 8; k++) s[k] += ror32(s[k + 8], 13);
}

static void unpremix(W s[16]) {
    for (int k = 0; k < 8; k++) s[k] -= ror32(s[k + 8], 13);
}

static void round_fwd(W s[16], int r) {
    for (int j = 0; j < 4; j++) {
        W *p = s + 4 * j;
        W rc = (W)(65 + 4 * r + j);
        W k = T_TAB[r & 7] + PHI32 * rc;
        p[0] ^= p[3] ^ rc;
        p[1] += ror32(k + p[0] + p[3], ((p[0] ^ rc) * PHI32) >> 27);
        p[2] ^= p[1];
        p[3] ^= ror32(k + p[2] + p[0], ((p[2] ^ rc) * PHI32) >> 27);
    }
    W tmp[16];
    for (int i = 0; i < 16; i++) tmp[i] = s[ORDER[i]];
    memcpy(s, tmp, 64);
}

static void round_inv(W s[16], int r) {
    W tmp[16];
    for (int i = 0; i < 16; i++) tmp[i] = s[INV_ORDER[i]];
    memcpy(s, tmp, 64);
    for (int j = 0; j < 4; j++) {
        W *p = s + 4 * j;
        W rc = (W)(65 + 4 * r + j);
        W k = T_TAB[r & 7] + PHI32 * rc;
        p[3] ^= ror32(k + p[2] + p[0], ((p[2] ^ rc) * PHI32) >> 27);
        p[2] ^= p[1];
        p[1] -= ror32(k + p[0] + p[3], ((p[0] ^ rc) * PHI32) >> 27);
        p[0] ^= p[3] ^ rc;
    }
}

/* V2_C with countdown round index: r = R-1, R-2, ..., 0. */
static void v2c_fwd(W s[16], int rounds) {
    premix(s);
    for (int r = rounds - 1; r >= 0; r--) round_fwd(s, r);
}

/* Inverse undoes rounds r = 0, 1, ..., R-1, then the init pre-mix. */
static void v2c_inv(W s[16], int rounds) {
    for (int r = 0; r < rounds; r++) round_inv(s, r);
    unpremix(s);
}

static int popcnt512(const W s[16]) {
    int n = 0;
    for (int k = 0; k < 16; k++) n += __builtin_popcount(s[k]);
    return n;
}

static int zero_bits512(const W s[16]) {
    return 512 - popcnt512(s);
}

static int run_roundtrip(uint64_t trials) {
    int any_fail = 0;
    const int profiles[2] = {8, 12};
    printf("=== 1. ROUND-TRIP INVERTIBILITY (%llu random states per profile) ===\n",
           (unsigned long long)trials);
    for (int p = 0; p < 2; p++) {
        int R = profiles[p];
        uint64_t fails = 0;
        #pragma omp parallel for reduction(+:fails)
        for (uint64_t i = 0; i < trials; i++) {
            uint64_t seed = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)R * 1000003ULL + i);
            W orig[16], st[16];
            for (int k = 0; k < 16; k++) orig[k] = st[k] = (W)splitmix64(&seed);
            v2c_fwd(st, R);
            v2c_inv(st, R);
            if (memcmp(orig, st, 64) != 0) fails++;
        }
        printf("  V2_C countdown R=%d: %llu mismatches / %llu\n",
               R, (unsigned long long)fails, (unsigned long long)trials);
        if (fails) any_fail = 1;
    }
    printf("\n");
    fflush(stdout);
    return any_fail;
}

/* Unique cube bits. Cubes 0-7 include all 16 word MSBs; every cube includes
   at least the MSB of word (cube mod 16) plus a spread of other bits. */
static void pick_cube_bits(int cube, int d, int bits[24]) {
    int used[512] = {0};
    int n = 0;
    if (cube < 8) {
        for (int w = 0; w < 16 && n < d; w++) {
            int b = w * 32 + 31;
            bits[n++] = b;
            used[b] = 1;
        }
    } else {
        int b = (cube % 16) * 32 + 31;
        bits[n++] = b;
        used[b] = 1;
        for (int t = 1; t < 8 && n < d; t++) {
            int w = (cube + 3 * t) & 15;
            b = w * 32 + 31;
            if (!used[b]) {
                bits[n++] = b;
                used[b] = 1;
            }
        }
    }
    uint64_t seed = 0xC0FFEE1234ULL ^ ((uint64_t)cube * 0x9e3779b97f4a7c15ULL) ^ (uint64_t)d;
    while (n < d) {
        int b = (int)(splitmix64(&seed) % 512);
        if (!used[b]) {
            bits[n++] = b;
            used[b] = 1;
        }
    }
}

static int cube_has_msb(const int bits[24], int d) {
    for (int i = 0; i < d; i++) if ((bits[i] & 31) == 31) return 1;
    return 0;
}

static int run_cube(int d, int rounds) {
    printf("=== 2. PER-BIT CUBE ZERO-SUM (d=%d, 16 cubes, R=%d countdown) ===\n", d, rounds);
    printf("    random expectation 256 +/- 11 zero-sum bits / 512\n");
    fflush(stdout);
    double ts = omp_get_wtime();
    int zeros[16];
    int msb_ok = 1;
    #pragma omp parallel for schedule(dynamic)
    for (int cube = 0; cube < 16; cube++) {
        uint64_t seed = 0xABCDEF0123456789ULL ^ ((uint64_t)rounds * 777 + (uint64_t)d * 91 + cube);
        W base[16], cur[16], st[16], acc[16] = {0};
        int bits[24];
        pick_cube_bits(cube, d, bits);
        if (!cube_has_msb(bits, d)) {
            #pragma omp atomic write
            msb_ok = 0;
        }
        for (int k = 0; k < 16; k++) base[k] = (W)splitmix64(&seed);
        memcpy(st, base, 64);
        v2c_fwd(st, rounds);
        for (int k = 0; k < 16; k++) acc[k] ^= st[k];
        memcpy(cur, base, 64);
        for (uint32_t mask = 1; mask < (1u << d); mask++) {
            unsigned b = (unsigned)__builtin_ctz(mask);
            cur[bits[b] >> 5] ^= 1u << (bits[b] & 31);
            memcpy(st, cur, 64);
            v2c_fwd(st, rounds);
            for (int k = 0; k < 16; k++) acc[k] ^= st[k];
        }
        zeros[cube] = zero_bits512(acc);
    }
    int minz = 512, maxz = 0, in11 = 0, in33 = 0, full = 0;
    long sum = 0;
    printf("    cube");
    for (int c = 0; c < 16; c++) printf(" %3d", c);
    printf("\n    zeros");
    for (int c = 0; c < 16; c++) {
        printf(" %3d", zeros[c]);
        sum += zeros[c];
        if (zeros[c] < minz) minz = zeros[c];
        if (zeros[c] > maxz) maxz = zeros[c];
        if (zeros[c] >= 245 && zeros[c] <= 267) in11++;
        if (zeros[c] >= 223 && zeros[c] <= 289) in33++;
        if (zeros[c] == 512) full++;
    }
    double mean = (double)sum / 16.0;
    int saturated = (full == 0 && mean >= 245.0 && mean <= 267.0 && in33 == 16 && msb_ok);
    printf("\n    mean=%.2f min=%d max=%d in[245,267]=%d/16 in[223,289]=%d/16 fullzero=%d msb=%s (%.1f s)\n",
           mean, minz, maxz, in11, in33, full, msb_ok ? "yes" : "NO", omp_get_wtime() - ts);
    printf("    verdict: %s\n\n", saturated ? "SATURATED (random level)" : "NOT SATURATED");
    fflush(stdout);
    return saturated ? 0 : 1;
}

static int run_domain(uint64_t trials) {
    printf("=== 3. DOMAIN SEPARATION R=8 vs R=12 (%llu random states) ===\n",
           (unsigned long long)trials);
    fflush(stdout);
    uint64_t collisions = 0;
    uint64_t hamm_sum = 0;
    int hamm_min = 512, hamm_max = 0;
    double ts = omp_get_wtime();
    #pragma omp parallel for reduction(+:collisions,hamm_sum) reduction(min:hamm_min) reduction(max:hamm_max)
    for (uint64_t i = 0; i < trials; i++) {
        uint64_t seed = 0xD0A11A5EEDULL ^ i;
        W s8[16], s12[16];
        for (int k = 0; k < 16; k++) s8[k] = s12[k] = (W)splitmix64(&seed);
        v2c_fwd(s8, 8);
        v2c_fwd(s12, 12);
        if (memcmp(s8, s12, 64) == 0) collisions++;
        W diff[16];
        for (int k = 0; k < 16; k++) diff[k] = s8[k] ^ s12[k];
        int h = popcnt512(diff);
        hamm_sum += (uint64_t)h;
        if (h < hamm_min) hamm_min = h;
        if (h > hamm_max) hamm_max = h;
    }
    double mean = (double)hamm_sum / (double)trials;
    int ok = (collisions == 0 && mean >= 255.0 && mean <= 257.0);
    printf("  collisions=%llu / %llu\n", (unsigned long long)collisions, (unsigned long long)trials);
    printf("  Hamming mean=%.4f min=%d max=%d (ideal 256) (%.1f s)\n",
           mean, hamm_min, hamm_max, omp_get_wtime() - ts);
    printf("  verdict: %s\n\n", ok ? "UNCORRELATED" : "CORRELATED OR COLLIDING");
    fflush(stdout);
    return ok ? 0 : 1;
}

static void emit_stream(int rounds) {
    W counter = 0;
    W st[16];
    uint8_t buf[64];
    for (;;) {
        memset(st, 0, sizeof(st));
        st[0] = counter++;
        st[8] = counter++;
        v2c_fwd(st, rounds);
        memcpy(buf, st, 64);
        if (fwrite(buf, 1, 64, stdout) != 64) break;
    }
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--stream") == 0) {
        int R = atoi(argv[2]);
        if (R != 8 && R != 12) {
            fprintf(stderr, "stream profile must be 8 or 12\n");
            return 2;
        }
        emit_stream(R);
        return 0;
    }

    int fast = (argc > 1 && strcmp(argv[1], "--fast") == 0);
    uint64_t rt_trials = fast ? 10000ULL : 1000000ULL;
    uint64_t dom_trials = fast ? 10000ULL : 1000000ULL;
    int cube_d20_only = fast;

    double t0 = omp_get_wtime();
    printf("Experiment 163: V2_C countdown round index (%d OpenMP threads)%s\n\n",
           omp_get_max_threads(), fast ? " [FAST smoke test]" : "");

    int rc = 0;
    if (run_roundtrip(rt_trials)) {
        printf("FATAL: Round-trip inversion failed!\n");
        return 1;
    }
    rc |= run_cube(20, 8);
    rc |= run_cube(20, 12);
    if (!cube_d20_only) {
        rc |= run_cube(22, 8);
        rc |= run_cube(22, 12);
    }
    rc |= run_domain(dom_trials);

    double dt = omp_get_wtime() - t0;
    printf("Experiment 163 host tests complete! Total time: %.1f s (%.2f h)\n", dt, dt / 3600.0);
    printf("PractRand: ./cryptanalysis/koe163_v2c_countdown --stream 8 | RNG_test stdin64 -tlmax 4GB\n");
    printf("PractRand: ./cryptanalysis/koe163_v2c_countdown --stream 12 | RNG_test stdin64 -tlmax 4GB\n");
    return rc;
}
