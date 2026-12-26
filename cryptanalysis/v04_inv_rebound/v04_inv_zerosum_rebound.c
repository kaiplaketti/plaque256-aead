#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <omp.h>

static const uint8_t ORDER[16]     = {7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9};
static const uint8_t INV_ORDER[16] = {10,7,1,12,6,11,13,0,2,15,9,4,14,3,5,8};
static const uint32_t T[8] = {
    0x077CB531u, 0xFB98B520u, 0xA360AE4Fu, 0x65A9F710u,
    0x98F95DA0u, 0x72DF5310u, 0xEF89ACA0u, 0x05193ADFu
};
static const uint32_t PHI = 0x9E3779B9u;

static inline uint32_t ror32(uint32_t v, uint32_t i) {
    i &= 31u;
    return i ? ((v >> i) | (v << (32u - i))) : v;
}
static inline uint32_t rev32(uint32_t x) { return __builtin_bswap32(x); }

static inline uint64_t splitmix64(uint64_t *s) {
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static inline void round_fwd(uint32_t w[16], int r) {
    uint32_t rows[16];
    for (int j = 0; j < 4; ++j) {
        uint32_t a = w[4*j+0], b = w[4*j+1], c = w[4*j+2], d = w[4*j+3];
        uint32_t q = (uint32_t)(65 + 4*r + j);
        uint32_t k = T[r & 7] + PHI * q;
        uint32_t u = d + c + q;
        a += ror32(k + d + c, (u * PHI) >> 27);
        b += ror32(k + a + d, ((a ^ q) * PHI) >> 27);
        c += rev32(b) + a;
        d ^= ror32(k + c + a, ((c ^ q) * PHI) >> 27);
        rows[4*j+0] = a; rows[4*j+1] = b; rows[4*j+2] = c; rows[4*j+3] = d;
    }
    for (int i = 0; i < 16; ++i) w[i] = rows[ORDER[i]];
}

static inline void round_inv(uint32_t w[16], int r) {
    uint32_t rows[16];
    for (int i = 0; i < 16; ++i) rows[i] = w[INV_ORDER[i]];
    for (int j = 0; j < 4; ++j) {
        uint32_t a1 = rows[4*j+0], b1 = rows[4*j+1], c1 = rows[4*j+2], d1 = rows[4*j+3];
        uint32_t q = (uint32_t)(65 + 4*r + j);
        uint32_t k = T[r & 7] + PHI * q;
        uint32_t d0 = d1 ^ ror32(k + c1 + a1, ((c1 ^ q) * PHI) >> 27);
        uint32_t c0 = c1 - rev32(b1) - a1;
        uint32_t b0 = b1 - ror32(k + a1 + d0, ((a1 ^ q) * PHI) >> 27);
        uint32_t u  = d0 + c0 + q;
        uint32_t a0 = a1 - ror32(k + d0 + c0, (u * PHI) >> 27);
        w[4*j+0] = a0; w[4*j+1] = b0; w[4*j+2] = c0; w[4*j+3] = d0;
    }
}

static inline void perm_fwd(uint32_t w[16], int rounds) {
    for (int r = rounds - 1; r >= 0; --r) round_fwd(w, r);
}

static inline void perm_inv(uint32_t w[16], int rounds) {
    for (int r = 0; r < rounds; ++r) round_inv(w, r);
}

static inline void rand_state(uint32_t w[16], uint64_t *rng) {
    for (int i = 0; i < 8; ++i) {
        uint64_t v = splitmix64(rng);
        w[2*i]   = (uint32_t)v;
        w[2*i+1] = (uint32_t)(v >> 32);
    }
}

// 0. Self-test inverse bijection
static void selftest(void) {
    uint64_t rng = 0x20261224ULL;
    int fails = 0;
    for (int R = 1; R <= 12; ++R) {
        for (int i = 0; i < 10000; ++i) {
            uint32_t s[16], t[16];
            rand_state(s, &rng);
            memcpy(t, s, sizeof(s));
            perm_fwd(t, R);
            perm_inv(t, R);
            if (memcmp(s, t, sizeof(s)) != 0) fails++;
        }
    }
    printf("[SELFTEST] perm_inv(perm_fwd(s, R), R) == s (R=1..12, 120k states): fails=%d\n", fails);
    fflush(stdout);
    if (fails) exit(1);
}

// 1a. Inverse P^{-1} SAC (all 512 single-bit input diffs)
static void test_inv_sac(int R, int N) {
    int exceed = 0;
    double maxz = 0.0, sum_abs_bias = 0.0;
    int worst_in = -1, worst_out = -1;

    #pragma omp parallel
    {
        int loc_exc = 0, loc_wi = -1, loc_wo = -1;
        double loc_maxz = 0.0, loc_sum = 0.0;
        #pragma omp for schedule(dynamic, 8)
        for (int ib = 0; ib < 512; ++ib) {
            uint64_t rng = 0x20261224ULL ^ ((uint64_t)R << 48) ^ ((uint64_t)ib * 0x9E3779B97F4A7C15ULL);
            int cnt[512] = {0};
            for (int n = 0; n < N; ++n) {
                uint32_t s0[16], s1[16];
                rand_state(s0, &rng);
                memcpy(s1, s0, sizeof(s0));
                s1[ib >> 5] ^= (1u << (ib & 31));
                perm_inv(s0, R);
                perm_inv(s1, R);
                for (int w = 0; w < 16; ++w) {
                    uint32_t d = s0[w] ^ s1[w];
                    while (d) {
                        int b = __builtin_ctz(d);
                        cnt[(w << 5) + b]++;
                        d &= d - 1;
                    }
                }
            }
            for (int ob = 0; ob < 512; ++ob) {
                double diff = fabs((double)cnt[ob] - 0.5 * N);
                double z = diff / (0.5 * sqrt((double)N));
                loc_sum += diff / (double)N;
                if (z > 5.5) loc_exc++;
                if (z > loc_maxz) { loc_maxz = z; loc_wi = ib; loc_wo = ob; }
            }
        }
        #pragma omp critical
        {
            exceed += loc_exc;
            sum_abs_bias += loc_sum;
            if (loc_maxz > maxz) { maxz = loc_maxz; worst_in = loc_wi; worst_out = loc_wo; }
        }
    }
    printf("[1a INV-SAC] R=%d N=%d: exceed(|z|>5.5)=%d/262144 max|z|=%.2f (in=%d->out=%d) mean|p-0.5|=%.5f\n",
           R, N, exceed, maxz, worst_in, worst_out, sum_abs_bias / 262144.0);
    fflush(stdout);
}

// GF(2) rank helper for 512-bit vectors (8 x uint64_t)
static int gf2_rank_512(uint64_t (*vecs)[8], int n) {
    uint64_t basis[512][8];
    int used[512] = {0};
    int rank = 0;
    for (int i = 0; i < n; ++i) {
        uint64_t v[8];
        memcpy(v, vecs[i], 64);
        for (int w = 0; w < 8; ++w) {
            while (v[w]) {
                int b = __builtin_ctzll(v[w]);
                int piv = (w << 6) + b;
                if (used[piv]) {
                    for (int k = w; k < 8; ++k) v[k] ^= basis[piv][k];
                } else {
                    memcpy(basis[piv], v, 64);
                    used[piv] = 1;
                    rank++;
                    if (rank == 512) return 512;
                    goto next_vec;
                }
            }
        }
        next_vec:;
    }
    return rank;
}

static int eval_inv_rank(int R, const uint32_t diff[16], const uint32_t (*base)[16], const uint32_t (*base_out)[16], int M) {
    uint64_t vecs[640][8];
    uint64_t e0[8];
    for (int i = 0; i < M; ++i) {
        uint32_t s1[16];
        for (int w = 0; w < 16; ++w) s1[w] = base[i][w] ^ diff[w];
        perm_inv(s1, R);
        uint64_t cur[8];
        for (int w = 0; w < 8; ++w) {
            uint32_t lo = s1[2*w]   ^ base_out[i][2*w];
            uint32_t hi = s1[2*w+1] ^ base_out[i][2*w+1];
            cur[w] = ((uint64_t)hi << 32) | lo;
        }
        if (i == 0) {
            memcpy(e0, cur, 64);
        } else {
            for (int w = 0; w < 8; ++w) vecs[i-1][w] = cur[w] ^ e0[w];
        }
    }
    return 512 - gf2_rank_512(vecs, M - 1);
}

// 1b. Inverse P^{-1} GF(2)-rank scan (512 single-bit + 65535 MSB + 65535 LSB)
static void test_inv_gf2_rank(int R) {
    const int M = 640;
    uint32_t (*base)[16] = malloc(sizeof(uint32_t[16]) * M);
    uint32_t (*base_out)[16] = malloc(sizeof(uint32_t[16]) * M);
    uint64_t rng = 0x20261224ULL ^ ((uint64_t)R << 32) ^ 0x494E5652ULL;
    for (int i = 0; i < M; ++i) {
        rand_state(base[i], &rng);
        memcpy(base_out[i], base[i], 64);
        perm_inv(base_out[i], R);
    }

    int bit1_def = 0, bit1_max = 0;
    #pragma omp parallel for reduction(+:bit1_def) reduction(max:bit1_max)
    for (int b = 0; b < 512; ++b) {
        uint32_t d[16] = {0};
        d[b >> 5] = 1u << (b & 31);
        int def = eval_inv_rank(R, d, base, base_out, M);
        if (def > 0) { bit1_def++; if (def > bit1_max) bit1_max = def; }
    }

    int msb_def = 0, msb_max = 0;
    #pragma omp parallel for schedule(dynamic, 256) reduction(+:msb_def) reduction(max:msb_max)
    for (int mask = 1; mask < 65536; ++mask) {
        uint32_t d[16] = {0};
        for (int w = 0; w < 16; ++w) if (mask & (1 << w)) d[w] = 0x80000000u;
        int def = eval_inv_rank(R, d, base, base_out, M);
        if (def > 0) { msb_def++; if (def > msb_max) msb_max = def; }
    }

    int lsb_def = 0, lsb_max = 0;
    #pragma omp parallel for schedule(dynamic, 256) reduction(+:lsb_def) reduction(max:lsb_max)
    for (int mask = 1; mask < 65536; ++mask) {
        uint32_t d[16] = {0};
        for (int w = 0; w < 16; ++w) if (mask & (1 << w)) d[w] = 1u;
        int def = eval_inv_rank(R, d, base, base_out, M);
        if (def > 0) { lsb_def++; if (def > lsb_max) lsb_max = def; }
    }

    printf("[1b INV-GF2] R=%d: bit1=%d/512(max=%d) msb=%d/65535(max=%d) lsb=%d/65535(max=%d)\n",
           R, bit1_def, bit1_max, msb_def, msb_max, lsb_def, lsb_max);
    fflush(stdout);
    free(base);
    free(base_out);
}

// 2. Zero-sum inside-out distinguisher (d=16 active bits in Row 0 word a, T=16 structures)
static void test_zerosum(int Rb, int Rf, int T_struct) {
    int total_R = Rb + Rf;
    int r_mid = Rf; // backward: r_mid..total_R-1 (Rb rounds), forward: r_mid-1..0 (Rf rounds)
    int in_bal = 0, out_bal = 0, both_bal = 0;
    uint32_t in_zero_cnt[512] = {0}, out_zero_cnt[512] = {0};

    #pragma omp parallel for
    for (int t = 0; t < T_struct; ++t) {
        uint64_t rng = 0x20261224ULL ^ ((uint64_t)Rb << 40) ^ ((uint64_t)Rf << 32) ^ ((uint64_t)t * 0xBF58476D1CE4E5B9ULL);
        uint32_t base[16];
        rand_state(base, &rng);
        uint32_t sum_in[16] = {0}, sum_out[16] = {0};
        for (uint32_t x = 0; x < 65536u; ++x) {
            uint32_t sb[16], sf[16];
            memcpy(sb, base, 64);
            sb[0] = (sb[0] & 0xFFFF0000u) | x;
            memcpy(sf, sb, 64);
            for (int r = r_mid; r < total_R; ++r) round_inv(sb, r);
            for (int r = r_mid - 1; r >= 0; --r) round_fwd(sf, r);
            for (int w = 0; w < 16; ++w) { sum_in[w] ^= sb[w]; sum_out[w] ^= sf[w]; }
        }
        #pragma omp critical
        {
            for (int w = 0; w < 16; ++w) {
                for (int b = 0; b < 32; ++b) {
                    if (((sum_in[w] >> b) & 1u) == 0) in_zero_cnt[(w << 5) + b]++;
                    if (((sum_out[w] >> b) & 1u) == 0) out_zero_cnt[(w << 5) + b]++;
                }
            }
        }
    }
    for (int b = 0; b < 512; ++b) {
        if ((int)in_zero_cnt[b] == T_struct) in_bal++;
        if ((int)out_zero_cnt[b] == T_struct) out_bal++;
        if ((int)in_zero_cnt[b] == T_struct && (int)out_zero_cnt[b] == T_struct) both_bal++;
    }
    printf("[2 ZERO-SUM] Rb=%d+Rf=%d (%dR, d=16, T=%d): in_bal=%d/512 out_bal=%d/512 both=%d\n",
           Rb, Rf, total_R, T_struct, in_bal, out_bal, both_bal);
    fflush(stdout);
}

// 3. Middle-start Rebound exploiting 2^-6 (0,0,M,M)->(0,0x80,0,M) on Row 0
static void test_rebound(int Rb, int Rf, int N_pairs) {
    int total_R = Rb + 1 + Rf;
    int r_mid = Rf; // middle round is r_mid; forward is r_mid-1..0 (Rf), backward is r_mid+1..total_R-1 (Rb)

    long long in_wzero = 0, out_wzero = 0, both_wzero = 0;
    long long cnt_in[512] = {0}, cnt_out[512] = {0};

    #pragma omp parallel
    {
        long long lw_in = 0, lw_out = 0, lw_both = 0;
        long long lc_in[512] = {0}, lc_out[512] = {0};
        int tid = omp_get_thread_num();
        int nthr = omp_get_num_threads();
        int per_thr = N_pairs / nthr;
        uint64_t rng = 0x20261224ULL ^ ((uint64_t)Rb << 44) ^ ((uint64_t)Rf << 36) ^ ((uint64_t)(tid + 1) * 0x94D049BB133111EBULL);

        uint32_t q0 = (uint32_t)(65 + 4 * r_mid + 0);
        uint32_t k0 = T[r_mid & 7] + PHI * q0;

        int got = 0;
        while (got < per_thr) {
            uint32_t s0[16];
            rand_state(s0, &rng);
            // Fast inbound check on Row 0: need Δc=Δd=0x80000000 -> Δb1=0x80 and Δc1=0
            uint32_t a = s0[0], b = s0[1], c = s0[2], d = s0[3];
            uint32_t u = d + c + q0;
            uint32_t a1 = a + ror32(k0 + d + c, (u * PHI) >> 27);
            uint32_t rot_b = ((a1 ^ q0) * PHI) >> 27;
            if (rot_b != 24) continue; // 1/32 filter
            uint32_t b1_0 = b + ror32(k0 + a1 + d, 24);
            uint32_t b1_1 = b + ror32(k0 + a1 + (d ^ 0x80000000u), 24);
            if ((b1_0 ^ b1_1) != 0x00000080u) continue;
            uint32_t c1_0 = c + rev32(b1_0) + a1;
            uint32_t c1_1 = (c ^ 0x80000000u) + rev32(b1_1) + a1;
            if (c1_0 != c1_1) continue; // exact c1 cancellation!

            // Conforming middle pair!
            uint32_t s1[16];
            memcpy(s1, s0, 64);
            s1[2] ^= 0x80000000u;
            s1[3] ^= 0x80000000u;

            uint32_t p0[16], p1[16], q_0[16], q_1[16];
            memcpy(p0, s0, 64); memcpy(p1, s1, 64);
            for (int r = r_mid + 1; r < total_R; ++r) { round_inv(p0, r); round_inv(p1, r); }

            memcpy(q_0, s0, 64); memcpy(q_1, s1, 64);
            round_fwd(q_0, r_mid); round_fwd(q_1, r_mid);
            for (int r = r_mid - 1; r >= 0; --r) { round_fwd(q_0, r); round_fwd(q_1, r); }

            int zi = 0, zo = 0;
            for (int w = 0; w < 16; ++w) {
                uint32_t di = p0[w] ^ p1[w];
                uint32_t do_ = q_0[w] ^ q_1[w];
                if (di == 0) zi++;
                if (do_ == 0) zo++;
                while (di)  { int bit = __builtin_ctz(di);  lc_in[(w<<5)+bit]++;  di  &= di  - 1; }
                while (do_) { int bit = __builtin_ctz(do_); lc_out[(w<<5)+bit]++; do_ &= do_ - 1; }
            }
            if (zi) lw_in += zi;
            if (zo) lw_out += zo;
            if (zi && zo) lw_both++;
            got++;
        }
        #pragma omp critical
        {
            in_wzero += lw_in; out_wzero += lw_out; both_wzero += lw_both;
            for (int i = 0; i < 512; ++i) { cnt_in[i] += lc_in[i]; cnt_out[i] += lc_out[i]; }
        }
    }
    int actual_N = (N_pairs / omp_get_max_threads()) * omp_get_max_threads();
    double maxz_in = 0.0, maxz_out = 0.0;
    int exc_in = 0, exc_out = 0;
    for (int i = 0; i < 512; ++i) {
        double zi = fabs((double)cnt_in[i] - 0.5 * actual_N) / (0.5 * sqrt((double)actual_N));
        double zo = fabs((double)cnt_out[i] - 0.5 * actual_N) / (0.5 * sqrt((double)actual_N));
        if (zi > maxz_in) maxz_in = zi;
        if (zo > maxz_out) maxz_out = zo;
        if (zi > 5.0) exc_in++;
        if (zo > 5.0) exc_out++;
    }
    printf("[3 REBOUND] Rb=%d+1+Rf=%d (%dR, N=%d): wzero(in=%lld out=%lld both=%lld) max|z|(in=%.2f[%d] out=%.2f[%d])\n",
           Rb, Rf, total_R, actual_N, in_wzero, out_wzero, both_wzero, maxz_in, exc_in, maxz_out, exc_out);
    fflush(stdout);
}

int main(void) {
    selftest();
    printf("\n--- Test 1a: Inverse P^{-1} SAC ---\n");
    test_inv_sac(2, 4096);
    test_inv_sac(3, 8192);
    test_inv_sac(4, 8192);

    printf("\n--- Test 1b: Inverse P^{-1} GF(2)-Rank ---\n");
    test_inv_gf2_rank(3);
    test_inv_gf2_rank(4);
    test_inv_gf2_rank(5);

    printf("\n--- Test 2: Zero-Sum Inside-Out (d=16, T=16) ---\n");
    test_zerosum(1, 1, 16);
    test_zerosum(2, 1, 16);
    test_zerosum(1, 2, 16);
    test_zerosum(2, 2, 16);
    test_zerosum(2, 3, 16);
    test_zerosum(3, 2, 16);
    test_zerosum(3, 2, 32);
    test_zerosum(3, 3, 16);
    test_zerosum(4, 2, 16);
    test_zerosum(4, 3, 16);

    printf("\n--- Test 3: Middle-Start Rebound (2^-6 (0,0,M,M)->(0,0x80,0,M)) ---\n");
    test_rebound(1, 1, 1 << 18);
    test_rebound(2, 1, 1 << 20);
    test_rebound(1, 2, 1 << 20);
    test_rebound(2, 2, 1 << 20);
    test_rebound(3, 2, 1 << 20);
    test_rebound(2, 3, 1 << 20);
    test_rebound(3, 3, 1 << 20);
    return 0;
}
