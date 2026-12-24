/* CPU boomerang counter, bit-exact with gpu/kernels.cu.
 * Hit: after MSB delta on word wd and MSB nabla on word wn,
 * returning states q1, q2 satisfy q1[w] ^ q2[w] == 0.
 * Build from repo root:
 *   gcc -O3 -fopenmp -o cryptanalysis/v03_routing/cpu_boom \
 *       cryptanalysis/v03_routing/src/cpu_boom.c
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif

typedef uint32_t W;
typedef uint64_t U64;

static const W T_TAB[8] = {
    0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
    0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu
};

static inline W ror32(W v, unsigned i) {
    i &= 31u;
    return (v >> i) | (v << ((0u - i) & 31u));
}

static inline U64 sm64(U64 x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

static void round_forward(W s[16], int r, const W pi[16]) {
    for (int j = 0; j < 4; j++) {
        W rc = (W)(65 + 4 * r + j);
        W k = T_TAB[r & 7] + 0x9E3779B9u * rc;
        W p0 = s[4 * j], p1 = s[4 * j + 1], p2 = s[4 * j + 2], p3 = s[4 * j + 3];
        p0 ^= p3 ^ rc;
        p1 += ror32(k + p0 + p3, ((p0 ^ rc) * 0x9E3779B9u) >> 27);
        p2 ^= p1;
        p3 ^= ror32(k + p2 + p0, ((p2 ^ rc) * 0x9E3779B9u) >> 27);
        s[4 * j] = p0; s[4 * j + 1] = p1; s[4 * j + 2] = p2; s[4 * j + 3] = p3;
    }
    W t[16];
    for (int i = 0; i < 16; i++) t[i] = s[pi[i]];
    for (int i = 0; i < 16; i++) s[i] = t[i];
}

static void round_inverse(W s[16], int r, const W inv[16]) {
    W t[16];
    for (int i = 0; i < 16; i++) t[i] = s[inv[i]];
    for (int i = 0; i < 16; i++) s[i] = t[i];
    for (int j = 0; j < 4; j++) {
        W rc = (W)(65 + 4 * r + j);
        W k = T_TAB[r & 7] + 0x9E3779B9u * rc;
        W a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
        W p2 = c ^ b;
        W i2 = ((c ^ rc) * 0x9E3779B9u) >> 27;
        W p3 = d ^ ror32(k + c + a, i2);
        W i1 = ((a ^ rc) * 0x9E3779B9u) >> 27;
        W p1 = b - ror32(k + a + p3, i1);
        W p0 = a ^ p3 ^ rc;
        s[4 * j] = p0; s[4 * j + 1] = p1; s[4 * j + 2] = p2; s[4 * j + 3] = p3;
    }
}

static void perm_forward(W s[16], int rounds, const W pi[16]) {
    for (int r = rounds - 1; r >= 0; r--) round_forward(s, r, pi);
}

static void perm_inverse(W s[16], int rounds, const W inv[16]) {
    for (int r = 0; r < rounds; r++) round_inverse(s, r, inv);
}

static void fill_p1(W p1[16], U64 base, long long it) {
    for (int i = 0; i < 16; i += 2) {
        U64 r0 = sm64(base ^ (U64)it * 1315423911u ^ (U64)i);
        p1[i] = (W)r0;
        p1[i + 1] = (W)(r0 >> 32);
    }
}

static void quartet(const W pi[16], const W inv[16], int rounds,
                    int wd, int wn, U64 base, long long it,
                    W q1[16], W q2[16]) {
    W p1[16], p2[16];
    fill_p1(p1, base, it);
    for (int i = 0; i < 16; i++) p2[i] = p1[i];
    p2[wd] ^= 0x80000000u;
    for (int i = 0; i < 16; i++) { q1[i] = p1[i]; q2[i] = p2[i]; }
    perm_forward(q1, rounds, pi);
    perm_forward(q2, rounds, pi);
    q1[wn] ^= 0x80000000u;
    q2[wn] ^= 0x80000000u;
    perm_inverse(q1, rounds, inv);
    perm_inverse(q2, rounds, inv);
}

static int parse_pi(const char* s, W pi[16], W inv[16]) {
    int vals[16];
    int n = 0;
    const char* p = s;
    while (*p && n < 16) {
        while (*p == ',' || *p == ' ' || *p == '[' || *p == ']') p++;
        if (!*p) break;
        char* end = NULL;
        long v = strtol(p, &end, 10);
        if (end == p) return 0;
        vals[n++] = (int)v;
        p = end;
    }
    if (n != 16) return 0;
    int seen[16] = {0};
    for (int i = 0; i < 16; i++) {
        if (vals[i] < 0 || vals[i] > 15 || seen[vals[i]]) return 0;
        seen[vals[i]] = 1;
        pi[i] = (W)vals[i];
    }
    for (int i = 0; i < 16; i++) inv[pi[i]] = (W)i;
    return 1;
}

static void usage(const char* argv0) {
    fprintf(stderr,
            "usage:\n"
            "  %s table PI N SEED ROUNDS\n"
            "  %s cell  PI N SEED ROUNDS WD WN W [START]\n",
            argv0, argv0);
}

int main(int argc, char** argv) {
    if (argc < 6) { usage(argv[0]); return 2; }
    const char* mode = argv[1];
    W pi[16], inv[16];
    if (!parse_pi(argv[2], pi, inv)) {
        fprintf(stderr, "bad pi_tab\n");
        return 2;
    }
    long long N = atoll(argv[3]);
    U64 seed = strtoull(argv[4], NULL, 10);
    int rounds = atoi(argv[5]);
    if (N <= 0 || rounds < 1 || rounds > 12) {
        fprintf(stderr, "bad N or rounds\n");
        return 2;
    }

    if (strcmp(mode, "cell") == 0) {
        if (argc < 9) { usage(argv[0]); return 2; }
        int wd = atoi(argv[6]), wn = atoi(argv[7]), w = atoi(argv[8]);
        long long start = (argc >= 10) ? atoll(argv[9]) : 0;
        if (wd < 0 || wd > 15 || wn < 0 || wn > 15 || w < 0 || w > 15 || start < 0) {
            fprintf(stderr, "bad cell coords\n");
            return 2;
        }
        U64 base = seed ^ ((U64)wd << 20) ^ ((U64)wn << 8);
        U64 hits = 0;
        #pragma omp parallel for reduction(+:hits) schedule(static)
        for (long long it = start; it < start + N; it++) {
            W q1[16], q2[16];
            quartet(pi, inv, rounds, wd, wn, base, it, q1, q2);
            if ((q1[w] ^ q2[w]) == 0u) hits++;
        }
        printf("{\"mode\":\"cell\",\"N\":%lld,\"seed\":%llu,\"rounds\":%d,"
               "\"wd\":%d,\"wn\":%d,\"w\":%d,\"start\":%lld,\"hits\":%llu}\n",
               N, (unsigned long long)seed, rounds, wd, wn, w, start,
               (unsigned long long)hits);
        return 0;
    }

    if (strcmp(mode, "table") == 0) {
        U64 counts[16 * 16 * 16];
        memset(counts, 0, sizeof counts);
        for (int wd = 0; wd < 16; wd++) {
            for (int wn = 0; wn < 16; wn++) {
                U64 base = seed ^ ((U64)wd << 20) ^ ((U64)wn << 8);
                U64 local[16];
                memset(local, 0, sizeof local);
                #pragma omp parallel
                {
                    U64 thr[16];
                    memset(thr, 0, sizeof thr);
                    #pragma omp for schedule(static)
                    for (long long it = 0; it < N; it++) {
                        W q1[16], q2[16];
                        quartet(pi, inv, rounds, wd, wn, base, it, q1, q2);
                        for (int i = 0; i < 16; i++)
                            if ((q1[i] ^ q2[i]) == 0u) thr[i]++;
                    }
                    #pragma omp critical
                    {
                        for (int i = 0; i < 16; i++) local[i] += thr[i];
                    }
                }
                for (int i = 0; i < 16; i++)
                    counts[(wd * 16 + wn) * 16 + i] = local[i];
            }
        }
        U64 agg = 0, mx = 0;
        for (int i = 0; i < 4096; i++) {
            agg += counts[i];
            if (counts[i] > mx) mx = counts[i];
        }
        printf("{\"mode\":\"table\",\"N\":%lld,\"seed\":%llu,\"rounds\":%d,"
               "\"aggregate\":%llu,\"max_cell\":%llu,\"cells\":[",
               N, (unsigned long long)seed, rounds,
               (unsigned long long)agg, (unsigned long long)mx);
        int first = 1;
        for (int wd = 0; wd < 16; wd++) {
            for (int wn = 0; wn < 16; wn++) {
                for (int w = 0; w < 16; w++) {
                    U64 c = counts[(wd * 16 + wn) * 16 + w];
                    if (!c) continue;
                    if (!first) printf(",");
                    first = 0;
                    printf("{\"wd\":%d,\"wn\":%d,\"w\":%d,\"hits\":%llu}",
                           wd, wn, w, (unsigned long long)c);
                }
            }
        }
        printf("]}\n");
        return 0;
    }

    usage(argv[0]);
    return 2;
}
