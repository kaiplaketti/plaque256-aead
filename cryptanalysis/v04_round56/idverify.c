/* PLAQUE-256 v0.4.0 round 5-6 battery, test B: empirical verification of the
 * impossible differentials found by model.py (PREREG.md section B).
 * SPDX-License-Identifier: MIT
 *
 * Reads logs/model_spec.txt:
 *   P id type k w1 [w2]          pattern: type N (nonzero, random per pair),
 *                                M (exact 0x80000000) or L (exact 0x00000001)
 *   ID R t p q reason            impossible for R rounds, witness split t
 *   S F|B p t R cls x16 | n m:c  predicted middle state
 *
 *   states SPEC        every S line: 10^6 pairs; F: input pattern p, rounds
 *                      r = R-1 .. R-t of the R-round permutation; B: output
 *                      pattern q, perm_inv over rounds 0 .. t-1.  Counts
 *                      violations of every class prediction (Z: d = 0,
 *                      E(v): d = v, N: d != 0) and of every parity relation
 *                      (xor of bit 0 of d over the mask == constant).
 *   e2e SPEC           for every (R, p) with an ID: 10^6 pairs through the full
 *                      R-round permutation, count outputs that match any output
 *                      pattern q of an ID (R, p, q); for every (R, q): 10^6 pairs
 *                      through perm_inv, count inputs matching any p.
 *   --dump             vectors for check_ref.py.
 * RNG streams: states 0x5356<<48 | dir<<44 | R<<36 | p<<8 | t;
 *              e2e    0x4532<<48 | dir<<44 | R<<36 | pattern.
 */
#include "common.h"

#define NVER 1000000ULL
#define MAXP 408
typedef struct { char typ; int k, w[2]; } Pat;
static Pat PT[MAXP];
static int npat;

static inline void pat_diff(const Pat *p, U64 stream, U64 n, W dlt[16]) {
    memset(dlt, 0, 64);
    for (int i = 0; i < p->k; i++) {
        W v;
        if (p->typ == 'M') v = 0x80000000u;
        else if (p->typ == 'L') v = 1;
        else { U64 j = 0; do { v = (W)rnd(stream ^ 0xABCDEF0000000000ULL, 4 * n + 2 * (U64)i + j); j += 1000003; } while (!v); }
        dlt[p->w[i]] = v;
    }
}
static inline int pat_match(const Pat *p, const W d[16]) {
    int act = 0;
    for (int i = 0; i < 16; i++) if (d[i]) act++;
    if (act != p->k) return 0;
    for (int i = 0; i < p->k; i++) {
        W v = d[p->w[i]];
        if (!v) return 0;
        if (p->typ == 'M' && v != 0x80000000u) return 0;
        if (p->typ == 'L' && v != 1) return 0;
    }
    return 1;
}
/* rounds r = hi .. lo (descending), as inside perm */
static inline void rounds_fwd(W s[16], int hi, int lo) {
    for (int r = hi; r >= lo; r--) {
        W t[16];
        for (int j = 0; j < 4; j++) row_y2(s + 4 * j, rc_of(r, j), k_of(r, j));
        for (int i = 0; i < 16; i++) t[i] = s[ORDER[i]];
        memcpy(s, t, sizeof t);
    }
}

static int read_spec(const char *path, FILE **fp) {
    *fp = fopen(path, "r");
    if (!*fp) { perror(path); return -1; }
    char line[1024];
    npat = 0;
    while (fgets(line, sizeof line, *fp)) {
        if (line[0] == 'P') {
            int id, k, w0 = -1, w1 = -1; char typ;
            if (sscanf(line, "P %d %c %d %d %d", &id, &typ, &k, &w0, &w1) < 4 || id != npat) return -1;
            PT[npat].typ = typ; PT[npat].k = k; PT[npat].w[0] = w0; PT[npat].w[1] = w1; npat++;
        }
    }
    rewind(*fp);
    return npat;
}

static int run_states(const char *path) {
    FILE *f; if (read_spec(path, &f) != MAXP) { fprintf(stderr, "bad spec\n"); return 2; }
    char line[4096];
    U64 nstates = 0, nbad_states = 0, total_viol = 0, nchecks = 0;
    double t0 = omp_get_wtime();
    while (fgets(line, sizeof line, f)) {
        if (line[0] != 'S') continue;
        char dir; int p, t, R, off;
        if (sscanf(line, "S %c %d %d %d%n", &dir, &p, &t, &R, &off) != 4) return 2;
        int cls[16]; W val[16];
        char *q = line + off;
        for (int i = 0; i < 16; i++) {
            char tok[32]; int n;
            if (sscanf(q, "%31s%n", tok, &n) != 1) return 2;
            q += n;
            if (tok[0] == 'E') { cls[i] = 1; val[i] = (W)strtoul(tok + 2, 0, 16); }
            else { cls[i] = tok[0] == 'Z' ? 0 : tok[0] == 'N' ? 2 : 3; val[i] = 0; }
        }
        int nrel, n;
        if (sscanf(q, " | %d%n", &nrel, &n) != 1) return 2;
        q += n;
        unsigned rm[17]; int rcst[17];
        for (int i = 0; i < nrel; i++) { if (sscanf(q, " %x:%d%n", &rm[i], &rcst[i], &n) != 2) return 2; q += n; }
        U64 stream = (0x5356ULL << 48) | ((U64)(dir == 'B') << 44) | ((U64)R << 36) | ((U64)p << 8) | (U64)t;
        U64 viol = 0;
        const Pat *P = &PT[p];
#pragma omp parallel for schedule(static) reduction(+ : viol)
        for (U64 i = 0; i < NVER; i++) {
            U64 qq[8]; rnd_u64(stream, i, qq, 8);
            W x[16], y[16], dl[16]; memcpy(x, qq, 64);
            pat_diff(P, stream, i, dl);
            for (int w = 0; w < 16; w++) y[w] = x[w] ^ dl[w];
            if (dir == 'F') { rounds_fwd(x, R - 1, R - t); rounds_fwd(y, R - 1, R - t); }
            else { perm_inv(x, t); perm_inv(y, t); }
            W d[16]; unsigned b0 = 0;
            for (int w = 0; w < 16; w++) { d[w] = x[w] ^ y[w]; b0 |= (d[w] & 1u) << w; }
            int bad = 0;
            for (int w = 0; w < 16; w++) {
                if (cls[w] == 0 && d[w]) bad = 1;
                if (cls[w] == 1 && d[w] != val[w]) bad = 1;
                if (cls[w] == 2 && !d[w]) bad = 1;
            }
            for (int r = 0; r < nrel; r++) if ((__builtin_popcount(b0 & rm[r]) & 1) != rcst[r]) bad = 1;
            viol += bad;
        }
        nstates++; nchecks += NVER; total_viol += viol; nbad_states += viol != 0;
        if (viol) printf("VIOLATION S %c p=%d t=%d R=%d: %llu / %llu pairs\n", dir, p, t, R,
                         (unsigned long long)viol, (unsigned long long)NVER);
    }
    printf("# states verified %llu (%llu pairs), states with violations %llu, violating pairs %llu (%.1f s)\n",
           (unsigned long long)nstates, (unsigned long long)nchecks, (unsigned long long)nbad_states,
           (unsigned long long)total_viol, omp_get_wtime() - t0);
    fclose(f);
    return 0;
}

static int run_e2e(const char *path) {
    FILE *f; if (read_spec(path, &f) != MAXP) { fprintf(stderr, "bad spec\n"); return 2; }
    /* id table: ids[R][p][q] */
    static unsigned char ids[8][MAXP][MAXP];
    memset(ids, 0, sizeof ids);
    char line[1024]; U64 nid[8] = {0};
    while (fgets(line, sizeof line, f)) {
        int R, t, p, q;
        if (line[0] == 'I' && sscanf(line, "ID %d %d %d %d", &R, &t, &p, &q) == 4 && R < 8) { ids[R][p][q] = 1; nid[R]++; }
    }
    fclose(f);
    double t0 = omp_get_wtime();
    for (int R = 1; R < 8; R++) {
        if (!nid[R]) continue;
        U64 fw_hits = 0, bw_hits = 0, fw_pairs = 0, bw_pairs = 0;
        for (int dir = 0; dir < 2; dir++)
            for (int a = 0; a < npat; a++) {
                int qs[MAXP], nq = 0;
                for (int b = 0; b < npat; b++) if (dir == 0 ? ids[R][a][b] : ids[R][b][a]) qs[nq++] = b;
                if (!nq) continue;
                U64 stream = (0x4532ULL << 48) | ((U64)dir << 44) | ((U64)R << 36) | (U64)a, hits = 0;
                const Pat *P = &PT[a];
#pragma omp parallel for schedule(static) reduction(+ : hits)
                for (U64 i = 0; i < NVER; i++) {
                    U64 qq[8]; rnd_u64(stream, i, qq, 8);
                    W x[16], y[16], dl[16]; memcpy(x, qq, 64);
                    pat_diff(P, stream, i, dl);
                    for (int w = 0; w < 16; w++) y[w] = x[w] ^ dl[w];
                    if (dir == 0) { perm(x, R); perm(y, R); } else { perm_inv(x, R); perm_inv(y, R); }
                    W d[16]; for (int w = 0; w < 16; w++) d[w] = x[w] ^ y[w];
                    for (int j = 0; j < nq; j++) if (pat_match(&PT[qs[j]], d)) { hits++; break; }
                }
                if (dir == 0) { fw_hits += hits; fw_pairs += NVER; } else { bw_hits += hits; bw_pairs += NVER; }
                if (hits) printf("VIOLATION R=%d %s pattern %d: %llu pairs reach an impossible pattern\n", R,
                                 dir ? "backward" : "forward", a, (unsigned long long)hits);
            }
        printf("# e2e R=%d: IDs %llu; forward %llu pairs, hits %llu; backward %llu pairs, hits %llu (%.1f s)\n", R,
               (unsigned long long)nid[R], (unsigned long long)fw_pairs, (unsigned long long)fw_hits,
               (unsigned long long)bw_pairs, (unsigned long long)bw_hits, omp_get_wtime() - t0);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "states")) return run_states(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "e2e")) return run_e2e(argv[2]);
    fprintf(stderr, "usage: %s states SPEC | e2e SPEC | --dump\n", argv[0]);
    return 2;
}
