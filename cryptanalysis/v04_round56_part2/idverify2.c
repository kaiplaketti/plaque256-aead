/* PLAQUE-256 v0.4.0 round 5-6 part 2, test C1 engine 1 verification
 * (generalisation of cryptanalysis/v04_round56/idverify.c to 16-word pattern
 * strings).  PREREG.md C1.4.  SPDX-License-Identifier: MIT
 *
 * Spec (model_ext.py):  PF i STR / PB j STR  patterns (Z N M L A per word);
 *   ID R t p q;  S F|B i t R cls x16 | n mask:const ...
 *   states SPEC [--mutate]  every S line: 10^6 pairs (F: pattern PF[i], rounds
 *        R-1 .. R-t; B: pattern PB[i], perm_inv rounds 0 .. t-1); violations of
 *        class predictions and parity relations.  --mutate: in the first 20
 *        S lines with a Z word, the first Z is read as N (must flag).
 *   e2e SPEC  per R: up to 2000 inputs p (index order) through P_R, count outputs
 *        matching any q of an ID (R, p, q); up to 2000 outputs q through P_R^-1.
 * Sampling: Z -> 0, N -> random nonzero, M -> 0x80000000, L -> 1, A -> random.
 * RNG streams: states 0x5357<<48 | dir<<44 | R<<36 | i<<8 | t;  e2e 0x4533<<48 | dir<<44 | R<<36 | i.
 */
#include "common.h"

#define NVER 1000000ULL
#define CAP 2000
typedef struct { char c[17]; unsigned zm, nzm, mm, lm; } Pat;
static Pat *PF, *PB; static int nf, nb;

static void mkpat(Pat *p, const char *s) {
    memcpy(p->c, s, 16); p->c[16] = 0; p->zm = p->nzm = p->mm = p->lm = 0;
    for (int w = 0; w < 16; w++) {
        if (s[w] == 'Z') p->zm |= 1u << w;
        if (s[w] == 'N' || s[w] == 'M' || s[w] == 'L') p->nzm |= 1u << w;
        if (s[w] == 'M') p->mm |= 1u << w;
        if (s[w] == 'L') p->lm |= 1u << w;
    }
}
static inline void sample_diff(const Pat *p, U64 stream, U64 i, W d[16]) {
    for (int w = 0; w < 16; w++) {
        char c = p->c[w]; W v = (W)rnd(stream ^ 0x7777ULL, 16 * i + (U64)w);
        d[w] = c == 'Z' ? 0 : c == 'M' ? 0x80000000u : c == 'L' ? 1u : c == 'N' ? (v ? v : 1u) : v;
    }
}
static inline int pmatch(const Pat *p, unsigned act, unsigned mo, unsigned lo) {
    return !(act & p->zm) && (act & p->nzm) == p->nzm && (mo & p->mm) == p->mm && (lo & p->lm) == p->lm;
}
static FILE *open_spec(const char *path) {
    FILE *f = fopen(path, "r"); if (!f) { perror(path); exit(2); }
    char line[256]; int cf = 0, cb = 0;
    while (fgets(line, sizeof line, f)) { if (!strncmp(line, "PF ", 3)) cf++; else if (!strncmp(line, "PB ", 3)) cb++; }
    PF = calloc((size_t)cf, sizeof(Pat)); PB = calloc((size_t)cb, sizeof(Pat)); nf = nb = 0;
    rewind(f);
    while (fgets(line, sizeof line, f)) {
        int i; char s[32];
        if (sscanf(line, "PF %d %16s", &i, s) == 2) mkpat(&PF[nf++], s);
        else if (sscanf(line, "PB %d %16s", &i, s) == 2) mkpat(&PB[nb++], s);
    }
    rewind(f);
    return f;
}

static int run_states(const char *path, int mutate) {
    FILE *f = open_spec(path);
    char *line = malloc(8192);
    U64 nst = 0, nbad = 0, tv = 0; int nmut = 0, mutflag = 0;
    double t0 = omp_get_wtime();
    while (fgets(line, 8192, f)) {
        if (line[0] != 'S') continue;
        char dir; int i, t, R, off;
        if (sscanf(line, "S %c %d %d %d%n", &dir, &i, &t, &R, &off) != 4) return 2;
        int cls[16]; W val[16]; char *q = line + off, tok[32]; int n;
        for (int w = 0; w < 16; w++) {
            if (sscanf(q, "%31s%n", tok, &n) != 1) return 2;
            q += n;
            if (tok[0] == 'E') { cls[w] = 1; val[w] = (W)strtoul(tok + 2, 0, 16); }
            else { cls[w] = tok[0] == 'Z' ? 0 : tok[0] == 'N' ? 2 : 3; val[w] = 0; }
        }
        int nrel; if (sscanf(q, " | %d%n", &nrel, &n) != 1) return 2;
        q += n;
        unsigned rm[17]; int rc[17];
        for (int r = 0; r < nrel; r++) { if (sscanf(q, " %x:%d%n", &rm[r], &rc[r], &n) != 2) return 2; q += n; }
        int mutated = 0;
        if (mutate) {
            if (nmut >= 20) break;
            for (int w = 0; w < 16; w++) if (cls[w] == 0) { cls[w] = 2; mutated = 1; break; }
            if (!mutated) continue;
            nmut++;
        }
        const Pat *P = dir == 'F' ? &PF[i] : &PB[i];
        U64 stream = (0x5357ULL << 48) | ((U64)(dir == 'B') << 44) | ((U64)R << 36) | ((U64)i << 8) | (U64)t, viol = 0;
#pragma omp parallel for schedule(static) reduction(+ : viol)
        for (U64 k = 0; k < NVER; k++) {
            U64 qq[8]; rnd_u64(stream, k, qq, 8);
            W x[16], y[16], d[16]; memcpy(x, qq, 64);
            sample_diff(P, stream, k, d);
            for (int w = 0; w < 16; w++) y[w] = x[w] ^ d[w];
            if (dir == 'F') for (int r = R - 1; r >= R - t; r--) { round_fwd(x, r); round_fwd(y, r); }
            else for (int r = 0; r < t; r++) { round_inv(x, r); round_inv(y, r); }
            unsigned b0 = 0; int bad = 0;
            for (int w = 0; w < 16; w++) {
                W e = x[w] ^ y[w]; b0 |= (e & 1u) << w;
                if ((cls[w] == 0 && e) || (cls[w] == 1 && e != val[w]) || (cls[w] == 2 && !e)) bad = 1;
            }
            for (int r = 0; r < nrel; r++) if ((__builtin_popcount(b0 & rm[r]) & 1) != rc[r]) bad = 1;
            viol += bad;
        }
        nst++; tv += viol; nbad += viol != 0;
        if (mutate) mutflag += viol > 0;
        else if (viol) printf("VIOLATION S %c i=%d t=%d R=%d: %llu\n", dir, i, t, R, (unsigned long long)viol);
    }
    if (mutate) printf("# mutation control: %d / %d mutated states flagged (%.1f s)\n", mutflag, nmut, omp_get_wtime() - t0);
    else printf("# states verified %llu (%llu pairs), states with violations %llu, violating pairs %llu (%.1f s)\n",
                (unsigned long long)nst, (unsigned long long)(nst * NVER), (unsigned long long)nbad,
                (unsigned long long)tv, omp_get_wtime() - t0);
    fclose(f); free(line);
    return 0;
}

typedef struct { int R, p, q; } Id;
static int run_e2e(const char *path) {
    FILE *f = open_spec(path);
    char line[256]; Id *ids = 0; size_t nid = 0, cap = 0;
    while (fgets(line, sizeof line, f)) {
        Id x; int t;
        if (sscanf(line, "ID %d %d %d %d", &x.R, &t, &x.p, &x.q) == 4) {
            if (nid == cap) { cap = cap ? 2 * cap : 4096; ids = realloc(ids, cap * sizeof(Id)); }
            ids[nid++] = x;
        }
    }
    fclose(f);
    double t0 = omp_get_wtime();
    for (int R = 1; R <= 8; R++)
        for (int dir = 0; dir < 2; dir++) {
            int na = dir ? nb : nf, done = 0; U64 hits = 0, pairs = 0;
            for (int a = 0; a < na && done < CAP; a++) {
                int *lst = 0, nl = 0, cl = 0;
                for (size_t k = 0; k < nid; k++)
                    if (ids[k].R == R && (dir ? ids[k].q : ids[k].p) == a) {
                        if (nl == cl) { cl = cl ? 2 * cl : 64; lst = realloc(lst, (size_t)cl * sizeof(int)); }
                        lst[nl++] = dir ? ids[k].p : ids[k].q;
                    }
                if (!nl) continue;
                const Pat *P = dir ? &PB[a] : &PF[a];
                const Pat *O = dir ? PF : PB;
                U64 stream = (0x4533ULL << 48) | ((U64)dir << 44) | ((U64)R << 36) | (U64)a, h = 0;
#pragma omp parallel for schedule(static) reduction(+ : h)
                for (U64 k = 0; k < NVER; k++) {
                    U64 qq[8]; rnd_u64(stream, k, qq, 8);
                    W x[16], y[16], d[16]; memcpy(x, qq, 64);
                    sample_diff(P, stream, k, d);
                    for (int w = 0; w < 16; w++) y[w] = x[w] ^ d[w];
                    if (dir) { perm_inv(x, R); perm_inv(y, R); } else { perm(x, R); perm(y, R); }
                    unsigned act = 0, mo = 0, lo = 0;
                    for (int w = 0; w < 16; w++) { W e = x[w] ^ y[w]; act |= (unsigned)(e != 0) << w; mo |= (unsigned)(e == 0x80000000u) << w; lo |= (unsigned)(e == 1u) << w; }
                    for (int j = 0; j < nl; j++) if (pmatch(&O[lst[j]], act, mo, lo)) { h++; break; }
                }
                hits += h; pairs += NVER; done++;
                if (h) printf("VIOLATION e2e R=%d %s %s: %llu\n", R, dir ? "backward" : "forward", P->c, (unsigned long long)h);
                free(lst);
            }
            if (done) printf("# e2e R=%d %s: patterns %d (cap %d), pairs %llu, hits %llu (%.1f s)\n", R,
                             dir ? "backward" : "forward", done, CAP, (unsigned long long)pairs, (unsigned long long)hits,
                             omp_get_wtime() - t0);
        }
    free(ids);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "states")) return run_states(argv[2], argc > 3 && !strcmp(argv[3], "--mutate"));
    if (argc >= 3 && !strcmp(argv[1], "e2e")) return run_e2e(argv[2]);
    fprintf(stderr, "usage: %s states SPEC [--mutate] | e2e SPEC | --dump\n", argv[0]);
    return 2;
}
