/* POST-HOC (not preregistered): confirmation of the single test-3a flag
 * (R = 5, PT block 0 bit 132 -> CT1 bit 41, z = 6.387) in
 * cryptanalysis/V04_DEEP_AUDIT.md section 2.  SPDX-License-Identifier: MIT
 *
 *   confirm_posthoc R PTBIT log2N
 * Same measurement as `aead diff R` (src PT0, one input bit, 128-byte AD and
 * PT, fresh random key/nonce/AD/PT per pair), but on an independent RNG
 * stream 0x434F4E46<<32 | R<<16 | bit ("CONF").  Prints the z of CT1 bit 41
 * (the flagged bit), and the max |z| over the 1024 bits dCT1..dCT3 || dtag.
 */
#include "common.h"

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--dump")) { dump_vectors(); return 0; }
    if (argc < 4) { fprintf(stderr, "usage: %s R PTBIT log2N | --dump\n", argv[0]); return 2; }
    int R = atoi(argv[1]), b = atoi(argv[2]), lg = atoi(argv[3]);
    U64 N = 1ULL << lg, cnt[1280] = {0};
    U64 stream = (0x434F4E46ULL << 32) | ((U64)R << 16) | (U64)b;
    double t0 = omp_get_wtime();
#pragma omp parallel
    {
        BS bs; bs_init(&bs, 20);
#pragma omp for schedule(static)
        for (U64 n = 0; n < N; n++) {
            U64 s[38]; rnd_u64(stream, n, s, 38);
            U64 p2[16]; memcpy(p2, s + 22, 128); p2[b / 64] ^= 1ULL << (b % 64);
            U64 o1[20], o2[20], d[20];
            seal_b((U8 *)s, (U8 *)(s + 4), (U8 *)(s + 6), 128, (U8 *)(s + 22), 128, R, MAGIC_N08, (U8 *)o1, (U8 *)(o1 + 16));
            seal_b((U8 *)s, (U8 *)(s + 4), (U8 *)(s + 6), 128, (U8 *)p2, 128, R, MAGIC_N08, (U8 *)o2, (U8 *)(o2 + 16));
            for (int i = 0; i < 20; i++) d[i] = o1[i] ^ o2[i];
            bs_add(&bs, d);
        }
#pragma omp critical
        bs_merge(&bs, cnt);
    }
    double mz = 0; int mb = 0;
    for (int i = 256; i < 1280; i++) { double z = zbit(cnt[i], N); if (fabs(z) > fabs(mz)) { mz = z; mb = i; } }
    printf("R=%d PT0 bit %d N=2^%d: z(CT1.bit41) %+.3f  corr %+.5f  max|z| over 1024 bits %.3f (index %d)  bonf(1024) %.3f (%.1f s)\n",
           R, b, lg, zbit(cnt[256 + 41], N), zbit(cnt[256 + 41], N) / sqrt((double)N), fabs(mz), mb, bonf_z(1024),
           omp_get_wtime() - t0);
    return 0;
}
