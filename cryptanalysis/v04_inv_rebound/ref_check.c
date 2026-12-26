/* cryptanalysis/v04_inv_rebound/ref_check.c
 * Checks perm_fwd of v04_inv_zerosum_rebound.c (included unchanged, its main
 * renamed) against REF4/REF5/REF8 of ref/plaque256_ref.py (values as in
 * cryptanalysis/v04_night/common.h).
 * Build: gcc -O2 -fopenmp -Dmain=rebound_main -o ref_check ref_check.c -lm */
#include "v04_inv_zerosum_rebound.c"
#undef main
static const uint32_t R4[16] = {
    0x8450388bu, 0x067f1978u, 0x6eaeaf80u, 0xc8881414u, 0x1f3229f4u, 0xc99d6a21u,
    0xff713b14u, 0x62f87197u, 0x72a0eb8du, 0x4b4e6cf0u, 0x00d7b35eu, 0xa31d2a54u,
    0xd3d97018u, 0x98db0196u, 0x73f76efcu, 0x179c68d6u};
static const uint32_t R5[16] = {
    0xeeae10c3u, 0x3cf3856eu, 0x0531a09eu, 0xd13fd789u, 0x1de2fb27u, 0xf6f60494u,
    0x31a40651u, 0x9b09b3beu, 0x31835214u, 0xf9e36369u, 0xce4858d5u, 0xeddbdd03u,
    0xd4de999du, 0xcb8cbc8au, 0xc2a0bf3bu, 0x0d67bc53u};
static const uint32_t R8[16] = {
    0xca6c8a62u, 0xe38e4855u, 0x3e497767u, 0xb4494290u, 0x33c6d3bau, 0x0859d968u,
    0x8507bddfu, 0xb087481du, 0x4dd43379u, 0x749d5811u, 0x72eff924u, 0x50ac3287u,
    0xdca55a01u, 0x0713e11eu, 0x07ea703au, 0xb95b07a5u};
int main(void) {
    const uint32_t *ref[3] = {R4, R5, R8};
    const int rr[3] = {4, 5, 8};
    int ok = 1;
    for (int t = 0; t < 3; t++) {
        uint32_t s[16];
        for (int i = 0; i < 16; i++)
            s[i] = (uint32_t)(4 * i) | (uint32_t)(4 * i + 1) << 8 |
                   (uint32_t)(4 * i + 2) << 16 | (uint32_t)(4 * i + 3) << 24;
        perm_fwd(s, rr[t]);
        int m = memcmp(s, ref[t], sizeof s) == 0;
        printf("perm_fwd(bytes(range(64)), %d) vs REF%d: %s\n", rr[t], rr[t], m ? "PASS" : "FAIL");
        ok &= m;
    }
    (void)rebound_main;
    return ok ? 0 : 1;
}
