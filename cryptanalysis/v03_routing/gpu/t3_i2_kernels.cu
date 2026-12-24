// PLAQUE-256 v0.3 routing study: pre-registered T3 i2 == 0 test (2026-12-23).
// Round functions, splitmix64 draw, MSB differences and hit test copied unchanged
// from gpu/handoff_kernels.cu (boom_ext, mode 0). handoff_kernels.cu is not modified.
//
// Class of a sample: c = 1 iff i2 == 0 for the delta row j = wd>>2 of x1 = p1 in the
// first forward round (r = rounds-1):
//   rc = 65+4r+j, k = T[r&7] + PHI*rc, a = p0^p3^rc,
//   b = p1 + ror(k + a + p3, ((a^rc)*PHI)>>27), c' = p2 ^ b, i2 = ((c'^rc)*PHI)>>27.
//
// cond = 0: unconditioned; sample it uses exactly the boom_ext draw (identical counts).
// cond = 1: conditioned on i2 == 0 by rejection sampling. For sample it, attempt a = 0..4095
//           draws p1 with the boom_ext fill but base' = base ^ 0xC3A5C85C97CB3127 and index
//           it*4096 + a; the first attempt with i2 == 0 is used. Attempts are counted.
#define PHI 0x9E3779B9u

__device__ __forceinline__ unsigned int ror32(unsigned int v, unsigned int i) {
    i &= 31u;
    return (v >> i) | (v << ((0u - i) & 31u));
}

__device__ __forceinline__ void round_forward(unsigned int s[16], int r,
                                              const unsigned int T[8],
                                              const unsigned int pi[16]) {
    #pragma unroll
    for (int j = 0; j < 4; j++) {
        unsigned int rc = (unsigned int)(65 + 4 * r + j);
        unsigned int k = T[r & 7] + PHI * rc;
        unsigned int p0 = s[4 * j], p1 = s[4 * j + 1], p2 = s[4 * j + 2], p3 = s[4 * j + 3];
        p0 ^= p3 ^ rc;
        p1 += ror32(k + p0 + p3, ((p0 ^ rc) * PHI) >> 27);
        p2 ^= p1;
        p3 ^= ror32(k + p2 + p0, ((p2 ^ rc) * PHI) >> 27);
        s[4 * j] = p0; s[4 * j + 1] = p1; s[4 * j + 2] = p2; s[4 * j + 3] = p3;
    }
    unsigned int t[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) t[i] = s[pi[i]];
    #pragma unroll
    for (int i = 0; i < 16; i++) s[i] = t[i];
}

__device__ __forceinline__ void round_inverse(unsigned int s[16], int r,
                                              const unsigned int T[8],
                                              const unsigned int inv[16]) {
    unsigned int t[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) t[i] = s[inv[i]];
    #pragma unroll
    for (int i = 0; i < 16; i++) s[i] = t[i];
    #pragma unroll
    for (int j = 0; j < 4; j++) {
        unsigned int rc = (unsigned int)(65 + 4 * r + j);
        unsigned int k = T[r & 7] + PHI * rc;
        unsigned int a = s[4 * j], b = s[4 * j + 1], c = s[4 * j + 2], d = s[4 * j + 3];
        unsigned int p2 = c ^ b;
        unsigned int i2 = ((c ^ rc) * PHI) >> 27;
        unsigned int p3 = d ^ ror32(k + c + a, i2);
        unsigned int i1 = ((a ^ rc) * PHI) >> 27;
        unsigned int p1 = b - ror32(k + a + p3, i1);
        unsigned int p0 = a ^ p3 ^ rc;
        s[4 * j] = p0; s[4 * j + 1] = p1; s[4 * j + 2] = p2; s[4 * j + 3] = p3;
    }
}

__device__ __forceinline__ unsigned long long sm64(unsigned long long x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

__device__ __forceinline__ void fill(unsigned int p1[16], unsigned long long base, unsigned long long idx) {
    #pragma unroll
    for (int i = 0; i < 16; i += 2) {
        unsigned long long r0 = sm64(base ^ idx * 1315423911u ^ (unsigned long long)i);
        p1[i] = (unsigned int)r0;
        p1[i + 1] = (unsigned int)(r0 >> 32);
    }
}

__device__ __forceinline__ unsigned int delta_row_i2(const unsigned int s[16], int j, int r, const unsigned int T[8]) {
    unsigned int rc = (unsigned int)(65 + 4 * r + j);
    unsigned int k = T[r & 7] + PHI * rc;
    unsigned int p0 = s[4 * j], p1 = s[4 * j + 1], p2 = s[4 * j + 2], p3 = s[4 * j + 3];
    unsigned int a = p0 ^ p3 ^ rc;
    unsigned int b = p1 + ror32(k + a + p3, ((a ^ rc) * PHI) >> 27);
    unsigned int c = p2 ^ b;
    return ((c ^ rc) * PHI) >> 27;
}

extern "C" __global__ void boom_i2(long long start, long long N, int rounds,
                                   unsigned long long seed, const unsigned int* pi_tab, int cond,
                                   unsigned long long* counts,        // [16][16][16]
                                   unsigned long long* mhist,         // [16][16][17]
                                   unsigned long long* cls,           // [16][16][2][3]: samples, hits, ge8
                                   unsigned long long* attempts,      // [16][16] (cond=1)
                                   int rec_min, unsigned int rec_cap,
                                   unsigned int* rec_n, unsigned long long* rec)
{
    const unsigned int T[8] = {0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
                               0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu};
    unsigned int pi[16], inv[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) pi[i] = pi_tab[i];
    #pragma unroll
    for (int i = 0; i < 16; i++) inv[pi[i]] = (unsigned int)i;
    int wd = blockIdx.y;
    int wn = blockIdx.z;
    int jrow = wd >> 2;
    unsigned long long base = seed ^ ((unsigned long long)wd << 20) ^ ((unsigned long long)wn << 8);
    unsigned long long base_c = base ^ 0xC3A5C85C97CB3127ull;
    unsigned long long local[16], lh[17], lc[6], latt = 0;
    #pragma unroll
    for (int i = 0; i < 16; i++) local[i] = 0;
    #pragma unroll
    for (int i = 0; i < 17; i++) lh[i] = 0;
    #pragma unroll
    for (int i = 0; i < 6; i++) lc[i] = 0;
    long long tid = blockIdx.x * blockDim.x + threadIdx.x;
    long long stride = (long long)gridDim.x * blockDim.x;
    long long end = start + N;
    for (long long it = start + tid; it < end; it += stride) {
        unsigned int p1[16], p2[16], y3[16], y4[16];
        unsigned int c;
        if (cond == 0) {
            fill(p1, base, (unsigned long long)it);
            c = delta_row_i2(p1, jrow, rounds - 1, T) == 0u;
        } else {
            unsigned int a = 0;
            for (;;) {
                fill(p1, base_c, (unsigned long long)it * 4096ull + a);
                a++;
                if (delta_row_i2(p1, jrow, rounds - 1, T) == 0u || a >= 4096u) break;
            }
            latt += a;
            c = delta_row_i2(p1, jrow, rounds - 1, T) == 0u;   // 0 only if 4096 attempts failed
        }
        #pragma unroll
        for (int i = 0; i < 16; i++) p2[i] = p1[i];
        p2[wd] ^= 0x80000000u;
        #pragma unroll
        for (int i = 0; i < 16; i++) { y3[i] = p1[i]; y4[i] = p2[i]; }
        for (int r = rounds - 1; r >= 0; r--) { round_forward(y3, r, T, pi); round_forward(y4, r, T, pi); }
        y3[wn] ^= 0x80000000u;
        y4[wn] ^= 0x80000000u;
        for (int r = 0; r < rounds; r++) { round_inverse(y3, r, T, inv); round_inverse(y4, r, T, inv); }
        unsigned int m = 0, mask = 0;
        #pragma unroll
        for (int i = 0; i < 16; i++)
            if ((y3[i] ^ y4[i]) == 0u) { local[i]++; m++; mask |= 1u << i; }
        lh[m]++;
        lc[3 * c + 0]++;
        lc[3 * c + 1] += m;
        if (m >= 8) lc[3 * c + 2]++;
        if (m > 0 && (int)m >= rec_min) {
            unsigned int slot = atomicAdd(rec_n, 1u);
            if (slot < rec_cap) {
                rec[2 * slot] = (unsigned long long)it;
                rec[2 * slot + 1] = (unsigned long long)wd | ((unsigned long long)wn << 8)
                                  | ((unsigned long long)m << 16) | ((unsigned long long)c << 24)
                                  | ((unsigned long long)mask << 32);
            }
        }
    }
    #pragma unroll
    for (int i = 0; i < 16; i++)
        if (local[i]) atomicAdd(&counts[(wd * 16 + wn) * 16 + i], local[i]);
    #pragma unroll
    for (int i = 1; i < 17; i++)
        if (lh[i]) atomicAdd(&mhist[(wd * 16 + wn) * 17 + i], lh[i]);
    #pragma unroll
    for (int i = 0; i < 6; i++)
        if (lc[i]) atomicAdd(&cls[(wd * 16 + wn) * 6 + i], lc[i]);
    if (latt) atomicAdd(&attempts[wd * 16 + wn], latt);
}
