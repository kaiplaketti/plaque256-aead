// Boomerang with selectable delta/nabla bit positions.
// dbit/nbit are bit indexes 0..31; 31 is the MSB.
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

__device__ __forceinline__ void perm_forward(unsigned int s[16], int rounds,
                                             const unsigned int T[8], const unsigned int pi[16]) {
    for (int r = rounds - 1; r >= 0; r--) round_forward(s, r, T, pi);
}

__device__ __forceinline__ void perm_inverse(unsigned int s[16], int rounds,
                                             const unsigned int T[8], const unsigned int inv[16]) {
    for (int r = 0; r < rounds; r++) round_inverse(s, r, T, inv);
}

__device__ __forceinline__ unsigned long long sm64(unsigned long long x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

extern "C" __global__ void boomerang_bits(long long N, int rounds, unsigned long long seed,
                                          const unsigned int* pi_tab, unsigned long long* counts,
                                          int dbit, int nbit) {
    const unsigned int T[8] = {0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
                           0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu};
    unsigned int pi[16], inv[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) pi[i] = pi_tab[i];
    #pragma unroll
    for (int i = 0; i < 16; i++) inv[pi[i]] = (unsigned int)i;
    int wd = blockIdx.y;
    int wn = blockIdx.z;
    unsigned int dmask = 1u << (dbit & 31);
    unsigned int nmask = 1u << (nbit & 31);
    unsigned long long base = seed ^ ((unsigned long long)wd << 20) ^ ((unsigned long long)wn << 8);
    unsigned long long local[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) local[i] = 0;
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    int stride = gridDim.x * blockDim.x;
    for (long long it = tid; it < N; it += stride) {
        unsigned int p1[16], p2[16], y3[16], y4[16];
        #pragma unroll
        for (int i = 0; i < 16; i += 2) {
            unsigned long long r0 = sm64(base ^ (unsigned long long)it * 1315423911u ^ (unsigned long long)i);
            p1[i] = (unsigned int)r0;
            p1[i + 1] = (unsigned int)(r0 >> 32);
        }
        #pragma unroll
        for (int i = 0; i < 16; i++) p2[i] = p1[i];
        p2[wd] ^= dmask;
        #pragma unroll
        for (int i = 0; i < 16; i++) { y3[i] = p1[i]; y4[i] = p2[i]; }
        perm_forward(y3, rounds, T, pi);
        perm_forward(y4, rounds, T, pi);
        y3[wn] ^= nmask;
        y4[wn] ^= nmask;
        perm_inverse(y3, rounds, T, inv);
        perm_inverse(y4, rounds, T, inv);
        #pragma unroll
        for (int i = 0; i < 16; i++)
            if ((y3[i] ^ y4[i]) == 0u) local[i]++;
    }
    #pragma unroll
    for (int i = 0; i < 16; i++)
        if (local[i]) atomicAdd(&counts[(wd * 16 + wn) * 16 + i], local[i]);
}

// One independent random bit for delta and for nabla on every sample.
// Draw matches the third-agent robustness kernel bit_mode=1.
extern "C" __global__ void boomerang_randbits(long long N, int rounds, unsigned long long seed,
                                              const unsigned int* pi_tab, unsigned long long* counts) {
    const unsigned int T[8] = {0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
                           0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu};
    unsigned int pi[16], inv[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) pi[i] = pi_tab[i];
    #pragma unroll
    for (int i = 0; i < 16; i++) inv[pi[i]] = (unsigned int)i;
    int wd = blockIdx.y;
    int wn = blockIdx.z;
    unsigned long long base = seed ^ ((unsigned long long)wd << 20) ^ ((unsigned long long)wn << 8);
    unsigned long long local[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) local[i] = 0;
    int tid = blockIdx.x * blockDim.x + threadIdx.x;
    int stride = gridDim.x * blockDim.x;
    for (long long it = tid; it < N; it += stride) {
        unsigned int p1[16], p2[16], y3[16], y4[16];
        #pragma unroll
        for (int i = 0; i < 16; i += 2) {
            unsigned long long r0 = sm64(base ^ (unsigned long long)it * 1315423911u ^ (unsigned long long)i);
            p1[i] = (unsigned int)r0;
            p1[i + 1] = (unsigned int)(r0 >> 32);
        }
        unsigned long long rb = sm64(base ^ 0xD1B54A32D192ED03ull ^ (unsigned long long)it * 0x9E3779B97F4A7C15ull);
        unsigned int dmask = 1u << (unsigned int)(rb & 31ull);
        unsigned int nmask = 1u << (unsigned int)((rb >> 32) & 31ull);
        #pragma unroll
        for (int i = 0; i < 16; i++) p2[i] = p1[i];
        p2[wd] ^= dmask;
        #pragma unroll
        for (int i = 0; i < 16; i++) { y3[i] = p1[i]; y4[i] = p2[i]; }
        perm_forward(y3, rounds, T, pi);
        perm_forward(y4, rounds, T, pi);
        y3[wn] ^= nmask;
        y4[wn] ^= nmask;
        perm_inverse(y3, rounds, T, inv);
        perm_inverse(y4, rounds, T, inv);
        #pragma unroll
        for (int i = 0; i < 16; i++)
            if ((y3[i] ^ y4[i]) == 0u) local[i]++;
    }
    #pragma unroll
    for (int i = 0; i < 16; i++)
        if (local[i]) atomicAdd(&counts[(wd * 16 + wn) * 16 + i], local[i]);
}
