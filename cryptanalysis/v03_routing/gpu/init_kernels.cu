// PLAQUE-256 v0.3 phase 3: init ablation (K1 nonce cubes, K2 nonce differentials) and
// related-key diagnostic K3 (memo 3, 4.3-4.5, 5.2, 6, 8; 2026-12-24).
// Round function and splitmix64 fill copied unchanged from gpu/handoff_kernels.cu;
// earlier committed kernels are not modified.
//
// Pipeline (SPEC.md section 3, v0.2.0 layout; output = first keystream block S[0:32]):
//   w0 = 0x3730374a, w1 = 0x33762d37 ("J7077-v3"), w2, w3, w7 = 0 (consts = 0) or SHA-256 H0
//   words 0x6a09e667, 0xbb67ae85, 0x3c6ef372 (consts = 1), w4..w6 = nonce, w8..w15 = K
//   premix (if premix): w[k] += ROR32(w[k+8], 13), k = 0..7
//   v02 = 0: step(0x71) = w15 ^= 0x71, exact map119_a (r = a-1..0)
//   v02 = 1: step(0x71), step(0x72), each map119_8 (v0.2.0 init; a ignored)
//   w8..w15 ^= K;  w0..w3 ^= AAD (16 bytes);  w4 ^= 0x01 (pad at S[16])
//   step(0x74) = w15 ^= 0x74, exact map119_b;  output w0..w7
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

struct Cfg { int a, b, premix, consts, v02; };

__device__ __forceinline__ void perm(unsigned int s[16], int R, const unsigned int T[8], const unsigned int pi[16]) {
    for (int r = R - 1; r >= 0; r--) round_forward(s, r, T, pi);
}

// K[8], N[3], A[4] -> out[8]
__device__ __forceinline__ void pipe(unsigned int out[8], const unsigned int K[8], const unsigned int N[3],
                                     const unsigned int A[4], const Cfg c,
                                     const unsigned int T[8], const unsigned int pi[16]) {
    unsigned int s[16];
    s[0] = 0x3730374au; s[1] = 0x33762d37u;
    s[2] = c.consts ? 0x6a09e667u : 0u; s[3] = c.consts ? 0xbb67ae85u : 0u;
    s[4] = N[0]; s[5] = N[1]; s[6] = N[2];
    s[7] = c.consts ? 0x3c6ef372u : 0u;
    #pragma unroll
    for (int i = 0; i < 8; i++) s[8 + i] = K[i];
    if (c.premix) {
        #pragma unroll
        for (int k = 0; k < 8; k++) s[k] += ror32(s[k + 8], 13);
    }
    if (c.v02) {
        s[15] ^= 0x71u; perm(s, 8, T, pi);
        s[15] ^= 0x72u; perm(s, 8, T, pi);
    } else {
        s[15] ^= 0x71u; perm(s, c.a, T, pi);
    }
    #pragma unroll
    for (int i = 0; i < 8; i++) s[8 + i] ^= K[i];
    #pragma unroll
    for (int i = 0; i < 4; i++) s[i] ^= A[i];
    s[4] ^= 0x01u;
    s[15] ^= 0x74u; perm(s, c.b, T, pi);
    #pragma unroll
    for (int i = 0; i < 8; i++) out[i] = s[i];
}

#define TDEF const unsigned int T[8] = {0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u, \
                                        0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu}

// verification: explicit inputs
extern "C" __global__ void pipe_dump(long long n, const unsigned int* K, const unsigned int* N, const unsigned int* A,
                                     const unsigned int* pi_tab, int a, int b, int premix, int consts, int v02,
                                     unsigned int* out) {
    TDEF;
    unsigned int pi[16];
    for (int i = 0; i < 16; i++) pi[i] = pi_tab[i];
    Cfg c = {a, b, premix, consts, v02};
    for (long long i = blockIdx.x * (long long)blockDim.x + threadIdx.x; i < n; i += (long long)gridDim.x * blockDim.x) {
        unsigned int o[8];
        pipe(o, K + 8 * i, N + 3 * i, A + 4 * i, c, T, pi);
        for (int w = 0; w < 8; w++) out[8 * i + w] = o[w];
    }
}

// K2 / K3: pairs. Sample it of difference d: u = fill(seed ^ (d << 20), it); K = u0..7, N = u8..10,
// A = u11..14. Second member: state word dword[d] (4..6 nonce, 8..15 key) XOR dmask[d] (the key
// difference applies to both uses of K). bc[d][w*32+b] += bit b of (out1[w] ^ out2[w]).
extern "C" __global__ void diff_bits(long long start, long long n, unsigned long long seed,
                                     const unsigned int* pi_tab, int a, int b, int premix, int consts, int v02,
                                     const unsigned int* dword, const unsigned int* dmask,
                                     unsigned long long* bc) {
    TDEF;
    __shared__ unsigned int sb[256];
    for (int i = threadIdx.x; i < 256; i += blockDim.x) sb[i] = 0;
    __syncthreads();
    unsigned int pi[16];
    for (int i = 0; i < 16; i++) pi[i] = pi_tab[i];
    Cfg c = {a, b, premix, consts, v02};
    const int d = blockIdx.y;
    const unsigned int wd = dword[d], mk = dmask[d];
    const unsigned long long base = seed ^ ((unsigned long long)d << 20);
    const int lane = threadIdx.x & 31;
    const long long warp = ((long long)blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    const long long nwarp = ((long long)gridDim.x * blockDim.x) >> 5;
    const long long end = start + n;
    for (long long wb = start + warp * 32; wb < end; wb += nwarp * 32) {
        const long long it = wb + lane;
        const bool valid = it < end;
        unsigned int u[16];
        fill(u, base, (unsigned long long)it);
        unsigned int K2[8], N2[3];
        #pragma unroll
        for (int i = 0; i < 8; i++) K2[i] = u[i];
        #pragma unroll
        for (int i = 0; i < 3; i++) N2[i] = u[8 + i];
        if (wd >= 8) K2[wd - 8] ^= mk; else N2[wd - 4] ^= mk;
        unsigned int o1[8], o2[8];
        pipe(o1, u, u + 8, u + 11, c, T, pi);
        pipe(o2, K2, N2, u + 11, c, T, pi);
        #pragma unroll
        for (int w = 0; w < 8; w++) {
            unsigned int dx = valid ? (o1[w] ^ o2[w]) : 0u;
            unsigned int mine = 0;
            #pragma unroll
            for (int bb = 0; bb < 32; bb++) {
                unsigned int m = __ballot_sync(0xffffffffu, (dx >> bb) & 1u);
                if (lane == bb) mine = __popc(m);
            }
            if (mine) atomicAdd(&sb[w * 32 + lane], mine);
        }
    }
    __syncthreads();
    for (int i = threadIdx.x; i < 256; i += blockDim.x)
        if (sb[i]) atomicAdd(&bc[(long long)d * 256 + i], (unsigned long long)sb[i]);
}

// K1: cube sums. Cube q: par[q*15 + 0..7] = K, 8..10 = base nonce (cube bits cleared), 11..14 = AAD;
// pos[q*28 + t] = nonce bit position (0..95) of cube variable t < d. Assignment j sets nonce bit
// pos[t] for every set bit t of j. xs[q][w] ^= XOR over j in [j0, j0+nj) of out[w].
extern "C" __global__ void cube_sum(long long j0, long long nj, int d, const unsigned int* par,
                                    const unsigned int* pos, const unsigned int* pi_tab,
                                    int a, int b, int premix, int consts, int v02, unsigned int* xs) {
    TDEF;
    unsigned int pi[16];
    for (int i = 0; i < 16; i++) pi[i] = pi_tab[i];
    Cfg c = {a, b, premix, consts, v02};
    const int q = blockIdx.y;
    unsigned int K[8], A[4], N0[3];
    for (int i = 0; i < 8; i++) K[i] = par[q * 15 + i];
    for (int i = 0; i < 3; i++) N0[i] = par[q * 15 + 8 + i];
    for (int i = 0; i < 4; i++) A[i] = par[q * 15 + 11 + i];
    unsigned int acc[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    const long long end = j0 + nj;
    for (long long j = j0 + blockIdx.x * (long long)blockDim.x + threadIdx.x; j < end;
         j += (long long)gridDim.x * blockDim.x) {
        unsigned int N[3] = {N0[0], N0[1], N0[2]};
        for (int t = 0; t < d; t++)
            if ((j >> t) & 1) { unsigned int p = pos[q * 28 + t]; N[p >> 5] ^= 1u << (p & 31); }
        unsigned int o[8];
        pipe(o, K, N, A, c, T, pi);
        #pragma unroll
        for (int w = 0; w < 8; w++) acc[w] ^= o[w];
    }
    #pragma unroll
    for (int w = 0; w < 8; w++) {
        unsigned int v = acc[w];
        for (int off = 16; off > 0; off >>= 1) v ^= __shfl_xor_sync(0xffffffffu, v, off);
        if ((threadIdx.x & 31) == 0 && v) atomicXor(&xs[q * 8 + w], v);
    }
}
