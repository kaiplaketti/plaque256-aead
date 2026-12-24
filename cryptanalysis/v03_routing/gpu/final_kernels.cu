// PLAQUE-256 v0.3 phase 2 final experiments F1/F2 (memo 5.1, 17.6, 23; 2026-12-23).
// Round function and splitmix64 fill copied unchanged from gpu/handoff_kernels.cu;
// handoff_kernels.cu is not modified.
//
// One sample: p1 = fill(base, it) with base = seed ^ (d << 20), d = difference index;
// p2 = p1 with p2[dw[d]] ^= dv[d]. Both states run the countdown rounds r = R-1 .. 0
// (map119_R with the given pi_tab). After round number k (k = R - r, 1-based) the
// difference dx[w] = y1[8+w] ^ y2[8+w] of the tag words w8..w15 is recorded when
// all_k != 0 or k == R. With R = 8, k = 1..7 are PREFIXES of map119_8 (rounds r = 7..8-k),
// not map119_k; k = 8 is map119_8 exactly. With all_k == 0 only k == R is recorded.
//
// mode 0 (F1): zc[d][k-1][w] += [dx[w] == 0]
// mode 1 (F2): bc[d][k-1][w][b] += bit b of dx[w]   (warp ballot; loop is warp-uniform)
// dump (verification): for it < dump_n, dump[((d*dump_n + it)*12 + k-1)*8 + w] = dx[w].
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

extern "C" __global__ void final_diff(long long start, long long N, int R, int all_k, int mode,
                                      unsigned long long seed, const unsigned int* pi_tab,
                                      const unsigned int* dw, const unsigned int* dv,
                                      unsigned long long* zc,   // [nd][12][8]
                                      unsigned long long* bc,   // [nd][12][8][32]
                                      long long dump_n, unsigned int* dump)
{
    const unsigned int T[8] = {0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u,
                               0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu};
    __shared__ unsigned int sz[12 * 8];
    __shared__ unsigned int sb[12 * 8 * 32];
    for (int i = threadIdx.x; i < 12 * 8; i += blockDim.x) sz[i] = 0;
    for (int i = threadIdx.x; i < 12 * 8 * 32; i += blockDim.x) sb[i] = 0;
    __syncthreads();
    unsigned int pi[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) pi[i] = pi_tab[i];
    const int d = blockIdx.y;
    const unsigned int w0 = dw[d], v0 = dv[d];
    const unsigned long long base = seed ^ ((unsigned long long)d << 20);
    const int lane = threadIdx.x & 31;
    const long long warp = ((long long)blockIdx.x * blockDim.x + threadIdx.x) >> 5;
    const long long nwarp = ((long long)gridDim.x * blockDim.x) >> 5;
    const long long end = start + N;
    for (long long wb = start + warp * 32; wb < end; wb += nwarp * 32) {   // warp-uniform
        const long long it = wb + lane;
        const bool valid = it < end;
        unsigned int y1[16], y2[16];
        fill(y1, base, (unsigned long long)it);
        #pragma unroll
        for (int i = 0; i < 16; i++) y2[i] = y1[i];
        y2[w0] ^= v0;
        for (int r = R - 1; r >= 0; r--) {
            round_forward(y1, r, T, pi);
            round_forward(y2, r, T, pi);
            const int k = R - r;
            if (!(all_k || k == R)) continue;
            unsigned int dx[8];
            #pragma unroll
            for (int w = 0; w < 8; w++) dx[w] = valid ? (y1[8 + w] ^ y2[8 + w]) : 0u;
            if (valid && it < dump_n) {
                #pragma unroll
                for (int w = 0; w < 8; w++) dump[(((long long)d * dump_n + it) * 12 + (k - 1)) * 8 + w] = dx[w];
            }
            if (mode == 0) {
                #pragma unroll
                for (int w = 0; w < 8; w++)
                    if (valid && dx[w] == 0u) atomicAdd(&sz[(k - 1) * 8 + w], 1u);
            } else {
                #pragma unroll
                for (int w = 0; w < 8; w++) {
                    unsigned int mine = 0;
                    #pragma unroll
                    for (int b = 0; b < 32; b++) {
                        unsigned int m = __ballot_sync(0xffffffffu, (dx[w] >> b) & 1u);
                        if (lane == b) mine = __popc(m);
                    }
                    if (mine) atomicAdd(&sb[((k - 1) * 8 + w) * 32 + lane], mine);
                }
            }
        }
    }
    __syncthreads();
    for (int i = threadIdx.x; i < 12 * 8; i += blockDim.x)
        if (sz[i]) atomicAdd(&zc[(long long)d * 96 + i], (unsigned long long)sz[i]);
    for (int i = threadIdx.x; i < 12 * 8 * 32; i += blockDim.x)
        if (sb[i]) atomicAdd(&bc[(long long)d * 3072 + i], (unsigned long long)sb[i]);
}
