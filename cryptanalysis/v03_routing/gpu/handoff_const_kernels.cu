// PLAQUE-256 v0.3 routing study, J3 constants robustness (2026-12-23).
// Generated from handoff_kernels.cu (commit be6ef3d) with two changes only:
//   rc = rc_base + 4*r + j (instead of 65 + 4*r + j), and T_TAB read from the T argument.
// With rc_base = 65 and T = original T_TAB it is the same computation as boom_ext.
// Original header follows.
//
// Round functions, RNG draw and hit definition copied unchanged from
// gpu/kernels.cu (boomerang) and gpu/bit_kernels.cu (boomerang_randbits,
// boomerang_bits). Additions only:
//   * start offset so that a run of N samples can be split into chunks
//     (sample index it = start .. start+N-1, identical draws to one launch);
//   * per-quartet multiplicity m = #words w with q1[w]^q2[w]==0;
//     histogram per (wd,wn) and a capped record buffer of quartets with m>=rec_min.
// mode 0: MSB delta and MSB nabla (kernels.cu boomerang)
// mode 1: random delta bit and nabla bit per sample (bit_kernels.cu boomerang_randbits)
// mode 2: fixed delta bit dbit, nabla bit nbit (bit_kernels.cu boomerang_bits)
#define PHI 0x9E3779B9u

__device__ __forceinline__ unsigned int ror32(unsigned int v, unsigned int i) {
    i &= 31u;
    return (v >> i) | (v << ((0u - i) & 31u));
}

__device__ __forceinline__ void round_forward(unsigned int s[16], int r, int rc_base,
                                              const unsigned int T[8],
                                              const unsigned int pi[16]) {
    #pragma unroll
    for (int j = 0; j < 4; j++) {
        unsigned int rc = (unsigned int)(rc_base + 4 * r + j);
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

__device__ __forceinline__ void round_inverse(unsigned int s[16], int r, int rc_base,
                                              const unsigned int T[8],
                                              const unsigned int inv[16]) {
    unsigned int t[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) t[i] = s[inv[i]];
    #pragma unroll
    for (int i = 0; i < 16; i++) s[i] = t[i];
    #pragma unroll
    for (int j = 0; j < 4; j++) {
        unsigned int rc = (unsigned int)(rc_base + 4 * r + j);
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

extern "C" __global__ void boom_ext_const(int rc_base, const unsigned int* T_in,
                                    long long start, long long N, int rounds,
                                    unsigned long long seed,
                                    const unsigned int* pi_tab, int mode, int dbit, int nbit,
                                    unsigned long long* counts,      // [16][16][16]
                                    unsigned long long* mhist,       // [16][16][17]
                                    int rec_min, unsigned int rec_cap,
                                    unsigned int* rec_n, unsigned long long* rec) // rec: it, wd|wn<<8|m<<16|mask<<32
{
    unsigned int T[8];
    #pragma unroll
    for (int i = 0; i < 8; i++) T[i] = T_in[i];
    unsigned int pi[16], inv[16];
    #pragma unroll
    for (int i = 0; i < 16; i++) pi[i] = pi_tab[i];
    #pragma unroll
    for (int i = 0; i < 16; i++) inv[pi[i]] = (unsigned int)i;
    int wd = blockIdx.y;
    int wn = blockIdx.z;
    unsigned long long base = seed ^ ((unsigned long long)wd << 20) ^ ((unsigned long long)wn << 8);
    unsigned long long local[16];
    unsigned long long lh[17];
    #pragma unroll
    for (int i = 0; i < 16; i++) local[i] = 0;
    #pragma unroll
    for (int i = 0; i < 17; i++) lh[i] = 0;
    long long tid = blockIdx.x * blockDim.x + threadIdx.x;
    long long stride = (long long)gridDim.x * blockDim.x;
    long long end = start + N;
    for (long long it = start + tid; it < end; it += stride) {
        unsigned int p1[16], p2[16], y3[16], y4[16];
        #pragma unroll
        for (int i = 0; i < 16; i += 2) {
            unsigned long long r0 = sm64(base ^ (unsigned long long)it * 1315423911u ^ (unsigned long long)i);
            p1[i] = (unsigned int)r0;
            p1[i + 1] = (unsigned int)(r0 >> 32);
        }
        unsigned int dmask, nmask;
        if (mode == 0) { dmask = 0x80000000u; nmask = 0x80000000u; }
        else if (mode == 1) {
            unsigned long long rb = sm64(base ^ 0xD1B54A32D192ED03ull ^ (unsigned long long)it * 0x9E3779B97F4A7C15ull);
            dmask = 1u << (unsigned int)(rb & 31ull);
            nmask = 1u << (unsigned int)((rb >> 32) & 31ull);
        } else { dmask = 1u << (dbit & 31); nmask = 1u << (nbit & 31); }
        #pragma unroll
        for (int i = 0; i < 16; i++) p2[i] = p1[i];
        p2[wd] ^= dmask;
        #pragma unroll
        for (int i = 0; i < 16; i++) { y3[i] = p1[i]; y4[i] = p2[i]; }
        for (int r = rounds - 1; r >= 0; r--) { round_forward(y3, r, rc_base, T, pi); round_forward(y4, r, rc_base, T, pi); }
        y3[wn] ^= nmask;
        y4[wn] ^= nmask;
        for (int r = 0; r < rounds; r++) { round_inverse(y3, r, rc_base, T, inv); round_inverse(y4, r, rc_base, T, inv); }
        unsigned int m = 0, mask = 0;
        #pragma unroll
        for (int i = 0; i < 16; i++)
            if ((y3[i] ^ y4[i]) == 0u) { local[i]++; m++; mask |= 1u << i; }
        lh[m]++;
        if (m > 0 && (int)m >= rec_min) {
            unsigned int slot = atomicAdd(rec_n, 1u);
            if (slot < rec_cap) {
                rec[2 * slot] = (unsigned long long)it;
                rec[2 * slot + 1] = (unsigned long long)wd | ((unsigned long long)wn << 8)
                                  | ((unsigned long long)m << 16) | ((unsigned long long)mask << 32);
            }
        }
    }
    #pragma unroll
    for (int i = 0; i < 16; i++)
        if (local[i]) atomicAdd(&counts[(wd * 16 + wn) * 16 + i], local[i]);
    #pragma unroll
    for (int i = 1; i < 17; i++)
        if (lh[i]) atomicAdd(&mhist[(wd * 16 + wn) * 17 + i], lh[i]);
}
