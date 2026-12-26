"""cryptanalysis/v04_gpu2/gpu_multi.py - multi-bit linear and DL scans of V04_Y2 on GPU.

Mask family F (1,012 masks, same indexing on input and output; bit index
32*w + b, w = word 0..15, b = bit 0..31):
  0..511     single bits (w, b)
  512..1007  adjacent pairs (w, i) ^ (w, i+1), i = 0..30, index 512 + 31*w + i
  1008..1011 row parity bit 0: (4j, 0) ^ (4j+1, 0) ^ (4j+2, 0), j = 0..3
Mask value of a state s: parity of the listed bits.

lin R LOG2N: x uniform (SplitMix64 counter, key from SEED_LIN and R), y = P_R(x);
  corr(u, v) = mean (-1)^(u(x) ^ v(y)) for all 1,012 x 1,012 pairs, z = corr*sqrt(N).
  Computed as C = A^T B with A, B in {-1,+1} float32 batches (exact; float64 sums).
dl R LOG2N: 32 input differences D (MSB and LSB of each word); x uniform (key from
  SEED_DL, R and D), y = P_R(x), y' = P_R(x ^ D); corr(D, v) = mean (-1)^(v(y) ^ v(y')).
Locked rules (PREREG.md): R flagged iff max |z| > THR (two-sided Bonferroni over the
cells of that scan, alpha 0.01). The 5 largest |z| cells of each R are re-measured
with fresh keys (SEED_LIN2 / SEED_DL2) and the same N; fresh z is reported.
Run: python gpu_multi.py lin R LOG2N | dl R LOG2N | selftest
"""
import math, sys, time
import numpy as np, cupy as cp
from statistics import NormalDist

SEED_LIN, SEED_LIN2 = 0x7630346700000001, 0x7630346700000002
SEED_DL, SEED_DL2 = 0x7630346700000003, 0x7630346700000004
G = 0x9E3779B97F4A7C15
M64 = (1 << 64) - 1

def family():
    F = [[i, -1, -1] for i in range(512)]
    F += [[32 * w + i, 32 * w + i + 1, -1] for w in range(16) for i in range(31)]
    F += [[32 * (4 * j), 32 * (4 * j + 1), 32 * (4 * j + 2)] for j in range(4)]
    return np.array(F, dtype=np.int32)

FAM = family(); NF = len(FAM)
DIFFS = [(w, b) for w in range(16) for b in (31, 0)]
THR_LIN = NormalDist().inv_cdf(1 - 0.01 / (NF * NF) / 2)
THR_DL = NormalDist().inv_cdf(1 - 0.01 / (len(DIFFS) * NF) / 2)

def name(m):
    a, b, c = (int(v) for v in FAM[m])
    if b < 0: return f"w{a//32}.b{a%32}"
    if c < 0: return f"w{a//32}.b{a%32}^b{b%32}"
    return f"row{a//128}:a^b^c.b0"

SRC = r'''
typedef unsigned int W; typedef unsigned long long U;
#define NF %d
__constant__ W T_TAB[8] = {0x077cb531u,0xfb98b520u,0xa360ae4fu,0x65a9f710u,
                           0x98f95da0u,0x72df5310u,0xef89aca0u,0x05193adfu};
__constant__ int ORDER[16] = {7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9};
__constant__ int FAM[NF*3];
__device__ __forceinline__ W ror32(W v, unsigned i){ i &= 31u; return (v>>i)|(v<<((0u-i)&31u)); }
__device__ __forceinline__ W rev32(W v){ return __byte_perm(v,0,0x0123); }
__device__ __forceinline__ U mix64(U z){ z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL; z=(z^(z>>27))*0x94D049BB133111EBULL; return z^(z>>31); }
__device__ void perm_fwd(W s[16], int rounds){
  for(int r=rounds-1;r>=0;r--){
    #pragma unroll
    for(int j=0;j<4;j++){
      W rc=(W)(65+4*r+j), k=T_TAB[r&7]+0x9E3779B9u*rc;
      W a=s[4*j],b=s[4*j+1],c=s[4*j+2],d=s[4*j+3];
      a+=ror32(k+d+c,((d+c+rc)*0x9E3779B9u)>>27);
      b+=ror32(k+a+d,((a^rc)*0x9E3779B9u)>>27);
      c+=rev32(b)+a;
      d^=ror32(k+c+a,((c^rc)*0x9E3779B9u)>>27);
      s[4*j]=a;s[4*j+1]=b;s[4*j+2]=c;s[4*j+3]=d;}
    W t[16];
    #pragma unroll
    for(int i=0;i<16;i++) t[i]=s[ORDER[i]];
    #pragma unroll
    for(int i=0;i<16;i++) s[i]=t[i];
  }
}
__device__ __forceinline__ W bit(const W s[16], int i){ return (s[i>>5]>>(i&31))&1u; }
__device__ __forceinline__ W mval(const W s[16], int m){
  int a=FAM[3*m], b=FAM[3*m+1], c=FAM[3*m+2];
  W v=bit(s,a); if(b>=0) v^=bit(s,b); if(c>=0) v^=bit(s,c); return v; }
__device__ __forceinline__ void rnd(U key, U i, W x[16]){
  for(int k=0;k<8;k++){ U v=mix64(key+(i*8ULL+(U)k+1ULL)*0x9E3779B97F4A7C15ULL); x[2*k]=(W)v; x[2*k+1]=(W)(v>>32); } }
extern "C" __global__ void glin(U key, U base, int R, int n, float *A, float *B){
  int t=blockIdx.x*blockDim.x+threadIdx.x; if(t>=n) return;
  W x[16], y[16]; rnd(key, base+(U)t, x);
  for(int k=0;k<16;k++) y[k]=x[k];
  perm_fwd(y,R);
  float *a=A+(size_t)t*NF, *b=B+(size_t)t*NF;
  for(int m=0;m<NF;m++){ a[m]=mval(x,m)?-1.f:1.f; b[m]=mval(y,m)?-1.f:1.f; }
}
extern "C" __global__ void gdl(U key, U base, int R, int n, int dw, int db, float *B){
  int t=blockIdx.x*blockDim.x+threadIdx.x; if(t>=n) return;
  W x[16], y[16], z[16]; rnd(key, base+(U)t, x);
  for(int k=0;k<16;k++){ y[k]=x[k]; z[k]=x[k]; }
  z[dw]^=(1u<<db);
  perm_fwd(y,R); perm_fwd(z,R);
  for(int k=0;k<16;k++) y[k]^=z[k];
  float *b=B+(size_t)t*NF;
  for(int m=0;m<NF;m++) b[m]=mval(y,m)?-1.f:1.f;
}
extern "C" __global__ void clin(U key, U base, int R, int n, const int *uv, unsigned long long *acc){
  int t=blockIdx.x*blockDim.x+threadIdx.x; unsigned ag[5]={0,0,0,0,0};
  if(t<n){ W x[16], y[16]; rnd(key, base+(U)t, x);
    for(int k=0;k<16;k++) y[k]=x[k];
    perm_fwd(y,R);
    for(int c=0;c<5;c++) ag[c]=1u^mval(x,uv[2*c])^mval(y,uv[2*c+1]); }
  for(int c=0;c<5;c++){ unsigned s=ag[c];
    for(int o=16;o>0;o>>=1) s+=__shfl_down_sync(0xffffffffu,s,o);
    if((threadIdx.x&31)==0) atomicAdd(&acc[c],(unsigned long long)s); }
}
extern "C" __global__ void refv(int R, W *out){
  W s[16]; for(int i=0;i<16;i++) s[i]=(W)(4*i)|((W)(4*i+1)<<8)|((W)(4*i+2)<<16)|((W)(4*i+3)<<24);
  perm_fwd(s,R); for(int i=0;i<16;i++) out[i]=s[i];
}
''' % NF
mod = cp.RawModule(code=SRC)
fam_ptr = mod.get_global('FAM'); fam_ptr.copy_from_host(FAM.ctypes.data, FAM.nbytes)
glin, gdl, clin, refv = (mod.get_function(n) for n in ('glin', 'gdl', 'clin', 'refv'))
BATCH = 1 << 18

def mix64(z):
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
    return z ^ (z >> 31)

def key_for(seed, *tags):
    k = seed
    for t in tags: k = mix64(k ^ mix64(t + G))
    return k

REF = {4: [0x8450388b, 0x067f1978, 0x6eaeaf80, 0xc8881414], 5: [0xeeae10c3, 0x3cf3856e, 0x0531a09e, 0xd13fd789],
       8: [0xca6c8a62, 0xe38e4855, 0x3e497767, 0xb4494290]}

def selftest():
    ok = True
    for R, w in REF.items():
        o = cp.zeros(16, dtype=cp.uint32); refv((1,), (1,), (np.int32(R), o))
        m = [int(v) for v in o.get()[:4]] == w; ok &= m
        print(f"GPU perm_fwd(bytes(range(64)), {R}) vs REF{R}: {'PASS' if m else 'FAIL'}")
    # mask evaluation vs numpy on 1,024 random states (R = 0: B = mask values of x)
    n = 1024; A = cp.empty((n, NF), cp.float32); B = cp.empty((n, NF), cp.float32)
    key = key_for(SEED_LIN, 99)
    glin(((n + 255) // 256,), (256,), (np.uint64(key), np.uint64(0), np.int32(0), np.int32(n), A, B))
    xs = []
    for i in range(n):
        ws = []
        for k in range(8):
            v = mix64((key + (i * 8 + k + 1) * G) & M64); ws += [v & 0xffffffff, v >> 32]
        xs.append(ws)
    bits = np.array([[(ws[j >> 5] >> (j & 31)) & 1 for j in range(512)] for ws in xs], dtype=np.int64)
    exp = np.zeros((n, NF), np.int64)
    for m, (a, b, c) in enumerate(FAM):
        e = bits[:, a].copy()
        if b >= 0: e ^= bits[:, b]
        if c >= 0: e ^= bits[:, c]
        exp[:, m] = e
    m = bool(np.all((1 - 2 * exp) == A.get()) and np.all(A.get() == B.get())); ok &= m
    print(f"mask values (1,012 masks, 1,024 states) vs numpy: {'PASS' if m else 'FAIL'}")
    print(f"family: {NF} masks; THR_LIN {THR_LIN:.3f} ({NF*NF} cells); THR_DL {THR_DL:.3f} ({len(DIFFS)*NF} cells)")
    return ok

def lin_scan(R, N, key):
    A = cp.empty((BATCH, NF), cp.float32); B = cp.empty((BATCH, NF), cp.float32)
    C = cp.zeros((NF, NF), cp.float64)
    for base in range(0, N, BATCH):
        n = min(BATCH, N - base)
        glin(((n + 255) // 256,), (256,), (np.uint64(key), np.uint64(base), np.int32(R), np.int32(n), A, B))
        C += (A[:n].T @ B[:n]).astype(cp.float64)
    return (C / math.sqrt(N)).get()

def lin_conf(R, N, key, cells):
    uv = cp.asarray(np.array([x for c in cells for x in divmod(int(c), NF)], dtype=np.int32))
    acc = cp.zeros(5, cp.uint64); step = 1 << 26
    for base in range(0, N, step):
        n = min(step, N - base)
        clin(((n + 255) // 256,), (256,), (np.uint64(key), np.uint64(base), np.int32(R), np.int32(n), uv, acc))
    return [(2.0 * int(a) - N) / math.sqrt(N) for a in acc.get()]

def dl_one(R, N, key, d):
    B = cp.empty((BATCH, NF), cp.float32); s = cp.zeros(NF, cp.float64)
    for base in range(0, N, BATCH):
        n = min(BATCH, N - base)
        gdl(((n + 255) // 256,), (256,), (np.uint64(key), np.uint64(base), np.int32(R), np.int32(n),
                                          np.int32(d[0]), np.int32(d[1]), B))
        s += B[:n].sum(axis=0, dtype=cp.float64)
    return (s / math.sqrt(N)).get()

def main():
    if sys.argv[1] == 'selftest': sys.exit(0 if selftest() else 1)
    mode, R, lg = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]); N = 1 << lg
    if not selftest(): print('selftest FAIL'); sys.exit(1)
    t0 = time.time()
    if mode == 'lin':
        Z = lin_scan(R, N, key_for(SEED_LIN, R)); az = np.abs(Z)
        fl = int((az > THR_LIN).sum()); top = np.argsort(az, axis=None)[::-1][:5]
        print(f"LIN R={R} N=2^{lg}: flagged {fl}/{NF*NF}, max|z| {az.max():.3f}, mean z^2 {float((Z*Z).mean()):.4f}, "
              f"{'FLAGGED' if fl else 'clear'}, {time.time()-t0:.0f} s", flush=True)
        if fl and R <= 1:
            print(f"  flagged by family (in->out): " + ", ".join(
                f"{a}->{b}: {int((az[sa][:, sb] > THR_LIN).sum())}" for a, sa in (('1', slice(0, 512)), ('2', slice(512, 1008)), ('row', slice(1008, NF)))
                for b, sb in (('1', slice(0, 512)), ('2', slice(512, 1008)), ('row', slice(1008, NF)))), flush=True)
        z2 = lin_conf(R, N, key_for(SEED_LIN2, R), top)
        for c, f in zip(top, z2):
            u, v = divmod(int(c), NF)
            print(f"   {name(u)} -> {name(v)}: z {Z.flat[c]:+.3f} corr {Z.flat[c]/math.sqrt(N):+.3e}; fresh z {f:+.3f}", flush=True)
    else:
        Z = np.stack([dl_one(R, N, key_for(SEED_DL, R, 64 * w + b), (w, b)) for w, b in DIFFS]); az = np.abs(Z)
        fl = int((az > THR_DL).sum()); top = np.argsort(az, axis=None)[::-1][:5]
        print(f"DL R={R} N=2^{lg}: flagged {fl}/{Z.size}, max|z| {az.max():.3f}, mean z^2 {float((Z*Z).mean()):.4f}, "
              f"{'FLAGGED' if fl else 'clear'}, {time.time()-t0:.0f} s", flush=True)
        if fl:
            print("  flagged per output family: single " + str(int((az[:, :512] > THR_DL).sum())) +
                  ", pair " + str(int((az[:, 512:1008] > THR_DL).sum())) + ", row " + str(int((az[:, 1008:] > THR_DL).sum())), flush=True)
        for c in top:
            di, v = divmod(int(c), NF); w, b = DIFFS[di]
            f = dl_one(R, N, key_for(SEED_DL2, R, 64 * w + b), (w, b))[v]
            print(f"   dw{w}.b{b} -> {name(v)}: z {Z.flat[c]:+.3f} corr {Z.flat[c]/math.sqrt(N):+.3e}; fresh z {f:+.3f}", flush=True)
    print(f"   done {time.time()-t0:.0f} s", flush=True)

if __name__ == '__main__':
    main()
