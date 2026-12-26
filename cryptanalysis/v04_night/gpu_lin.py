"""cryptanalysis/v04_night/gpu_lin.py - single-bit linear scan of V04_Y2 on GPU.

For N uniform x (SplitMix64, counter-based, key from SEED and R) and
y = P_R(x), every pair (input bit u, output bit v), 512 x 512 cells:
    corr(u, v) = (1/N) sum (-1)^(x_u xor y_v),   z = corr * sqrt(N).
Computed as C = A^T B with A, B in {-1,+1} (float32 batches of 2^19 rows,
exact; batch sums accumulated in float64).
Locked rule (PREREG.md): R flagged iff max |z| > THR (two-sided Bonferroni,
262,144 cells, alpha 0.01). The 5 largest |z| cells of each R are re-measured
with a fresh key (SEED2) and the same N (kernel conf); their z values are
reported, with no further rule.
Run: python gpu_lin.py LOG2N R [R ...]      selftest: python gpu_lin.py selftest
"""
import math, sys, time
import numpy as np, cupy as cp
from statistics import NormalDist

SEED = 0x7630346E00000003
SEED2 = 0x7630346E00000004
G = 0x9E3779B97F4A7C15
CELLS = 512 * 512
THR = NormalDist().inv_cdf(1 - 0.01 / CELLS / 2)
BATCH = 1 << 19

SRC = r'''
typedef unsigned int W; typedef unsigned long long U;
__constant__ W T_TAB[8] = {0x077cb531u,0xfb98b520u,0xa360ae4fu,0x65a9f710u,
                           0x98f95da0u,0x72df5310u,0xef89aca0u,0x05193adfu};
__constant__ int ORDER[16] = {7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9};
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
extern "C" __global__ void gen(U key, U base, int R, int n, float *A, float *B){
  int t=blockIdx.x*blockDim.x+threadIdx.x; if(t>=n) return;
  U i=base+(U)t; W x[16];
  for(int k=0;k<8;k++){ U v=mix64(key+(i*8ULL+(U)k+1ULL)*0x9E3779B97F4A7C15ULL); x[2*k]=(W)v; x[2*k+1]=(W)(v>>32); }
  W y[16]; for(int k=0;k<16;k++) y[k]=x[k];
  perm_fwd(y,R);
  float *a=A+(size_t)t*512, *b=B+(size_t)t*512;
  for(int k=0;k<16;k++) for(int q=0;q<32;q++){
    a[32*k+q]=((x[k]>>q)&1u)?-1.f:1.f; b[32*k+q]=((y[k]>>q)&1u)?-1.f:1.f; }
}
extern "C" __global__ void conf(U key, U base, int R, int n, const int *uv, unsigned long long *acc){
  int t=blockIdx.x*blockDim.x+threadIdx.x; unsigned agree[5]={0,0,0,0,0};
  if(t<n){
    U i=base+(U)t; W x[16];
    for(int k=0;k<8;k++){ U v=mix64(key+(i*8ULL+(U)k+1ULL)*0x9E3779B97F4A7C15ULL); x[2*k]=(W)v; x[2*k+1]=(W)(v>>32); }
    W y[16]; for(int k=0;k<16;k++) y[k]=x[k];
    perm_fwd(y,R);
    for(int c=0;c<5;c++){ int u=uv[2*c], v=uv[2*c+1];
      agree[c]=1u^(((x[u>>5]>>(u&31))^(y[v>>5]>>(v&31)))&1u); }
  }
  for(int c=0;c<5;c++){ unsigned s=agree[c];
    for(int o=16;o>0;o>>=1) s+=__shfl_down_sync(0xffffffffu,s,o);
    if((threadIdx.x&31)==0) atomicAdd(&acc[c],(unsigned long long)s); }
}
extern "C" __global__ void refv(int R, W *out){
  W s[16]; for(int i=0;i<16;i++) s[i]=(W)(4*i)|((W)(4*i+1)<<8)|((W)(4*i+2)<<16)|((W)(4*i+3)<<24);
  perm_fwd(s,R); for(int i=0;i<16;i++) out[i]=s[i];
}
'''
mod = cp.RawModule(code=SRC)
gen, refv, conf = mod.get_function('gen'), mod.get_function('refv'), mod.get_function('conf')
M = (1 << 64) - 1

def mix64(z):
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M
    return z ^ (z >> 31)

def key_for(seed, R):
    return mix64(seed ^ mix64((R << 32) + G))

REF = {4: [0x8450388b, 0x067f1978, 0x6eaeaf80, 0xc8881414], 5: [0xeeae10c3, 0x3cf3856e, 0x0531a09e, 0xd13fd789],
       8: [0xca6c8a62, 0xe38e4855, 0x3e497767, 0xb4494290]}

def selftest():
    ok = True
    for R, w in REF.items():
        o = cp.zeros(16, dtype=cp.uint32); refv((1,), (1,), (np.int32(R), o))
        m = [int(v) for v in o.get()[:4]] == w
        print(f"GPU perm_fwd(bytes(range(64)), {R}) first 4 words vs REF{R}: {'PASS' if m else 'FAIL'}"); ok &= m
    return ok

def scan(R, N, key, cols=None):
    A = cp.empty((BATCH, 512), dtype=cp.float32); B = cp.empty((BATCH, 512), dtype=cp.float32)
    C = cp.zeros((512, 512), dtype=cp.float64)
    for base in range(0, N, BATCH):
        n = min(BATCH, N - base)
        gen(((n + 255) // 256,), (256,), (np.uint64(key), np.uint64(base), np.int32(R), np.int32(n), A, B))
        C += (A[:n].T @ B[:n]).astype(cp.float64)
    return (C / math.sqrt(N)).get()

def confirm(R, N, key, cells):
    uv = cp.asarray(np.array([x for c in cells for x in divmod(int(c), 512)], dtype=np.int32))
    acc = cp.zeros(5, dtype=cp.uint64); step = 1 << 26
    for base in range(0, N, step):
        n = min(step, N - base)
        conf(((n + 255) // 256,), (256,), (np.uint64(key), np.uint64(base), np.int32(R), np.int32(n), uv, acc))
    return [(2.0 * int(a) - N) / math.sqrt(N) for a in acc.get()]

def main():
    if sys.argv[1] == 'selftest':
        sys.exit(0 if selftest() else 1)
    lg = int(sys.argv[1]); N = 1 << lg
    if not selftest(): print('selftest FAIL'); sys.exit(1)
    print(f"gpu_lin N=2^{lg} THR={THR:.3f} SEED={SEED:#x} SEED2={SEED2:#x} GPU={cp.cuda.runtime.getDeviceProperties(0)['name'].decode()}")
    for R in map(int, sys.argv[2:]):
        t0 = time.time(); Z = scan(R, N, key_for(SEED, R)); az = np.abs(Z)
        fl = int((az > THR).sum()); top = np.argsort(az, axis=None)[::-1][:5]
        print(f"R={R}: flagged {fl}/{CELLS}, max|z| {az.max():.3f}, mean z^2 {float((Z*Z).mean()):.4f}, "
              f"{'FLAGGED' if fl else 'clear'}, {time.time()-t0:.0f} s", flush=True)
        if R == 0: continue
        z2 = confirm(R, N, key_for(SEED2, R), top)
        for c, f in zip(top, z2):
            u, v = divmod(int(c), 512)
            print(f"   w{u//32}.b{u%32} -> w{v//32}.b{v%32}: z {Z.flat[c]:+.3f} corr {Z.flat[c]/math.sqrt(N):+.3e}; fresh z {f:+.3f}", flush=True)
        print(f"   confirmation done, {time.time()-t0:.0f} s total", flush=True)

if __name__ == '__main__':
    main()
