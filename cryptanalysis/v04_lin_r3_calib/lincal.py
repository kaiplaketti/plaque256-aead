"""cryptanalysis/v04_lin_r3_calib/lincal.py - GPU measurement of one linear mask
pair (alpha, beta) on the real V04_Y2 permutation (PREREG.md).

corr = E[(-1)^(alpha.x ^ beta.P_R(x))], x uniform: sample i of a run with key K
is the state w[2k] || w[2k+1] = mix64(K + (8i + k) * GOLDEN), k = 0..7 (as in
../v04_lintrail/lincheck.c, with K given directly). agree = #{i : parity 0},
corr = (2 agree - N) / N, z = corr * sqrt(N).

  python lincal.py selftest      S1-S4 of PREREG.md, exit 1 on any FAIL
  python lincal.py speed SECONDS R = 3 throughput (samples/s)
  python lincal.py run LOG2N     selftest, then seed_A and seed_B, N/2 each
"""
import math, os, subprocess, sys, time
import numpy as np, cupy as cp

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'ref'))
import plaque256_ref as ref  # noqa: E402

G = 0x9E3779B97F4A7C15
M64 = (1 << 64) - 1
SEED_A, SEED_B = 0x7630346300000001, 0x7630346300000002
SEED_S = 0x7630346300000003      # self-tests S1 (refvec.c), S2, S3
SEED_NULL = 0x7630346300000004   # S4: random mask pair and its samples
MODEL_W = 20

def hexw(s): return [int(v, 16) for v in s.split()]
# CRYPTANALYSIS.md 9.11, cryptanalysis/v04_lintrail/logs/search_R3.txt / search_R2.txt
R3_IN = hexw("00000000 00000000 00000000 00000000 00000001 00000000 00000001 00000001 "
             "00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000")
R3_OUT = hexw("00000000 00000000 00000001 00000001 01000000 00000001 00000001 00000000 "
              "00000001 00000001 00000000 01000000 00000000 00000001 00000000 00000000")
R2_IN = hexw("00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 "
             "00000001 00000000 00000001 00000001 00000000 00000000 00000000 00000000")
R2_OUT = hexw("00000000 00000001 00000000 00000000 00000000 00000000 00000000 01000000 "
              "00000000 00000000 00000001 00000000 00000000 00000000 00000000 00000000")

SRC = r'''
typedef unsigned int W; typedef unsigned long long U;
__constant__ W T_TAB[8] = {0x077cb531u,0xfb98b520u,0xa360ae4fu,0x65a9f710u,
                           0x98f95da0u,0x72df5310u,0xef89aca0u,0x05193adfu};
__constant__ int ORDER[16] = {7,2,8,13,11,14,4,1,15,10,0,5,3,6,12,9};
__device__ __forceinline__ W ror32(W v, unsigned i){ i &= 31u; return (v>>i)|(v<<((0u-i)&31u)); }
__device__ __forceinline__ W rev32(W v){ return __byte_perm(v,0,0x0123); }
__device__ __forceinline__ U mix64(U z){ z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL; z=(z^(z>>27))*0x94D049BB133111EBULL; return z^(z>>31); }
__device__ __forceinline__ void perm_fwd(W s[16], int rounds){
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
__device__ __forceinline__ void sample(U key, U i, W x[16]){
  #pragma unroll
  for(int k=0;k<8;k++){ U v=mix64(key+(8ULL*i+(U)k)*0x9E3779B97F4A7C15ULL); x[2*k]=(W)v; x[2*k+1]=(W)(v>>32); } }
/* count agreements of samples base .. base+n-1; each thread does `per` samples */
extern "C" __global__ void corr(U key, U base, U n, int per, int R, const W *am, const W *bm, U *acc){
  U t0 = (U)(blockIdx.x*blockDim.x+threadIdx.x) * (U)per;
  W al[16], be[16];
  for(int k=0;k<16;k++){ al[k]=am[k]; be[k]=bm[k]; }
  unsigned ag = 0;
  for(int j=0;j<per;j++){
    U i = t0 + (U)j; if(i >= n) break;
    W x[16]; sample(key, base+i, x);
    W p = 0;
    #pragma unroll
    for(int k=0;k<16;k++) p ^= x[k] & al[k];
    perm_fwd(x, R);
    #pragma unroll
    for(int k=0;k<16;k++) p ^= x[k] & be[k];
    ag += 1u ^ (__popc(p) & 1u);
  }
  for(int o=16;o>0;o>>=1) ag += __shfl_down_sync(0xffffffffu, ag, o);
  if((threadIdx.x&31)==0) atomicAdd(acc, (U)ag);
}
/* S1: perm_fwd of given states */
extern "C" __global__ void permv(int R, int n, const W *in, W *out){
  int t=blockIdx.x*blockDim.x+threadIdx.x; if(t>=n) return;
  W s[16]; for(int k=0;k<16;k++) s[k]=in[16*t+k];
  perm_fwd(s,R); for(int k=0;k<16;k++) out[16*t+k]=s[k];
}
/* S2: sample states */
extern "C" __global__ void sampv(U key, int n, W *out){
  int t=blockIdx.x*blockDim.x+threadIdx.x; if(t>=n) return;
  W s[16]; sample(key, (U)t, s); for(int k=0;k<16;k++) out[16*t+k]=s[k];
}
'''
mod = cp.RawModule(code=SRC)
k_corr, k_perm, k_samp = (mod.get_function(n) for n in ('corr', 'permv', 'sampv'))
TPB, PER = 256, 256
CHUNK = 1 << 32

def mix64(z):
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
    return z ^ (z >> 31)

def py_sample(key, i):
    w = []
    for k in range(8):
        v = mix64((key + (8 * i + k) * G) & M64); w += [v & 0xffffffff, v >> 32]
    return w

def py_perm(w, R):
    return [int(v) for v in np.frombuffer(ref.permute(np.array(w, dtype='<u4').tobytes(), R), dtype='<u4')]

def par(w, m): return bin(sum((a & b) << (32 * k) for k, (a, b) in enumerate(zip(w, m)))).count('1') & 1

def count(key, N, R, a, b, report=None):
    am = cp.asarray(np.array(a, dtype=np.uint32)); bm = cp.asarray(np.array(b, dtype=np.uint32))
    acc = cp.zeros(1, cp.uint64)
    for base in range(0, N, CHUNK):
        n = min(CHUNK, N - base); th = (n + PER - 1) // PER
        k_corr(((th + TPB - 1) // TPB,), (TPB,), (np.uint64(key), np.uint64(base), np.uint64(n), np.int32(PER),
                                                  np.int32(R), am, bm, acc))
        if report: cp.cuda.Device().synchronize(); report(base + n)
    return int(acc.get()[0])

def stats(agree, N):
    c = (2.0 * agree - N) / N
    return c, c * math.sqrt(N)

def selftest():
    ok = True
    # S1: GPU perm_fwd vs C99 (refvec.c) and Python reference, R = 1, 2, 3, 4, 5, 8, 64 states each
    exe = os.path.join(HERE, 'refvec')
    subprocess.run(['gcc', '-O2', '-std=c99', '-o', exe, os.path.join(HERE, 'refvec.c')], check=True,
                   stderr=subprocess.DEVNULL)
    lines = subprocess.run([exe], capture_output=True, text=True, check=True).stdout.split('\n')
    cref = {}
    for ln in lines:
        if ln:
            f = ln.split(); cref[(int(f[0]), int(f[1]))] = [int(v, 16) for v in f[2:]]
    st = [[int.from_bytes(bytes(range(4 * i, 4 * i + 4)), 'little') for i in range(16)]]
    st += [py_sample(SEED_S, t) for t in range(1, 64)]
    for R in (1, 2, 3, 4, 5, 8):
        gin = cp.asarray(np.array(st, dtype=np.uint32).ravel()); gout = cp.empty_like(gin)
        k_perm((1,), (64,), (np.int32(R), np.int32(64), gin, gout))
        g = gout.get().reshape(64, 16).tolist()
        mc = sum(g[t] != cref[(R, t)] for t in range(64))
        mp = sum(g[t] != py_perm(st[t], R) for t in range(64))
        m = mc == 0 and mp == 0; ok &= m
        print(f"S1 R={R}: GPU perm_fwd vs C99 refvec.c mismatches {mc}/64, vs ref/plaque256_ref.py {mp}/64: "
              f"{'PASS' if m else 'FAIL'}", flush=True)
    # S2: GPU sampler and agreement count vs Python, R = 3 masks, 4,096 samples
    n = 4096; o = cp.empty(16 * n, cp.uint32)
    k_samp(((n + 255) // 256,), (256,), (np.uint64(SEED_S), np.int32(n), o))
    gs = o.get().reshape(n, 16).tolist()
    ms = sum(gs[i] != py_sample(SEED_S, i) for i in range(n))
    pa = sum(1 - (par(py_sample(SEED_S, i), R3_IN) ^ par(py_perm(py_sample(SEED_S, i), 3), R3_OUT)) for i in range(n))
    ga = count(SEED_S, n, 3, R3_IN, R3_OUT)
    m = ms == 0 and pa == ga; ok &= m
    print(f"S2 sampler mismatches {ms}/{n}; R=3 agree count GPU {ga} vs Python {pa}: {'PASS' if m else 'FAIL'}", flush=True)
    # S3: positive control, R = 2 trail (weight 5), N = 2^30
    N = 1 << 30; t0 = time.time(); a = count(SEED_S ^ 2, N, 2, R2_IN, R2_OUT); c, z = stats(a, N)
    m = c < 0 and abs(math.log2(abs(c)) + 5) <= 0.05; ok &= m
    print(f"S3 R=2 trail N=2^30: agree {a} corr {c:+.6e} log2|corr| {math.log2(abs(c)):.4f} z {z:+.2f} "
          f"({time.time()-t0:.1f} s): {'PASS' if m else 'FAIL'} (rule: corr < 0, |log2|corr| + 5| <= 0.05)", flush=True)
    # S4: null control, random mask pair, R = 3, N = 2^30
    na = [mix64((SEED_NULL + (k + 1) * G) & M64) & 0xffffffff for k in range(16)]
    nb = [mix64((SEED_NULL + (k + 17) * G) & M64) & 0xffffffff for k in range(16)]
    a = count(SEED_NULL, N, 3, na, nb); c, z = stats(a, N)
    m = abs(z) < 4.0; ok &= m
    print("S4 null mask pair IN " + " ".join(f"{v:08x}" for v in na) + " OUT " + " ".join(f"{v:08x}" for v in nb))
    print(f"S4 R=3 N=2^30: agree {a} corr {c:+.6e} z {z:+.3f}: {'PASS' if m else 'FAIL'} (rule: |z| < 4)", flush=True)
    print(f"SELFTEST {'PASS' if ok else 'FAIL'}", flush=True)
    return ok

def speed(sec):
    n = 1 << 30; tot = 0; t0 = time.time(); key = SEED_S ^ 5
    count(key, n, 3, R3_IN, R3_OUT)   # warm-up, not timed
    t0 = time.time()
    while time.time() - t0 < sec:
        count(key, n, 3, R3_IN, R3_OUT); tot += n
    dt = time.time() - t0; rate = tot / dt
    print(f"SPEED R=3: {tot} samples in {dt:.2f} s = {rate:.4e} samples/s; "
          f"N=2^44 {2**44/rate/3600:.2f} h, N=2^45 {2**45/rate/3600:.2f} h", flush=True)

def run(lg):
    if not selftest(): print('selftest FAIL, locked run not started'); sys.exit(1)
    N = 1 << lg; H = N // 2; res = {}
    print("MASKS IN " + " ".join(f"{v:08x}" for v in R3_IN) + " OUT " + " ".join(f"{v:08x}" for v in R3_OUT))
    for nm, sd in (('A', SEED_A), ('B', SEED_B)):
        t0 = time.time(); last = [t0]
        def rep(done):
            if time.time() - last[0] > 600:
                last[0] = time.time(); print(f"  progress {nm}: {done}/{H} ({time.time()-t0:.0f} s)", flush=True)
        a = count(sd, H, 3, R3_IN, R3_OUT, rep); c, z = stats(a, H); res[nm] = a
        print(f"HALF {nm} seed 0x{sd:016x} N=2^{lg-1}: agree {a} corr {c:+.6e} z {z:+.3f} ({time.time()-t0:.0f} s)", flush=True)
    a = res['A'] + res['B']; c, z = stats(a, N); hw = 1.96 / math.sqrt(N)
    print(f"COMBINED N=2^{lg}: agree {a} corr {c:+.6e} z {z:+.3f} 95% CI [{c-hw:+.6e}, {c+hw:+.6e}] "
          f"model 2^-{MODEL_W} = {2.0**-MODEL_W:.6e}; |corr|/2^-{MODEL_W} = {abs(c)/2.0**-MODEL_W:.3f}", flush=True)

if __name__ == '__main__':
    m = sys.argv[1] if len(sys.argv) > 1 else ''
    if m == 'selftest': sys.exit(0 if selftest() else 1)
    elif m == 'speed': speed(float(sys.argv[2]))
    elif m == 'run': run(int(sys.argv[2]))
    else: print(__doc__); sys.exit(2)
