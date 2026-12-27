"""cryptanalysis/v04_lin_decomp/decomp.py - decomposition of a linear-trail
correlation of V04_Y2 by the trail's rotation events (PREREG.md parts 2, 3).

f(x) = alpha.x ^ beta.P_R(x) (main mask pair = the 9.11 minimum trail).
H = all active rotations of the trail take the trail's amounts (events E0..E{k-1},
E0 = the first-round rotation). Per sample the GPU counts, for the main pair and
for 4 sparse random null pairs, agree = #{f = 0}, and N_H, agree_H, N_Ee, and
N_E0, agree_E0. corr = P(H) E[f|H] + (rest), rest = P(not H) E[f|not H].

Sampler: x[2k] || x[2k+1] = mix64(K + (8i + k) GOLDEN) (as lincal.py).
Forced sampler (part 3): additionally x[d] := t * PHI^-1 - rc - x[c] with
t = x[d] >> 5, which puts (c, d) of the E0 row uniformly on {n1 = 0}.

  python decomp.py selftest
  python decomp.py speed
  python decomp.py run R LOG2N SEED FORCE   (FORCE 0 | 1)
  python decomp.py combine LOG... [forced=LOG]   (sum counters of unforced halves; z_diff)
"""
import math, os, sys, time
import numpy as np, cupy as cp

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'v04_lin_r3_calib'))
import lincal as L   # noqa: E402  (validated sampler, count(), reference permute, 9.11 masks)

M32 = 0xffffffff
PHI = 0x9E3779B9
PHIINV = pow(PHI, -1, 1 << 32)          # 0x144cbc89
SEED_S = 0x7630346400000003              # self-tests
SEED_NULL = 0x7630346400000004           # null mask pairs
NM, NC = 5, 12

# trail events (step s, row j, which 0=n1 1=n2 2=n3, amount), from hull.py / 9.11; E0 first
EVENTS = {2: [(0, 2, 0, 0)],
          3: [(0, 1, 0, 0), (2, 2, 2, 8), (2, 3, 1, 0), (2, 3, 2, 0)]}
MAIN = {2: (L.R2_IN, L.R2_OUT), 3: (L.R3_IN, L.R3_OUT)}

def bits_of(m): return [32 * k + b for k in range(16) for b in range(32) if (m[k] >> b) & 1]

def null_pairs(R):
    """4 random sparse pairs with the main pair's numbers of input / output bits."""
    ni, no = len(bits_of(MAIN[R][0])), len(bits_of(MAIN[R][1]))
    out, c = [], 0
    for q in range(4):
        sides = []
        for nb in (ni, no):
            sel = []
            while len(sel) < nb:
                c += 1; v = L.mix64((SEED_NULL + 1000 * R + c * L.G) & L.M64) % 512
                if v not in sel: sel.append(v)
            m = [0] * 16
            for v in sel: m[v // 32] |= 1 << (v % 32)
            sides.append(m)
        out.append(tuple(sides))
    return out

SRC = r'''
typedef unsigned int W; typedef unsigned long long U;
#define NM 5
#define NC 12
__constant__ W T_TAB[8] = {0x077cb531u,0xfb98b520u,0xa360ae4fu,0x65a9f710u,0x98f95da0u,0x72df5310u,0xef89aca0u,0x05193adfu};
__constant__ W MA[NM*16]; __constant__ W MB[NM*16];
__constant__ int TGT[48]; __constant__ U EVM; __constant__ int EVP[4]; __constant__ int NEV;
__constant__ int FC; __constant__ int FD; __constant__ W FRC;
__device__ __forceinline__ W ror32(W v, unsigned i){ return __funnelshift_r(v,v,i); }
__device__ __forceinline__ W rev32(W v){ return __byte_perm(v,0,0x0123); }
__device__ __forceinline__ U mix64(U z){ z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL; z=(z^(z>>27))*0x94D049BB133111EBULL; return z^(z>>31); }
template<int R> __device__ __forceinline__ void permi(W s[16], U &hit){
  #pragma unroll
  for(int st=0; st<R; st++){ const int r=R-1-st;
    #pragma unroll
    for(int j=0;j<4;j++){
      const W rc=(W)(65+4*r+j); const W k=T_TAB[r&7]+0x9E3779B9u*rc;
      W a=s[4*j],b=s[4*j+1],c=s[4*j+2],d=s[4*j+3];
      const W n1=((d+c+rc)*0x9E3779B9u)>>27; a+=ror32(k+d+c,n1);
      const W n2=((a^rc)*0x9E3779B9u)>>27;   b+=ror32(k+a+d,n2);
      c+=rev32(b)+a;
      const W n3=((c^rc)*0x9E3779B9u)>>27;   d^=ror32(k+c+a,n3);
      const int p=st*12+j*3;
      hit |= ((U)(TGT[p]==(int)n1)<<p) | ((U)(TGT[p+1]==(int)n2)<<(p+1)) | ((U)(TGT[p+2]==(int)n3)<<(p+2));
      s[4*j]=a; s[4*j+1]=b; s[4*j+2]=c; s[4*j+3]=d; }
    W t[16]; t[0]=s[7];t[1]=s[2];t[2]=s[8];t[3]=s[13];t[4]=s[11];t[5]=s[14];t[6]=s[4];t[7]=s[1];
    t[8]=s[15];t[9]=s[10];t[10]=s[0];t[11]=s[5];t[12]=s[3];t[13]=s[6];t[14]=s[12];t[15]=s[9];
    #pragma unroll
    for(int i=0;i<16;i++) s[i]=t[i];
  }
}
__device__ __forceinline__ void sample(U key, U i, W x[16]){
  #pragma unroll
  for(int k=0;k<8;k++){ U v=mix64(key+(8ULL*i+(U)k)*0x9E3779B97F4A7C15ULL); x[2*k]=(W)v; x[2*k+1]=(W)(v>>32); } }
__device__ __forceinline__ void force(W x[16]){ W t=x[FD]>>5; x[FD]=t*%(PHIINV)du - FRC - x[FC]; }
template<int R, int FORCE> __device__ void body(U key, U base, U n, int per, U *acc){
  U t0=(U)(blockIdx.x*blockDim.x+threadIdx.x)*(U)per;
  unsigned c[NC];
  #pragma unroll
  for(int q=0;q<NC;q++) c[q]=0;
  for(int j=0;j<per;j++){
    U i=t0+(U)j; if(i>=n) break;
    W x[16]; sample(key, base+i, x);
    if(FORCE) force(x);
    W p[NM];
    #pragma unroll
    for(int m=0;m<NM;m++){ p[m]=0;
      #pragma unroll
      for(int k=0;k<16;k++) p[m]^=x[k]&MA[m*16+k]; }
    U hit=0; permi<R>(x, hit);
    #pragma unroll
    for(int m=0;m<NM;m++){
      #pragma unroll
      for(int k=0;k<16;k++) p[m]^=x[k]&MB[m*16+k];
      c[m]+=1u^(__popc(p[m])&1u); }
    const unsigned g0=1u^(__popc(p[0])&1u);
    const unsigned H=((hit&EVM)==EVM);
    c[5]+=H; c[6]+=H&g0;
    #pragma unroll
    for(int e=0;e<4;e++) if(e<NEV) c[7+e]+=(unsigned)((hit>>EVP[e])&1ULL);
    c[11]+=(unsigned)((hit>>EVP[0])&1ULL)&g0;
  }
  #pragma unroll
  for(int q=0;q<NC;q++){ unsigned v=c[q];
    for(int o=16;o>0;o>>=1) v+=__shfl_down_sync(0xffffffffu,v,o);
    if((threadIdx.x&31)==0 && v) atomicAdd(&acc[q],(U)v); }
}
extern "C" __global__ void d2f0(U key,U base,U n,int per,U *acc){ body<2,0>(key,base,n,per,acc); }
extern "C" __global__ void d2f1(U key,U base,U n,int per,U *acc){ body<2,1>(key,base,n,per,acc); }
extern "C" __global__ void d3f0(U key,U base,U n,int per,U *acc){ body<3,0>(key,base,n,per,acc); }
extern "C" __global__ void d3f1(U key,U base,U n,int per,U *acc){ body<3,1>(key,base,n,per,acc); }
/* self-test: states and hit masks */
template<int R> __device__ void pv(int n, const W *in, W *out, U *hits){
  int t=blockIdx.x*blockDim.x+threadIdx.x; if(t>=n) return;
  W s[16]; for(int k=0;k<16;k++) s[k]=in[16*t+k]; U h=0; permi<R>(s,h);
  for(int k=0;k<16;k++) out[16*t+k]=s[k]; hits[t]=h; }
extern "C" __global__ void pv1(int n,const W *in,W *out,U *h){ pv<1>(n,in,out,h); }
extern "C" __global__ void pv2(int n,const W *in,W *out,U *h){ pv<2>(n,in,out,h); }
extern "C" __global__ void pv3(int n,const W *in,W *out,U *h){ pv<3>(n,in,out,h); }
/* self-test S3b: for a fixed c, count d in [0, 2^32) with n1 = 0; check all t images */
extern "C" __global__ void exh(W c, W rc, U *acc){
  U id=(U)(blockIdx.x*blockDim.x+threadIdx.x); unsigned a=0, b=0;
  for(U d=id; d<(1ULL<<32); d+=(U)gridDim.x*blockDim.x){
    W dd=(W)d; a += ((((dd+c+rc)*0x9E3779B9u)>>27)==0u);
    if(d<(1ULL<<27)){ W img=(W)d*%(PHIINV)du - rc - c; b += ((((img+c+rc)*0x9E3779B9u)>>27)==0u); } }
  for(int o=16;o>0;o>>=1){ a+=__shfl_down_sync(0xffffffffu,a,o); b+=__shfl_down_sync(0xffffffffu,b,o); }
  if((threadIdx.x&31)==0){ atomicAdd(&acc[0],(U)a); atomicAdd(&acc[1],(U)b); } }
/* self-test S3c: bit counts of (x[FC], x[FD]) for forced samples (mode 1) or for
   uniform samples with n1 = 0 (mode 0, rejection) */
extern "C" __global__ void bitc(U key, U n, int mode, U *acc){
  U i=(U)(blockIdx.x*blockDim.x+threadIdx.x); if(i>=n) return;
  W x[16]; sample(key,i,x); if(mode) force(x);
  if(((x[FD]+x[FC]+FRC)*0x9E3779B9u)>>27) return;
  atomicAdd(&acc[64],1ULL);
  for(int b=0;b<32;b++){ if((x[FC]>>b)&1u) atomicAdd(&acc[b],1ULL); if((x[FD]>>b)&1u) atomicAdd(&acc[32+b],1ULL); } }
''' % {'PHIINV': PHIINV}
mod = cp.RawModule(code=SRC, options=('--std=c++14',))
KER = {(R, F): mod.get_function(f'd{R}f{F}') for R in (2, 3) for F in (0, 1)}
PV = {R: mod.get_function(f'pv{R}') for R in (1, 2, 3)}
k_exh, k_bitc = mod.get_function('exh'), mod.get_function('bitc')
TPB, PER, CHUNK = 256, 256, 1 << 32

def setconst(name, arr, dtype):
    a = np.ascontiguousarray(np.array(arr, dtype=dtype)); p = mod.get_global(name)
    p.copy_from_host(a.ctypes.data, a.nbytes)

def configure(R):
    pairs = [MAIN[R]] + null_pairs(R)
    setconst('MA', [w for a, _ in pairs for w in a], np.uint32)
    setconst('MB', [w for _, b in pairs for w in b], np.uint32)
    tgt = [-1] * 48; evp = [0] * 4; evm = 0
    for e, (s, j, t, amt) in enumerate(EVENTS[R]):
        p = s * 12 + j * 3 + t; tgt[p] = amt; evp[e] = p; evm |= 1 << p
    setconst('TGT', tgt, np.int32); setconst('EVP', evp, np.int32)
    setconst('EVM', [evm], np.uint64); setconst('NEV', [len(EVENTS[R])], np.int32)
    s0, j0, t0, _ = EVENTS[R][0]; assert s0 == 0 and t0 == 0
    rc = 65 + 4 * (R - 1) + j0
    setconst('FC', [4 * j0 + 2], np.int32); setconst('FD', [4 * j0 + 3], np.int32); setconst('FRC', [rc], np.uint32)
    return pairs, tgt, rc

def counts(R, F, key, N, report=None):
    acc = cp.zeros(NC, cp.uint64); f = KER[(R, F)]
    for base in range(0, N, CHUNK):
        n = min(CHUNK, N - base); th = (n + PER - 1) // PER
        f(((th + TPB - 1) // TPB,), (TPB,), (np.uint64(key), np.uint64(base), np.uint64(n), np.int32(PER), acc))
        if report: cp.cuda.Device().synchronize(); report(base + n)
    return [int(v) for v in acc.get()]

def py_perm_hits(w, R, tgt):
    s = list(w); hit = 0
    for st in range(R):
        r = R - 1 - st; rows = []
        for j in range(4):
            a, b, c, d = s[4 * j:4 * j + 4]
            rc = 65 + 4 * r + j; k = (ref.T[r & 7] + PHI * rc) & M32
            n1 = (((d + c + rc) * PHI) & M32) >> 27; a = (a + ref.ror32((k + d + c) & M32, n1)) & M32
            n2 = (((a ^ rc) * PHI) & M32) >> 27;     b = (b + ref.ror32((k + a + d) & M32, n2)) & M32
            c = (c + ref.rev32(b) + a) & M32
            n3 = (((c ^ rc) * PHI) & M32) >> 27;     d ^= ref.ror32((k + c + a) & M32, n3)
            p = st * 12 + j * 3
            for q, nn in enumerate((n1, n2, n3)):
                if tgt[p + q] == nn: hit |= 1 << (p + q)
            rows += [a, b, c, d]
        s = [rows[ref.ORDER[i]] for i in range(16)]
    return s, hit

ref = L.ref

def selftest():
    ok = True
    for R in (2, 3):
        pairs, tgt, rc = configure(R)
        # S1: states vs ref.permute and validated lincal GPU perm; hit masks vs Python, R' = 1..3 with R's events
        st = [[int.from_bytes(bytes(range(4 * i, 4 * i + 4)), 'little') for i in range(16)]]
        st += [L.py_sample(SEED_S ^ R, t) for t in range(1, 256)]
        for Rp in (1, 2, 3):
            gin = cp.asarray(np.array(st, np.uint32).ravel()); gout = cp.empty_like(gin); gh = cp.empty(256, cp.uint64)
            PV[Rp]((1,), (256,), (np.int32(256), gin, gout, gh))
            lo = cp.empty_like(gin); L.k_perm((1,), (256,), (np.int32(Rp), np.int32(256), gin, lo))
            g, h, lv = gout.get().reshape(256, 16).tolist(), gh.get().tolist(), lo.get().reshape(256, 16).tolist()
            ms = mh = ml = 0
            for t in range(256):
                ps, ph = py_perm_hits(st[t], Rp, tgt)
                ms += g[t] != L.py_perm(st[t], Rp); mh += h[t] != ph; ml += g[t] != lv[t]
                ms += ps != L.py_perm(st[t], Rp)
            m = ms == 0 and mh == 0 and ml == 0; ok &= m
            print(f"S1 events of R={R}, perm R'={Rp}: state mismatches vs ref {ms}, vs lincal GPU {ml}, "
                  f"hit-mask mismatches vs Python {mh} (256 states): {'PASS' if m else 'FAIL'}", flush=True)
        # S2: main-pair agreement count identical to the validated lincal.count
        for key, n in ((SEED_S ^ (16 + R), (1 << 28) + 77), (L.SEED_S ^ 2, 1 << 30)):
            a = counts(R, 0, key, n)[0]; b = L.count(key, n, R, *MAIN[R])
            m = a == b; ok &= m
            print(f"S2 R={R} key 0x{key:016x} N={n}: decomp agree {a}, lincal agree {b}: {'PASS' if m else 'FAIL'}", flush=True)
        # S3a: every forced sample hits E0
        n = 1 << 24; c = counts(R, 1, SEED_S ^ (32 + R), n)
        m = c[7] == n; ok &= m
        print(f"S3a R={R} forced N=2^24: E0 hits {c[7]}/{n}: {'PASS' if m else 'FAIL'}", flush=True)
        # S3b: exhaustive, 4 values of c: |{d : n1 = 0}| = 2^27, and all 2^27 images t -> d satisfy n1 = 0
        for q in range(4):
            cv = L.mix64((SEED_S + 77 * R + q) & L.M64) & M32
            acc = cp.zeros(2, cp.uint64); k_exh((4096,), (256,), (np.uint32(cv), np.uint32(rc), acc))
            a, b = (int(v) for v in acc.get())
            m = a == 1 << 27 and b == 1 << 27; ok &= m
            print(f"S3b R={R} c=0x{cv:08x} rc={rc}: #d with n1=0 = {a}, images with n1=0 = {b} (2^27 = {1<<27}): "
                  f"{'PASS' if m else 'FAIL'}", flush=True)
        # S3c: bit frequencies of (c, d): forced (2^24) vs rejection from uniform (2^29 -> ~2^24 accepted)
        res = []
        for mode, nn, key in ((1, 1 << 24, SEED_S ^ (48 + R)), (0, 1 << 29, SEED_S ^ (64 + R))):
            acc = cp.zeros(65, cp.uint64); k_bitc(((nn + 255) // 256,), (256,), (np.uint64(key), np.uint64(nn), np.int32(mode), acc))
            res.append([int(v) for v in acc.get()])
        (f, nf), (r, nr) = (res[0][:64], res[0][64]), (res[1][:64], res[1][64])
        zs = []
        for b in range(64):
            p1, p2 = f[b] / nf, r[b] / nr; p = (f[b] + r[b]) / (nf + nr)
            zs.append((p1 - p2) / math.sqrt(p * (1 - p) * (1 / nf + 1 / nr)))
        mz = max(abs(z) for z in zs); m = nf == 1 << 24 and mz < 5.0; ok &= m
        print(f"S3c R={R}: forced {nf} samples, rejection {nr} accepted; max |z| of 64 bit-frequency differences "
              f"{mz:.3f}: {'PASS' if m else 'FAIL'} (rule: all forced accepted, max |z| < 5)", flush=True)
        for q, (a, b) in enumerate(pairs[1:]):
            print(f"null pair {q} R={R}: IN " + " ".join(f"{v:08x}" for v in a) + " OUT " + " ".join(f"{v:08x}" for v in b))
    print(f"SELFTEST {'PASS' if ok else 'FAIL'}", flush=True)
    return ok

def speed():
    for R in (2, 3):
        configure(R)
        for F in (0, 1):
            counts(R, F, 1, 1 << 26); cp.cuda.Device().synchronize(); t = time.time(); n = 1 << 34
            counts(R, F, 1, n); cp.cuda.Device().synchronize(); dt = time.time() - t
            print(f"SPEED R={R} FORCE={F}: {n / dt:.4e} samples/s", flush=True)

def report(R, F, lg, seed, c):
    N = 1 << lg; k = len(EVENTS[R]); sq = math.sqrt(N)
    corr = (2 * c[0] - N) / N
    print(f"RESULT R={R} FORCE={F} N=2^{lg} seed 0x{seed:016x}: counters {c}")
    print(f"  main pair: agree {c[0]} corr {corr:+.6e} z {corr * sq:+.3f}")
    for m in range(1, NM):
        cm = (2 * c[m] - N) / N; print(f"  null pair {m - 1}: agree {c[m]} corr {cm:+.6e} z {cm * sq:+.3f}")
    NH, aH = c[5], c[6]
    pexp = (1 / 32) ** (k - 1 if F else k)
    pH = NH / N
    zs = f"z {(NH - N * pexp) / math.sqrt(N * pexp * (1 - pexp)):+.3f}" if pexp < 1 else "z n/a (H = E0 is forced)"
    print(f"  {'P(H | E0)' if F else 'P(H)'} = {NH}/N = {pH:.6e}, model {pexp:.6e}, ratio {pH / pexp:.5f}, {zs}")
    if NH:
        eH = (2 * aH - NH) / NH; mism = min(aH, NH - aH)
        print(f"  E[f | H] = {eH:+.6e} (N_H {NH}, agree_H {aH}, minority count {mism})")
    for e in range(k):
        pe = c[7 + e] / N; ze = (c[7 + e] - N / 32) / math.sqrt(N * (1 / 32) * (31 / 32))
        print(f"  event E{e} {EVENTS[R][e]}: hits {c[7 + e]}, freq {pe:.6e}, x32 {32 * pe:.5f}, z vs 1/32 {ze:+.3f}"
              + (" (forced)" if F and e == 0 else ""))
    if F:
        eE0 = (2 * c[0] - N) / N
        print(f"  E[f | E0] (forced) = {eE0:+.6e}, SE {1 / sq:.3e}")
        if NH:   # added after the locked run (post hoc): part of E[f|E0] outside H
            rE = eE0 - pH * (2 * aH - NH) / NH
            print(f"  (post hoc) rest within E0 = E[f|E0] - P(H|E0) E[f|H] = {rE:+.6e}, z {rE * sq:+.3f}")
    else:
        rest = ((2 * c[0] - N) - (2 * aH - NH)) / N
        print(f"  rest = corr - P(H) E[f|H] = {rest:+.6e}, z {rest * sq:+.3f}")
        NE0, aE0 = c[7], c[11]
        if NE0:
            eE0 = (2 * aE0 - NE0) / NE0
            print(f"  E[f | E0] (unforced) = {eE0:+.6e} (N_E0 {NE0}, agree_E0 {aE0}), SE {1 / math.sqrt(NE0):.3e}")

def run(R, lg, seed, F):
    if not selftest(): print('selftest FAIL, run not started'); sys.exit(1)
    configure(R); N = 1 << lg; t0 = time.time(); last = [t0]
    def rep(done):
        if time.time() - last[0] > 600:
            last[0] = time.time(); print(f"  progress {done}/{N} ({time.time() - t0:.0f} s)", flush=True)
    c = counts(R, F, seed, N, rep)
    print(f"# {time.time() - t0:.0f} s", flush=True)
    report(R, F, lg, seed, c)

def parse(path):
    for ln in open(path):
        if ln.startswith('RESULT '):
            f = ln.split(); R = int(f[1][2:]); F = int(f[2][6:]); lg = int(f[3][4:])
            return R, F, lg, [int(v) for v in ln.split('[')[1].split(']')[0].split(',')]
    raise SystemExit(f'no RESULT line in {path}')

def combine(unforced, forced=None):
    """PREREG.md 2: halves combined by summing the counters; PREREG.md 5: z_diff
    (added after the locked run; reads the counters of the run logs)."""
    rs = [parse(p) for p in unforced]
    R, F, lg = rs[0][0], rs[0][1], rs[0][2]
    assert F == 0 and all(r[0] == R and r[1] == 0 and r[2] == lg for r in rs)
    c = [sum(r[3][q] for r in rs) for q in range(NC)]; N = len(rs) << lg
    print(f"# combined from {', '.join(unforced)}")
    report(R, 0, int(math.log2(N)), 0, c)
    if forced:
        Rf, Ff, lgf, cf = parse(forced); assert Rf == R and Ff == 1
        Nf = 1 << lgf; eU = (2 * c[11] - c[7]) / c[7]; eF = (2 * cf[0] - Nf) / Nf
        zd = (eU - eF) / math.sqrt(1 / c[7] + 1 / Nf)
        print(f"Z_DIFF R={R}: E[f|E0] unforced {eU:+.6e} (N_E0 {c[7]}), forced {eF:+.6e} (N {Nf}), z_diff {zd:+.3f}")
        print(f"# forced run re-reported from its counters ({forced})")
        report(Rf, 1, lgf, 0, cf)

if __name__ == '__main__':
    a = sys.argv[1:]
    if a == ['selftest']: sys.exit(0 if selftest() else 1)
    elif a == ['speed']: speed()
    elif len(a) == 5 and a[0] == 'run': run(int(a[1]), int(a[2]), int(a[3], 0), int(a[4]))
    elif len(a) >= 2 and a[0] == 'combine':
        fl = [x for x in a[1:] if x.startswith('forced=')]
        combine([x for x in a[1:] if not x.startswith('forced=')], fl[0][7:] if fl else None)
    else: print(__doc__); sys.exit(2)
