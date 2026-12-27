"""cryptanalysis/v04_duplex_lin/duplexmeas.py - GPU measurement of duplex model
trails (PREREG.md 4).  SPDX-License-Identifier: MIT

A trail of duplexlin.py for duplex round count R covers permutation steps 1..R-1,
which are exactly the (R-1)-round permutation (its round index r = R-2 .. 0).
Sample i under constant set K: x = input of step 1 (t coordinates); words t[i]
with ORDER[i] in FIXED_Y[regime] take the constant FIX[K][i], the others are
fresh SplitMix64 words (../v04_lin_r3_calib/lincal.py sampler, key = seed).
parity = alpha.x ^ sum_j lmask_j . L_j(x) ^ beta.P_{R-1}(x), where L_j =
ROR(k + d + c, n1) of step-1 row j in {1, 2} (regime 1 only, attacker-computed).
corr = (2 agree - N) / N, z = corr sqrt(N).

  python duplexmeas.py selftest        M1-M4, exit 1 on any FAIL
  python duplexmeas.py run LOGDIR      selftest, then PREREG.md 4 for every search log
  python duplexmeas.py remeasure LOG..  selftest, then PREREG.md 4 for the named search logs
                                       (post-run fix 2026-12-27, REPORT.md section 1)

Post-run fix 2026-12-27: duplexlin.py did not request the KNOWN_L words from the
solver, so every logged KNOWN_L was 00000000. The model sets the mask of the
step-1 row-j word a equal to the mask of a' = a + L_j (row_n1free), so in regime 1
the L_j mask equals the STATE 0 mask of t[4j] (j = 1, 2). parse() now takes the L
masks from STATE 0 in regime 1 and prints the logged and the derived values when
they differ. Rules, seeds and sample sizes are unchanged.
"""
import glob, math, os, re, sys, time
import numpy as np, cupy as cp

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'v04_lin_r3_calib'))
import lincal as L  # noqa: E402  (GPU perm_fwd, SplitMix64 sampler, Python reference)

ORDER = [7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9]
FIXED_Y = {1: set(range(8, 16)), 2: {0, 1, 4, 5} | set(range(8, 16))}
G, M64 = L.G, L.M64
SEED_FIX = 0x7630346500000001      # constant sets K = 0..3
SEED_RUN = 0x7630346500000010      # sample key of (regime, R, OUT, K): SEED_RUN + 0x100*regime + 0x10*R + 4*o + K
SEED_NULL = 0x7630346500000002     # null mask pairs
SEED_S = 0x7630346500000003        # self-tests
NK = 4
WMEAS = 14                         # measure trails with exact model weight <= 14
T_TAB = [0x077cb531, 0xfb98b520, 0xa360ae4f, 0x65a9f710, 0x98f95da0, 0x72df5310, 0xef89aca0, 0x05193adf]
PHI = 0x9E3779B9
OUTS = ['all', 'rate', 'cap']

def fixed_t(regime): return [i for i in range(16) if ORDER[i] in FIXED_Y[regime]]

def fixset(k):
    return [L.mix64((SEED_FIX + (16 * k + i + 1) * G) & M64) & 0xffffffff for i in range(16)]

SRC = L.SRC.split('/* count agreements')[0] + r'''
extern "C" __global__ void dcorr(U key, U base, U n, int per, int R1, const W *am, const W *bm,
                                 unsigned fm, const W *fv, const W *lm, U *acc){
  U t0 = (U)(blockIdx.x*blockDim.x+threadIdx.x) * (U)per;
  W al[16], be[16], fx[16], l1 = lm[0], l2 = lm[1];
  for(int k=0;k<16;k++){ al[k]=am[k]; be[k]=bm[k]; fx[k]=fv[k]; }
  int r = R1 - 1; unsigned ag = 0;
  for(int j=0;j<per;j++){
    U i = t0 + (U)j; if(i >= n) break;
    W x[16]; sample(key, base+i, x);
    #pragma unroll
    for(int k=0;k<16;k++) if((fm>>k)&1u) x[k]=fx[k];
    W p = 0;
    #pragma unroll
    for(int k=0;k<16;k++) p ^= x[k] & al[k];
    #pragma unroll
    for(int q=1;q<3;q++){
      W rc=(W)(65+4*r+q), kk=T_TAB[r&7]+0x9E3779B9u*rc, c=x[4*q+2], d=x[4*q+3];
      W Lq = ror32(kk+d+c, ((d+c+rc)*0x9E3779B9u)>>27);
      p ^= Lq & (q==1 ? l1 : l2);
    }
    perm_fwd(x, R1);
    #pragma unroll
    for(int k=0;k<16;k++) p ^= x[k] & be[k];
    ag += 1u ^ (__popc(p) & 1u);
  }
  for(int o=16;o>0;o>>=1) ag += __shfl_down_sync(0xffffffffu, ag, o);
  if((threadIdx.x&31)==0) atomicAdd(acc, (U)ag);
}
extern "C" __global__ void dsamp(U key, int n, unsigned fm, const W *fv, W *out){
  int t=blockIdx.x*blockDim.x+threadIdx.x; if(t>=n) return;
  W s[16]; sample(key, (U)t, s);
  for(int k=0;k<16;k++){ if((fm>>k)&1u) s[k]=fv[k]; out[16*t+k]=s[k]; }
}
'''
mod = cp.RawModule(code=SRC)
k_corr, k_samp = mod.get_function('dcorr'), mod.get_function('dsamp')
TPB, PER, CHUNK = 256, 256, 1 << 32

def g(a): return cp.asarray(np.array(a, dtype=np.uint32))

def count(key, N, R, regime, k, am, bm, lm):
    fm = sum(1 << i for i in fixed_t(regime)); fv = fixset(k)
    acc = cp.zeros(1, cp.uint64); A, B, F, LM = g(am), g(bm), g(fv), g(lm)
    for base in range(0, N, CHUNK):
        n = min(CHUNK, N - base); th = (n + PER - 1) // PER
        k_corr(((th + TPB - 1) // TPB,), (TPB,), (np.uint64(key), np.uint64(base), np.uint64(n), np.int32(PER),
                                                  np.int32(R - 1), A, B, np.uint32(fm), F, LM, acc))
    return int(acc.get()[0])

# ---- Python reference ------------------------------------------------------
def ror(x, n): n &= 31; return ((x >> n) | (x << (32 - n))) & 0xffffffff if n else x

def py_state(key, i, regime, k):
    x = L.py_sample(key, i); fv = fixset(k)
    for t in fixed_t(regime): x[t] = fv[t]
    return x

def py_L(x, R, q):
    r = R - 2; rc = 65 + 4 * r + q; kk = (T_TAB[r & 7] + PHI * rc) & 0xffffffff
    c, d = x[4 * q + 2], x[4 * q + 3]
    return ror((kk + d + c) & 0xffffffff, (((d + c + rc) * PHI) & 0xffffffff) >> 27)

def py_agree(key, n, R, regime, k, am, bm, lm):
    a = 0
    for i in range(n):
        x = py_state(key, i, regime, k)
        p = L.par(x, am) ^ (bin(py_L(x, R, 1) & lm[0]).count('1') & 1) ^ (bin(py_L(x, R, 2) & lm[1]).count('1') & 1)
        p ^= L.par(L.py_perm(x, R - 1), bm)
        a += 1 - p
    return a

def hexw(s): return [int(v, 16) for v in s.split()]

def selftest():
    ok = True
    # M1: sampler with constant words, GPU vs Python, both regimes, 4 constant sets, 1,024 states
    n = 1024
    for rg in (1, 2):
        bad = 0
        for k in range(NK):
            o = cp.empty(16 * n, cp.uint32)
            k_samp(((n + 255) // 256,), (256,), (np.uint64(SEED_S), np.int32(n),
                                                  np.uint32(sum(1 << i for i in fixed_t(rg))), g(fixset(k)), o))
            gs = o.get().reshape(n, 16).tolist()
            bad += sum(gs[i] != py_state(SEED_S, i, rg, k) for i in range(n))
        m = bad == 0; ok &= m
        print(f"M1 regime {rg}: fixed t words {fixed_t(rg)}, sampler GPU vs Python mismatches {bad}/{NK * n}: "
              f"{'PASS' if m else 'FAIL'}", flush=True)
    # M2: agree counts GPU vs Python with random masks and random L masks, R = 2..5, 2,048 samples
    for R in (2, 3, 4, 5):
        for rg in (1, 2):
            rnd = [L.mix64((SEED_S + (100 * R + 10 * rg + i) * G) & M64) & 0xffffffff for i in range(34)]
            am, bm, lm = rnd[:16], rnd[16:32], (rnd[32:34] if rg == 1 else [0, 0])
            ga = count(SEED_S ^ R, 2048, R, rg, R % NK, am, bm, lm)
            pa = py_agree(SEED_S ^ R, 2048, R, rg, R % NK, am, bm, lm)
            m = ga == pa; ok &= m
            print(f"M2 R={R} regime {rg}: agree GPU {ga} vs Python {pa}: {'PASS' if m else 'FAIL'}", flush=True)
    # M3: positive controls, R = 2 weight-0 trails of the smoke run (PREREG.md 5): |corr| = 1 exactly
    z = [0] * 16
    for rg, am, bm in ((1, [1] + z[1:], z[:10] + [1] + z[11:]), (2, z, z[:15] + [0x80000000])):
        for k in range(NK):
            N = 1 << 24; a = count(SEED_S ^ 0x30 ^ k, N, 2, rg, k, am, bm, [0, 0])
            m = a in (0, N); ok &= m
            print(f"M3 regime {rg} R=2 weight-0 trail, constant set {k}: agree {a}/{N} (rule: 0 or N): "
                  f"{'PASS' if m else 'FAIL'}", flush=True)
    # M4: null control, random mask pair, R = 4, regime 1, N = 2^30, |z| < 4
    am = [L.mix64((SEED_NULL + (i + 1) * G) & M64) & 0xffffffff for i in range(16)]
    bm = [L.mix64((SEED_NULL + (i + 17) * G) & M64) & 0xffffffff for i in range(16)]
    N = 1 << 30; a = count(SEED_NULL, N, 4, 1, 0, am, bm, [0, 0]); c, zz = L.stats(a, N)
    m = abs(zz) < 4; ok &= m
    print(f"M4 null pair R=4 regime 1 N=2^30: corr {c:+.6e} z {zz:+.3f} (rule |z| < 4): {'PASS' if m else 'FAIL'}",
          flush=True)
    print(f"SELFTEST {'PASS' if ok else 'FAIL'}", flush=True)
    return ok

def parse(path):
    txt = open(path).read()
    m = re.search(r'^RESULT D(\d) R=(\d+) OUT=(\w+): exact min weight (\d+)', txt, re.M)
    if not m: return None
    rg, R, out, W = int(m[1]), int(m[2]), m[3], int(m[4])
    t = re.search(r'^TRAIL D\d R=\d+ OUT=\w+ IN (.*) OUT (.*)$', txt, re.M)
    kl = re.search(r'^KNOWN_L D\d R=\d+ OUT=\w+: ?(.*)$', txt, re.M)
    lm = [0, 0]
    for j, v in re.findall(r'row(\d) ([0-9a-f]{8})', kl[1] if kl else ''):
        lm[int(j) - 1] = int(v, 16)
    am = hexw(t[1])
    if rg == 1:                                  # post-run fix: L_j mask = STATE 0 mask of t[4j]
        derived = [am[4], am[8]]
        if derived != lm:
            print(f"NOTE {os.path.basename(path)}: logged KNOWN_L {lm[0]:08x} {lm[1]:08x}, "
                  f"from STATE 0 {derived[0]:08x} {derived[1]:08x}; using STATE 0", flush=True)
        lm = derived
    return rg, R, out, W, am, hexw(t[2]), lm

def run(logdir, paths=None):
    if not selftest(): print('selftest FAIL, measurement not started'); sys.exit(1)
    for path in paths or sorted(glob.glob(os.path.join(logdir, 'search_D*_R*_*.txt'))):
        p = parse(path)
        if p is None:
            print(f"SKIP {os.path.basename(path)}: no exact minimum", flush=True); continue
        rg, R, out, W, am, bm, lm = p
        if W > WMEAS:
            print(f"SKIP D{rg} R={R} OUT={out}: model weight {W} > {WMEAS}", flush=True); continue
        lg = min(2 * W + 12, 38); N = 1 << lg
        print(f"MEASURE D{rg} R={R} OUT={out}: model weight {W}, N=2^{lg} per constant set, L masks "
              f"{lm[0]:08x} {lm[1]:08x}", flush=True)
        for k in range(NK):
            key = (SEED_RUN + 0x100 * rg + 0x10 * R + 4 * OUTS.index(out) + k) & M64
            t0 = time.time(); a = count(key, N, R, rg, k, am, bm, lm); c, z = L.stats(a, N)
            det = abs(z) >= 4
            cons = det and abs(math.log2(abs(c)) + W) <= 1 if c else False
            l2 = f"{math.log2(abs(c)):+.3f}" if c else "-inf"
            print(f"  K{k} seed 0x{key:016x}: agree {a} corr {c:+.6e} log2|corr| {l2} z {z:+.2f} "
                  f"{'DETECTED' if det else 'not detected'}, {'consistent' if cons else 'not consistent'} "
                  f"with 2^-{W} ({time.time() - t0:.0f} s)", flush=True)
        na = [L.mix64((SEED_NULL + (1000 * rg + 50 * R + i) * G) & M64) & 0xffffffff for i in range(32)]
        a = count(SEED_NULL ^ (rg << 8 | R), 1 << 30, R, rg, 0, na[:16], na[16:], [0, 0]); c, z = L.stats(a, 1 << 30)
        print(f"  NULL D{rg} R={R}: N=2^30 corr {c:+.6e} z {z:+.3f}{'  FLAG |z| >= 4' if abs(z) >= 4 else ''}",
              flush=True)

if __name__ == '__main__':
    a = sys.argv[1:]
    if a == ['selftest']: sys.exit(0 if selftest() else 1)
    elif len(a) == 2 and a[0] == 'run': run(a[1])
    elif len(a) >= 2 and a[0] == 'remeasure': run(None, a[1:])
    else: print(__doc__); sys.exit(2)
