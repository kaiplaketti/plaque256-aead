"""Phase 3: init ablation (K1, K2) and related-key diagnostic (K3). Written and committed 2026-12-24
BEFORE any verification, calibration or result run. Interpretations 2.1-2.5, NUMS constants,
K3 (diagnostic only), current control and the d = 28 restriction approved by the owner on 2026-12-24.
"""
PREREG = {
    "date": "2026-12-24",
    "kernel": "gpu/init_kernels.cu (pipe_dump, diff_bits, cube_sum); earlier committed kernels unchanged",
    "routings": {"g2_best": "locked v0.3 routing (report section 15); gates are evaluated on it",
                 "current": "control (v0.2 routing); same gates reported for information"},
    "pipeline": "SPEC.md section 3 (v0.2.0 layout, domain 'J7077-v3'): seed, premix (if on), step(0x71) with exact "
                "map119_a (r = a-1..0) as ONE call (interpretation 2.1), S[32:64] ^= K, 16-byte AAD, 0x01 pad at S[16], "
                "step(0x74) with exact map119_b; output = first keystream block S[0:32] (256 bits). "
                "Reference row 'v02': v0.2.0 init step(0x71), step(0x72), each map119_8, b = 8.",
    "variants": {"V0": "premix on, zero words w2, w3, w7 = 0 (v0.2.0 layout)",
                 "V1": "premix off, zero words",
                 "V2": "premix on, NUMS words w2 = 0x6a09e667, w3 = 0xbb67ae85, w7 = 0x3c6ef372 (SHA-256 H0, owner 2026-12-24)"},
    "configs": "V0 and V1: a = 1..8 x b in {1, 2, 8}; V2: a = 1..4 x b in {1, 2, 8}; plus v02 reference (b = 8)",
    "K1": {
        "definition": "nonce cubes, d in {20, 24} for all configs, d = 28 only for b = 8 and a <= 4 (V0, V1, V2). "
                      "Per d: 32 consecutive cubes (start o uniform in 0..96-d) and 32 random cubes (random d-subset "
                      "of the 96 nonce bits); per cube random key, base nonce (cube bits cleared) and AAD, constant "
                      "inside the cube; the same cubes for every config (numpy default_rng([601, d, placement]))",
        "seed": 601,
        "statistic": "zero-sum bits of 256 per cube (XOR over the 2^d assignments == 0)",
        "threshold": "cube out of noise iff zero-sum count < 92 or > 164 (128 +- 36, 4.5 sigma); bit flagged iff zero-sum "
                     "in >= 29 of the 32 cubes of a placement (interpretation 2.5; random p ~ 1.3e-6 per bit). "
                     "Setting (config, d, placement) in noise iff 0 cubes out of noise and 0 flagged bits.",
    },
    "K2": {"definition": "all 96 single-bit nonce differences; random key, nonce and AAD per pair; 256 output bits",
           "N": 10_000_000, "seed": 611,
           "threshold": "bit out of noise iff |z| > 5.5, z = (c - N/2)/(sqrt(N)/2); config in noise iff no bit over"},
    "K3": {"definition": "DIAGNOSTIC ONLY, NOT A GATE: 16 related-key differences, key word w (state word 8+w) x "
                         "{MSB (even d), LSB (odd d)}; the difference applies to both uses of K (seed and the "
                         "injection after step 0x71); configs V0 and V1 with a = 1..4, b in {1, 2, 8}, plus v02",
           "N": 10_000_000, "seed": 621, "threshold": "|z| > 5.5 (reported only)"},
    "gates (memo 4, evaluated on g2_best)": {
        "4.3 init merge": "PASS iff for every a = 2..8 with b = 8, variant V0: K1 d = 24 (both placements) and K2 are in "
                          "noise (interpretation 2.2). PASS means the merged init (one 8-round 0x71 call) meets gate 4.3; "
                          "nothing is locked without the owner.",
        "4.4 premix": "for every a = 1..4, b in {1, 2, 8}: compare V0 and V1 noise status of K1 d = 20 and d = 24 (each "
                      "placement) and K2 (interpretation 2.3). All equal -> 'NO DIFFERENCE: premix may be removed under "
                      "gate 4.4'; any difference -> 'DIFFERENCE: premix is kept'. K3 does not decide (memo 6).",
        "4.5 constants": "ablation part only: for every a = 1..4, b in {1, 2, 8} and every K1 setting (d = 20, 24, and 28 "
                         "where run) and K2: 'worse' iff V0 is in noise and V2 is not. No 'worse' -> ablation part met; "
                         "the cycle-cost condition (< 0.3 % on a short packet, measured) is NOT RUN, so gate 4.5 is "
                         "'INCOMPLETE (cycle cost NOT RUN)'. Any 'worse' -> 'FAIL (constants make something worse)'.",
    },
    "verification_before_runs": [
        "v0.2.0 KAT: GPU pipeline (current, v02, V0, b = 8) keystream == CT[0:32] ^ PT[0:32] for every KAT vector in "
        "vectors/LWC_AEAD_KAT_256_96_v020_normal.txt with |AD| = 16 and |PT| >= 32; ref/plaque256_ref.py == the whole KAT file",
        "ref/plaque256_ref.py seal(K, N, AD16, zeros(32)) == GPU keystream for 256 random inputs (current, v02)",
        "independent numpy pipeline == GPU pipe_dump for g2_best and current, every config, 512 random inputs",
        "diff_bits counts == CPU at N = 4096 (nonce and key differences, several configs), chunked == unchunked",
        "cube_sum == CPU for d = 8 and 10 cubes (both placements, several configs), chunked == unchunked",
    ],
    "calibration": "timing only, seed 9002, not a result",
}

import hashlib  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import os  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

import cupy as cp  # noqa: E402
import numpy as np  # noqa: E402
from cupy import RawModule  # noqa: E402

HERE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "src"))
os.chdir(ROOT)
import handoff  # noqa: E402
import ref  # noqa: E402

KFILE = os.path.join(HERE, "gpu", "init_kernels.cu")
LOGD = os.path.join(HERE, "logs", "handoff")
VERIFY = os.path.join(LOGD, "init_prereg_verify.json")
CALIB = os.path.join(LOGD, "init_prereg_calib.json")
RUNS = os.path.join(LOGD, "init_prereg_runs.jsonl")
SUMMARY = os.path.join(LOGD, "init_prereg_summary.json")
VAR = {"V0": (1, 0), "V1": (0, 0), "V2": (1, 1)}
NONCE_D = [(4 + p // 32, 1 << (p % 32)) for p in range(96)]
KEY_D = [(8 + w, 0x80000000 if m == 0 else 1) for w in range(8) for m in range(2)]
CUBE_LO, CUBE_HI, BIT_FLAG = 92, 164, 29
ZTHR = 5.5


def configs():
    out = []
    for v in ("V0", "V1"):
        out += [(v, a, b) for a in range(1, 9) for b in (1, 2, 8)]
    out += [("V2", a, b) for a in range(1, 5) for b in (1, 2, 8)]
    out.append(("v02", 8, 8))
    return out


def cfg_args(c):
    v, a, b = c
    if v == "v02":
        return dict(a=8, b=8, premix=1, consts=0, v02=1)
    pm, cs = VAR[v]
    return dict(a=a, b=b, premix=pm, consts=cs, v02=0)


def cname(c):
    return "v02_b8" if c[0] == "v02" else f"{c[0]}_a{c[1]}_b{c[2]}"


def k1_ds(c):
    return [20, 24] + ([28] if c[0] != "v02" and c[2] == 8 and c[1] <= 4 else [])


def k3_cfgs():
    return [c for c in configs() if (c[0] in ("V0", "V1") and c[1] <= 4) or c[0] == "v02"]


_mod = None
def mod():
    global _mod
    if _mod is None:
        _mod = RawModule(code=open(KFILE).read())
    return _mod


def ia(x):
    return [np.int32(x[k]) for k in ("a", "b", "premix", "consts", "v02")]


def gpu_pipe(pi, K, N, A, ca):
    n = K.shape[0]
    out = cp.zeros(n * 8, dtype=cp.uint32)
    mod().get_function("pipe_dump")((64,), (256,), (np.int64(n), cp.asarray(K.ravel()), cp.asarray(N.ravel()),
                                     cp.asarray(A.ravel()), cp.asarray(pi, dtype=cp.uint32), *ia(ca), out))
    return cp.asnumpy(out).reshape(n, 8)


def gpu_diff(pi, diffs, N, seed, ca, chunk=1 << 26):
    f = mod().get_function("diff_bits"); nd = len(diffs)
    bc = cp.zeros(nd * 256, dtype=cp.uint64)
    dw = cp.asarray([d[0] for d in diffs], dtype=cp.uint32); dm = cp.asarray([d[1] for d in diffs], dtype=cp.uint32)
    pi_d = cp.asarray(pi, dtype=cp.uint32)
    s = 0
    while s < N:
        n = min(chunk, N - s)
        f((256, nd), (256,), (np.int64(s), np.int64(n), np.uint64(seed), pi_d, *ia(ca), dw, dm, bc))
        cp.cuda.Device().synchronize(); s += n
    return cp.asnumpy(bc).reshape(nd, 256)


def gpu_cube(pi, d, par, pos, ca, chunk=1 << 26):
    f = mod().get_function("cube_sum"); nq = par.shape[0]
    xs = cp.zeros(nq * 8, dtype=cp.uint32)
    par_d = cp.asarray(par.ravel(), dtype=cp.uint32); pos_d = cp.asarray(pos.ravel(), dtype=cp.uint32)
    pi_d = cp.asarray(pi, dtype=cp.uint32)
    tot = 1 << d; s = 0
    while s < tot:
        n = min(chunk, tot - s)
        f((256, nq), (256,), (np.int64(s), np.int64(n), np.int32(d), par_d, pos_d, pi_d, *ia(ca), xs))
        cp.cuda.Device().synchronize(); s += n
    return cp.asnumpy(xs).reshape(nq, 8)


def cubes(seed, d):
    """64 cubes: rows 0..31 consecutive, 32..63 random. Returns par (64, 15) and pos (64, 28)."""
    par = np.zeros((64, 15), dtype=np.uint32); pos = np.zeros((64, 28), dtype=np.uint32)
    for pl in range(2):
        rng = np.random.default_rng([seed, d, pl])
        for c in range(32):
            q = 32 * pl + c
            par[q] = rng.integers(0, 1 << 32, size=15, dtype=np.uint64).astype(np.uint32)
            if pl == 0:
                o = int(rng.integers(0, 96 - d + 1)); p = np.arange(o, o + d)
            else:
                p = np.sort(rng.choice(96, size=d, replace=False))
            pos[q, :d] = p
            for b in p:
                par[q, 8 + b // 32] &= np.uint32(~(1 << (b % 32)) & 0xFFFFFFFF)
    return par, pos


# ---------- independent numpy pipeline ----------
def np_perm(s, R, pi):
    with np.errstate(over="ignore"):
        for r in range(R - 1, -1, -1):
            tval = ref.T_TAB[r & 7]
            for j in range(4):
                s[4 * j:4 * j + 4] = ref.row_forward(*s[4 * j:4 * j + 4], 65 + 4 * r + j, tval)
            s = [s[int(pi[i])] for i in range(16)]
    return s


def np_pipe(pi, K, N, A, ca):
    n = K.shape[0]
    z = np.zeros(n, dtype=np.uint32)
    c = lambda v: np.full(n, v, dtype=np.uint32)
    s = [c(0x3730374A), c(0x33762D37), c(0x6A09E667) if ca["consts"] else z.copy(),
         c(0xBB67AE85) if ca["consts"] else z.copy(), N[:, 0].copy(), N[:, 1].copy(), N[:, 2].copy(),
         c(0x3C6EF372) if ca["consts"] else z.copy()] + [K[:, i].copy() for i in range(8)]
    with np.errstate(over="ignore"):
        if ca["premix"]:
            for k in range(8):
                s[k] = s[k] + ref.ror32(s[k + 8], 13)
        if ca["v02"]:
            s[15] = s[15] ^ np.uint32(0x71); s = np_perm(s, 8, pi)
            s[15] = s[15] ^ np.uint32(0x72); s = np_perm(s, 8, pi)
        else:
            s[15] = s[15] ^ np.uint32(0x71); s = np_perm(s, ca["a"], pi)
        for i in range(8):
            s[8 + i] = s[8 + i] ^ K[:, i]
        for i in range(4):
            s[i] = s[i] ^ A[:, i]
        s[4] = s[4] ^ np.uint32(1)
        s[15] = s[15] ^ np.uint32(0x74); s = np_perm(s, ca["b"], pi)
    return np.stack(s[:8], axis=-1)


def v_sm64(x):
    x = x + np.uint64(0x9E3779B97F4A7C15)
    x = (x ^ (x >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
    x = (x ^ (x >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
    return x ^ (x >> np.uint64(31))


def cpu_fill(seed, d, n):
    base = np.uint64(seed ^ (d << 20)); it = np.arange(n, dtype=np.uint64)
    u = np.empty((n, 16), dtype=np.uint32)
    with np.errstate(over="ignore"):
        for i in range(0, 16, 2):
            r0 = v_sm64(base ^ (it * np.uint64(1315423911)) ^ np.uint64(i))
            u[:, i] = (r0 & np.uint64(0xFFFFFFFF)).astype(np.uint32); u[:, i + 1] = (r0 >> np.uint64(32)).astype(np.uint32)
    return u


def cpu_diff(pi, diffs, n, seed, ca, sel):
    out = {}
    for d in sel:
        u = cpu_fill(seed, d, n)
        K, N, A = u[:, :8].copy(), u[:, 8:11].copy(), u[:, 11:15].copy()
        K2, N2 = K.copy(), N.copy(); w, m = diffs[d]
        if w >= 8: K2[:, w - 8] ^= np.uint32(m)
        else: N2[:, w - 4] ^= np.uint32(m)
        dx = np_pipe(pi, K, N, A, ca) ^ np_pipe(pi, K2, N2, A, ca)
        out[d] = ((dx[:, :, None] >> np.arange(32, dtype=np.uint32)) & 1).sum(axis=0).reshape(256)
    return out


def cpu_cube(pi, d, par, pos, ca, q):
    j = np.arange(1 << d, dtype=np.uint64)
    N = np.tile(par[q, 8:11], (1 << d, 1))
    for t in range(d):
        p = int(pos[q, t]); bit = ((j >> np.uint64(t)) & np.uint64(1)).astype(np.uint32)
        N[:, p // 32] ^= bit << np.uint32(p % 32)
    K = np.tile(par[q, :8], (1 << d, 1)); A = np.tile(par[q, 11:15], (1 << d, 1))
    return np.bitwise_xor.reduce(np_pipe(pi, K, N, A, ca), axis=0)


def prov():
    p = handoff.provenance()
    p.pop("kernel_sha256", None); p.pop("driver_sha256", None)
    p["init_kernel_sha256"] = hashlib.sha256(open(KFILE, "rb").read()).hexdigest()
    p["init_driver_sha256"] = hashlib.sha256(open(__file__, "rb").read()).hexdigest()
    return p


def routings():
    P = handoff.named()
    return {"g2_best": [int(x) for x in P["g2_best"]], "current": [int(x) for x in ref.pi_tab_current()]}


def kat_vectors(all_vectors=False):
    vs, cur = [], {}
    for line in open(os.path.join(ROOT, "vectors", "LWC_AEAD_KAT_256_96_v020_normal.txt")):
        line = line.strip()
        if not line:
            if cur: vs.append(cur); cur = {}
            continue
        k, _, v = line.partition(" = ")
        cur[k.strip()] = v.strip()
    if cur: vs.append(cur)
    if all_vectors:
        return vs
    return [v for v in vs if len(bytes.fromhex(v.get("AD", ""))) == 16 and len(bytes.fromhex(v.get("PT", ""))) >= 32]


def words(b, n):
    return np.frombuffer(bytes(b), dtype="<u4")[:n].astype(np.uint32)


def verify():
    R = routings()
    res = {"started": time.strftime("%Y-%m-%dT%H:%M:%S"), "provenance": prov(), "PREREG": PREREG, "checks": []}
    ok = True
    def add(check_name, passed, **kw):
        nonlocal ok
        ok &= bool(passed)
        res["checks"].append({"check": check_name, "pass": bool(passed), **kw}); print(check_name, passed, kw, flush=True)
    v02 = cfg_args(("v02", 8, 8))
    # 1. KAT
    kv = kat_vectors()
    K = np.stack([words(bytes.fromhex(v["Key"]), 8) for v in kv]); N = np.stack([words(bytes.fromhex(v["Nonce"]), 3) for v in kv])
    A = np.stack([words(bytes.fromhex(v["AD"]), 4) for v in kv])
    ks = np.stack([words(bytes(x ^ y for x, y in zip(bytes.fromhex(v["CT"])[:32], bytes.fromhex(v["PT"])[:32])), 8) for v in kv])
    g = gpu_pipe(R["current"], K, N, A, v02)
    add("kat_v020_keystream", len(kv) > 0 and np.array_equal(g, ks), n_vectors=len(kv))
    # 2. Python reference
    sys.path.insert(0, os.path.join(ROOT, "ref"))
    import plaque256_ref as pr
    rng = np.random.default_rng(424242)
    K = rng.integers(0, 1 << 32, size=(256, 8), dtype=np.uint64).astype(np.uint32)
    N = rng.integers(0, 1 << 32, size=(256, 3), dtype=np.uint64).astype(np.uint32)
    A = rng.integers(0, 1 << 32, size=(256, 4), dtype=np.uint64).astype(np.uint32)
    g = gpu_pipe(R["current"], K, N, A, v02); npv = np_pipe(R["current"], K, N, A, v02)
    bad = 0; badn = 0
    for i in range(256):
        ct, _ = pr.seal(K[i].astype("<u4").tobytes(), N[i].astype("<u4").tobytes(), A[i].astype("<u4").tobytes(), bytes(32))
        bad += int(not np.array_equal(words(ct, 8), g[i])); badn += int(not np.array_equal(words(ct, 8), npv[i]))
    add("plaque256_ref_seal_keystream", bad == 0 and badn == 0, n=256, gpu_mismatches=bad, numpy_mismatches=badn)
    allv = kat_vectors(all_vectors=True); badk = 0
    for v in allv:
        ct, tag = pr.seal(bytes.fromhex(v["Key"]), bytes.fromhex(v["Nonce"]), bytes.fromhex(v.get("AD", "")),
                          bytes.fromhex(v.get("PT", "")))
        badk += int((ct + tag).hex().upper() != v["CT"].upper())
    add("plaque256_ref_eq_full_kat_file", len(allv) > 1000 and badk == 0, n_vectors=len(allv), mismatches=badk)
    # 3. numpy pipeline, every config
    K5 = rng.integers(0, 1 << 32, size=(512, 8), dtype=np.uint64).astype(np.uint32)
    N5 = rng.integers(0, 1 << 32, size=(512, 3), dtype=np.uint64).astype(np.uint32)
    A5 = rng.integers(0, 1 << 32, size=(512, 4), dtype=np.uint64).astype(np.uint32)
    for rn, pi in R.items():
        bad = 0
        for c in configs():
            ca = cfg_args(c)
            bad += int(np.count_nonzero(gpu_pipe(pi, K5, N5, A5, ca) != np_pipe(pi, K5, N5, A5, ca)))
        add("pipe_eq_numpy_all_configs", bad == 0, routing=rn, n_configs=len(configs()), n=512, mismatching_words=bad)
    # 4. diff_bits
    for rn, pi in R.items():
        for c in (("V0", 1, 1), ("V1", 2, 2), ("V2", 3, 8), ("v02", 8, 8)):
            ca = cfg_args(c)
            for lab, diffs, sel in (("nonce", NONCE_D, [0, 31, 32, 63, 64, 95]), ("key", KEY_D, [0, 1, 7, 14, 15])):
                g1 = gpu_diff(pi, diffs, 4096, 77, ca); g2 = gpu_diff(pi, diffs, 4096, 77, ca, chunk=1000)
                cc = cpu_diff(pi, diffs, 4096, 77, ca, sel)
                add("diff_bits_eq_cpu", all(np.array_equal(g1[d], cc[d]) for d in sel) and np.array_equal(g1, g2),
                    routing=rn, config=cname(c), diffs=lab, checked=sel)
    # 5. cube_sum
    for rn, pi in R.items():
        for d in (8, 10):
            par, pos = cubes(9999, d)
            for c in (("V0", 1, 1), ("V1", 2, 8), ("V2", 4, 2), ("v02", 8, 8)):
                ca = cfg_args(c)
                g1 = gpu_cube(pi, d, par, pos, ca); g2 = gpu_cube(pi, d, par, pos, ca, chunk=100)
                qs = [0, 5, 31, 32, 40, 63]
                okc = all(np.array_equal(g1[q], cpu_cube(pi, d, par, pos, ca, q)) for q in qs) and np.array_equal(g1, g2)
                add("cube_sum_eq_cpu", okc, routing=rn, d=d, config=cname(c), cubes_checked=qs)
    res["all_ok"] = bool(ok)
    json.dump(res, open(VERIFY, "w"), indent=1)
    print("all_ok", ok)
    return ok


def gate():
    v = json.load(open(VERIFY)); pv = prov()
    if not v["all_ok"] or v["provenance"]["init_kernel_sha256"] != pv["init_kernel_sha256"] \
            or v["provenance"]["init_driver_sha256"] != pv["init_driver_sha256"] or pv["git_dirty_files"]:
        sys.exit("verification not passed with this kernel/driver on a clean tree; not running")
    return pv


def calibrate():
    pv = gate(); pi = routings()["g2_best"]
    out = {"provenance": pv, "note": "timing only, seed 9002, not a result", "runs": []}
    def t(lab, fn):
        t0 = time.time(); fn(); dt = time.time() - t0
        out["runs"].append({"run": lab, "seconds": round(dt, 2)}); print(lab, f"{dt:.2f}s", flush=True)
    par, pos = cubes(9002, 24)
    t("K1 d=24 V0 a=8 b=8 (64 cubes)", lambda: gpu_cube(pi, 24, par, pos, cfg_args(("V0", 8, 8))))
    par, pos = cubes(9002, 28)
    t("K1 d=28 V0 a=4 b=8 (64 cubes)", lambda: gpu_cube(pi, 28, par, pos, cfg_args(("V0", 4, 8))))
    t("K2 V0 a=8 b=8 N=1e6", lambda: gpu_diff(pi, NONCE_D, 1_000_000, 9002, cfg_args(("V0", 8, 8))))
    # extrapolation (rounds ~ a + b, linear)
    c24 = out["runs"][0]["seconds"] / 16; c28 = out["runs"][1]["seconds"] / 12; ck2 = out["runs"][2]["seconds"] * 10 / 16
    k1 = sum(c24 * (c[1] + c[2] if c[0] != "v02" else 24) * (1 + 1 / 16) for c in configs()) + \
         sum(c28 * (c[1] + c[2]) for c in configs() if 28 in k1_ds(c))
    k2 = sum(ck2 * (c[1] + c[2] if c[0] != "v02" else 24) for c in configs())
    k3 = sum(ck2 * (c[1] + c[2] if c[0] != "v02" else 24) * 16 / 96 for c in k3_cfgs())
    out["est_minutes_per_routing"] = {"K1": round(k1 / 60, 1), "K2": round(k2 / 60, 1), "K3": round(k3 / 60, 1)}
    out["est_minutes_total_two_routings"] = round(2 * (k1 + k2 + k3) / 60, 1)
    json.dump(out, open(CALIB, "w"), indent=1)
    print(out["est_minutes_per_routing"], "total", out["est_minutes_total_two_routings"], "min")


def zsc(bc, N):
    return (bc.astype(np.float64) - N / 2) / (math.sqrt(N) / 2)


def runs():
    pv = gate(); R = routings()
    cube_sets = {d: cubes(PREREG["K1"]["seed"], d) for d in (20, 24, 28)}
    for rn, pi in R.items():
        for c in configs():
            ca = cfg_args(c)
            for d in k1_ds(c):
                par, pos = cube_sets[d]
                t0 = time.time(); xs = gpu_cube(pi, d, par, pos, ca)
                zs = [256 - int(sum(bin(int(x)).count("1") for x in xs[q])) for q in range(64)]
                bits = np.array([[(int(xs[q, w]) >> b) & 1 == 0 for w in range(8) for b in range(32)] for q in range(64)])
                rec = {"exp": "K1", "routing": rn, "pi_tab": pi, "config": cname(c), "d": d, "seed": PREREG["K1"]["seed"],
                       "seconds": round(time.time() - t0, 2), "zero_sum": zs, "xs": xs.tolist(), **pv}
                for pl, lab in ((0, "consecutive"), (1, "random")):
                    z = zs[32 * pl: 32 * pl + 32]; bz = bits[32 * pl: 32 * pl + 32].sum(axis=0)
                    rec[lab] = {"median": float(np.median(z)), "min": min(z), "max": max(z),
                                "cubes_out": sum(1 for x in z if x < CUBE_LO or x > CUBE_HI),
                                "bits_flagged": int((bz >= BIT_FLAG).sum())}
                    rec[lab]["noise"] = rec[lab]["cubes_out"] == 0 and rec[lab]["bits_flagged"] == 0
                with open(RUNS, "a") as f: f.write(json.dumps(rec) + "\n")
                print("K1", rn, cname(c), d, {k: rec[k] for k in ("consecutive", "random")}, f"{rec['seconds']}s", flush=True)
        for exp, diffs, cl in (("K2", NONCE_D, configs()), ("K3", KEY_D, k3_cfgs())):
            N = PREREG[exp]["N"]; seed = PREREG[exp]["seed"]; allbc = []
            for c in cl:
                t0 = time.time(); bc = gpu_diff(pi, diffs, N, seed, cfg_args(c)); allbc.append(bc.astype(np.uint32))
                z = np.abs(zsc(bc, N))
                rec = {"exp": exp, "routing": rn, "pi_tab": pi, "config": cname(c), "N": N, "seed": seed,
                       "seconds": round(time.time() - t0, 2), "max_abs_z": float(z.max()),
                       "bits_over": int((z > ZTHR).sum()), "diffs_with_bits_over": int((z > ZTHR).any(axis=1).sum()),
                       "max_abs_z_per_diff": [round(float(x), 3) for x in z.max(axis=1)], **pv}
                rec["noise"] = rec["bits_over"] == 0
                with open(RUNS, "a") as f: f.write(json.dumps(rec) + "\n")
                print(exp, rn, cname(c), f"maxz={rec['max_abs_z']:.2f} over={rec['bits_over']} diffs={rec['diffs_with_bits_over']}",
                      f"{rec['seconds']}s", flush=True)
            fn = os.path.join(LOGD, f"init_prereg_{exp.lower()}_{rn}_bc.npz")
            np.savez_compressed(fn, bc=np.stack(allbc), configs=np.array([cname(c) for c in cl]))
    summary()


def summary():
    rows = [json.loads(l) for l in open(RUNS)]
    out = {"PREREG": PREREG, "routings": {}}
    for rn in ("g2_best", "current"):
        k1 = {(r["config"], r["d"]): r for r in rows if r["exp"] == "K1" and r["routing"] == rn}
        k2 = {r["config"]: r for r in rows if r["exp"] == "K2" and r["routing"] == rn}
        k3 = {r["config"]: r for r in rows if r["exp"] == "K3" and r["routing"] == rn}
        st = lambda c, test: (k2[c]["noise"] if test == "K2" else k1[(c, test[0])][test[1]]["noise"])
        # 4.3
        fails = [(f"V0_a{a}_b8", t) for a in range(2, 9) for t in ((24, "consecutive"), (24, "random"), "K2")
                 if not st(f"V0_a{a}_b8", t)]
        g43 = {"verdict": "PASS" if not fails else "FAIL", "failing": [f"{c} {t}" for c, t in fails]}
        # 4.4
        diffs = []
        for a in range(1, 5):
            for b in (1, 2, 8):
                for t in ((20, "consecutive"), (20, "random"), (24, "consecutive"), (24, "random"), "K2"):
                    s0, s1 = st(f"V0_a{a}_b{b}", t), st(f"V1_a{a}_b{b}", t)
                    if s0 != s1:
                        diffs.append({"a": a, "b": b, "test": str(t), "V0_premix_on_noise": s0, "V1_premix_off_noise": s1})
        g44 = {"verdict": "NO DIFFERENCE: premix may be removed under gate 4.4" if not diffs else "DIFFERENCE: premix is kept",
               "differences": diffs}
        # 4.5
        worse = []
        for a in range(1, 5):
            for b in (1, 2, 8):
                tests = [(20, "consecutive"), (20, "random"), (24, "consecutive"), (24, "random"), "K2"]
                if b == 8: tests += [(28, "consecutive"), (28, "random")]
                for t in tests:
                    if st(f"V0_a{a}_b{b}", t) and not st(f"V2_a{a}_b{b}", t):
                        worse.append({"a": a, "b": b, "test": str(t)})
        g45 = {"verdict": "INCOMPLETE (ablation part met; cycle cost NOT RUN)" if not worse else "FAIL (constants make something worse)",
               "worse": worse, "cycle_cost": "NOT RUN"}
        tab = {}
        for c in configs():
            n = cname(c)
            tab[n] = {"K2": {k: k2[n][k] for k in ("noise", "max_abs_z", "bits_over", "diffs_with_bits_over")}}
            for d in k1_ds(c):
                r = k1[(n, d)]
                tab[n][f"K1_d{d}"] = {lab: r[lab] for lab in ("consecutive", "random")}
            if n in k3:
                tab[n]["K3"] = {k: k3[n][k] for k in ("noise", "max_abs_z", "bits_over", "diffs_with_bits_over", "max_abs_z_per_diff")}
        out["routings"][rn] = {"gate_4_3": g43, "gate_4_4": g44, "gate_4_5": g45, "table": tab}
    json.dump(out, open(SUMMARY, "w"), indent=1)
    for rn, d in out["routings"].items():
        print(rn, "4.3:", d["gate_4_3"]["verdict"], d["gate_4_3"]["failing"][:10])
        print(rn, "4.4:", d["gate_4_4"]["verdict"], len(d["gate_4_4"]["differences"]))
        print(rn, "4.5:", d["gate_4_5"]["verdict"], len(d["gate_4_5"]["worse"]))


if __name__ == "__main__":
    st = sys.argv[1]
    if st == "verify":
        sys.exit(0 if verify() else 1)
    {"calibrate": calibrate, "run": runs, "summary": summary}[st]()
