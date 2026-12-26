"""PLAQUE-256 v0.4.0 SAT/SMT bit-level battery: shared models (PREREG.md).
SPDX-License-Identifier: MIT

Three models of the locked V04_Y2 permutation (ref/plaque256_ref.py):

1. Concrete trace (`row_trace`, `perm_trace`): the row with every
   intermediate value and the three rotation indices; `rot` may override the
   indices (fixed-rotation variant).  Checked against ref.permute.

2. Exact bit-vector model (`BV`): Bitwuzla terms for the row and the
   permutation, data-dependent rotations included (BV_ROR by
   ((x ^ rc) * PHI) >> 27).  Checked against ref.permute.

3. XOR-difference CNF (`DiffCNF`), bit level, LSB first.  Row order (each
   `+` is one 32-bit modular addition, k a round constant):
       u = d + c;  s1 = u + k;  r1 = ror(s1, i1);  a' = a + r1
       t = a' + d; s2 = t + k;  r2 = ror(s2, i2);  b' = b + r2
       e = c + rev32(b');  c' = e + a'
       f = c' + a'; s3 = f + k; r3 = ror(s3, i3);  d' = d ^ r3
   (ref: k + d + c == (d + c) + k, k + a' + d == (a' + d) + k,
   k + c' + a' == (c' + a') + k mod 2^32).
   Additions of two variables: Lipmaa-Moriai xdp+ (exact possibility
   condition, weight = HW(not eq(alpha, beta, gamma)) over bits 0..30).
   Additions of the constant k: the same equations with beta = 0, i.e. k is
   treated as a uniformly random word (the Markov / key-averaging assumption,
   stated in PREREG.md).  XOR and rev32 are exact (linear).
   Rotation modes:
     fixed    ror by a given amount (same for both members);
     free     ror by an amount the solver chooses (one-hot, cost 0);
     relaxed  sound relaxation for impossibility: if the index source
              difference is 0 (Delta u, Delta a', Delta c' for i1, i2, i3) the
              index is equal and the amount is free; otherwise the output
              difference is unconstrained.
"""
import os, sys
from struct import pack, unpack

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "ref"))
import plaque256_ref as ref  # noqa: E402

MASK = 0xFFFFFFFF
PHI = 0x9E3779B9
T = ref.T
ORDER = ref.ORDER
SEED = 0x20261226
GOLDEN = 0x9E3779B97F4A7C15
M64 = (1 << 64) - 1


def mix64(z):
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
    return z ^ (z >> 31)


def rnd(stream, i):
    """Counter-based 64-bit word, same construction as common.h."""
    return mix64((mix64(SEED ^ stream) + (i + 1) * GOLDEN) & M64)


def rnd_words(stream, i, n=16):
    out = []
    for k in range((n + 1) // 2):
        v = rnd(stream, i * 8 + k)
        out += [v & MASK, v >> 32]
    return out[:n]


def ror32(v, i):
    i &= 31
    return ((v >> i) | (v << (32 - i))) & MASK


rev32 = ref.rev32


def rc_of(r, j):
    return 65 + 4 * r + j


def k_of(r, j):
    return (T[r & 7] + PHI * rc_of(r, j)) & MASK


def idx_add(x, rc):
    return ((x + rc) * PHI & MASK) >> 27


def idx_xor(x, rc):
    return ((x ^ rc) * PHI & MASK) >> 27


# ----------------------------------------------------------------- concrete
def row_trace(a, b, c, d, r, j, rot=None):
    """Row with intermediates; rot = (i1, i2, i3) overrides the indices."""
    rc, k = rc_of(r, j), k_of(r, j)
    u = (d + c) & MASK
    i1 = idx_add(u, rc) if rot is None else rot[0]
    s1 = (u + k) & MASK
    r1 = ror32(s1, i1)
    a2 = (a + r1) & MASK
    t = (a2 + d) & MASK
    i2 = idx_xor(a2, rc) if rot is None else rot[1]
    s2 = (t + k) & MASK
    r2 = ror32(s2, i2)
    b2 = (b + r2) & MASK
    e = (c + rev32(b2)) & MASK
    c2 = (e + a2) & MASK
    f = (c2 + a2) & MASK
    i3 = idx_xor(c2, rc) if rot is None else rot[2]
    s3 = (f + k) & MASK
    r3 = ror32(s3, i3)
    d2 = d ^ r3
    return dict(a=a, b=b, c=c, d=d, u=u, s1=s1, r1=r1, a2=a2, t=t, s2=s2, r2=r2, b2=b2,
                e=e, c2=c2, f=f, s3=s3, r3=r3, d2=d2, idx=(i1, i2, i3))


def perm_trace(words, R, rots=None):
    """rots[s][j] = (i1, i2, i3) for step s = 0..R-1 (s = 0 is round r = R-1)."""
    w = list(words)
    steps = []
    for s, r in enumerate(range(R - 1, -1, -1)):
        rows, tr = [], []
        for j in range(4):
            x = row_trace(*w[4 * j:4 * j + 4], r, j, None if rots is None else rots[s][j])
            tr.append(x)
            rows += [x["a2"], x["b2"], x["c2"], x["d2"]]
        w = [rows[ORDER[i]] for i in range(16)]
        steps.append(tr)
    return w, steps


def ref_perm(words, R):
    return list(unpack("<16I", ref.permute(pack("<16I", *words), R)))


# ----------------------------------------------------------------- exact BV
class BV:
    """Bitwuzla term builder for the exact V04_Y2 (data-dependent rotations)."""

    def __init__(self, opts=None):
        import bitwuzla as bw
        self.bw = bw
        self.tm = bw.TermManager()
        o = bw.Options()
        o.set(bw.Option.PRODUCE_MODELS, True)
        for k, v in (opts or {}).items():
            o.set(k, v)
        self.s = bw.Bitwuzla(self.tm, o)
        self.s32 = self.tm.mk_bv_sort(32)
        self.n = 0

    def var(self, name=None):
        self.n += 1
        return self.tm.mk_const(self.s32, name or f"v{self.n}")

    def val(self, x):
        return self.tm.mk_bv_value(self.s32, x & MASK)

    def op(self, kind, *a):
        return self.tm.mk_term(getattr(self.bw.Kind, kind), list(a))

    def add(self, x, y):
        return self.op("BV_ADD", x, y)

    def xor(self, x, y):
        return self.op("BV_XOR", x, y)

    def rev(self, x):
        ex = self.tm.mk_term
        K = self.bw.Kind
        b = [ex(K.BV_EXTRACT, [x], [8 * i + 7, 8 * i]) for i in range(4)]
        return ex(K.BV_CONCAT, b)          # concat(b0, b1, b2, b3): b0 becomes the top byte

    def idx(self, x):
        return self.op("BV_SHR", self.op("BV_MUL", x, self.val(PHI)), self.val(27))

    def ror(self, x, i):
        return self.op("BV_ROR", x, i)

    def row(self, a, b, c, d, r, j):
        rc, k = self.val(rc_of(r, j)), self.val(k_of(r, j))
        u = self.add(d, c)
        i1 = self.idx(self.add(u, rc))
        a2 = self.add(a, self.ror(self.add(u, k), i1))
        i2 = self.idx(self.xor(a2, rc))
        b2 = self.add(b, self.ror(self.add(self.add(a2, d), k), i2))
        c2 = self.add(self.add(c, self.rev(b2)), a2)
        i3 = self.idx(self.xor(c2, rc))
        d2 = self.xor(d, self.ror(self.add(self.add(c2, a2), k), i3))
        return (a2, b2, c2, d2), (i1, i2, i3)

    def perm(self, w, R):
        idx = []
        for r in range(R - 1, -1, -1):
            rows, ii = [], []
            for j in range(4):
                o, i = self.row(*w[4 * j:4 * j + 4], r, j)
                rows += list(o)
                ii.append(i)
            w = [rows[ORDER[i]] for i in range(16)]
            idx.append(ii)
        return w, idx

    def eq(self, x, y):
        return self.op("EQUAL", x, y)

    def value(self, t):
        return int(self.s.get_value(t).value(10))


# ------------------------------------------------------------ difference CNF
class DiffCNF:
    def __init__(self):
        self.nv = 1
        self.cl = [[1]]        # variable 1 is TRUE
        self.T, self.F = 1, -1
        self.wlits = []        # weight literals
        self.adds = []         # (name, alpha, beta, gamma, wbits)
        self.rots = []         # (name, mode, sel or amount, zflag)
        self.named = {}

    def new(self, n=32):
        v = list(range(self.nv + 1, self.nv + 1 + n))
        self.nv += n
        return v

    def word(self, name=None):
        w = self.new(32)
        if name:
            self.named[name] = w
        return w

    def xor3(self, x, y, z):          # z = x ^ y
        for i in range(32):
            a, b, c = x[i], y[i], z[i]
            self.cl += [[-a, -b, -c], [a, b, -c], [a, -b, c], [-a, b, c]]

    def lm_add(self, al, be, name=""):
        """gamma = alpha + beta (beta may be all self.F): Lipmaa-Moriai."""
        ga = self.word()
        n = 32
        # bit 0: alpha0 ^ beta0 ^ gamma0 = 0
        a, b, c = al[0], be[0], ga[0]
        self.cl += [[-a, b, c], [a, -b, c], [a, b, -c], [-a, -b, -c]]
        for i in range(1, n):
            pa, pb, pc = al[i - 1], be[i - 1], ga[i - 1]
            a, b, c = al[i], be[i], ga[i]
            for v in (0, 1):
                pre = [pa, pb, pc] if v == 0 else [-pa, -pb, -pc]   # clause part: "not all prev == v"
                # forbid parity(a, b, c) != v
                for xa in (0, 1):
                    for xb in (0, 1):
                        for xc in (0, 1):
                            if (xa ^ xb ^ xc) != v:
                                self.cl.append(pre + [(-a if xa else a), (-b if xb else b), (-c if xc else c)])
        w = self.new(n - 1)
        for i in range(n - 1):
            a, b, c, x = al[i], be[i], ga[i], w[i]
            self.cl += [[x, a, -b], [x, -a, b], [x, a, -c], [x, -a, c], [-x, a, b, c], [-x, -a, -b, -c]]
        self.wlits += w
        self.adds.append((name, al, be, ga, w))
        return ga

    @staticmethod
    def rot_fixed(x, r):              # ror(x, r): out bit j = in bit (j + r) % 32
        return [x[(j + r) % 32] for j in range(32)]

    @staticmethod
    def rev(x):                       # rev32: out bit j = in bit 8*(3 - j//8) + j%8
        return [x[8 * (3 - j // 8) + j % 8] for j in range(32)]

    def onehot(self):
        s = self.new(32)
        self.cl.append(list(s))
        for i in range(32):
            for k in range(i + 1, 32):
                self.cl.append([-s[i], -s[k]])
        return s

    def rot_free(self, x, name="", src=None, relaxed=False):
        out = self.word()
        sel = self.onehot()
        z = None
        if relaxed:
            z = self.new(1)[0]          # z <-> source difference == 0
            for b in src:
                self.cl.append([-z, -b])
            self.cl.append([z] + list(src))
        for r in range(32):
            for j in range(32):
                o, i = out[j], x[(j + r) % 32]
                g = [-sel[r]] + ([-z] if relaxed else [])
                self.cl += [g + [-o, i], g + [o, -i]]
        self.rots.append((name, "relaxed" if relaxed else "free", sel, z))
        return out

    def row(self, a, b, c, d, mode, rot=None, tag=""):
        """mode fixed (rot = (i1, i2, i3)), free or relaxed."""
        F = [self.F] * 32

        def R(x, k, src):
            if mode == "fixed":
                self.rots.append((f"{tag}r{k}", "fixed", rot[k - 1], None))
                return self.rot_fixed(x, rot[k - 1])
            return self.rot_free(x, f"{tag}r{k}", src, mode == "relaxed")
        u = self.lm_add(d, c, tag + "u")
        s1 = self.lm_add(u, F, tag + "s1")
        r1 = R(s1, 1, u)
        a2 = self.lm_add(a, r1, tag + "a2")
        t = self.lm_add(a2, d, tag + "t")
        s2 = self.lm_add(t, F, tag + "s2")
        r2 = R(s2, 2, a2)
        b2 = self.lm_add(b, r2, tag + "b2")
        e = self.lm_add(c, self.rev(b2), tag + "e")
        c2 = self.lm_add(e, a2, tag + "c2")
        f = self.lm_add(c2, a2, tag + "f")
        s3 = self.lm_add(f, F, tag + "s3")
        r3 = R(s3, 3, c2)
        d2 = self.word()
        self.xor3(d, r3, d2)
        self.named.update({tag + n: v for n, v in (("u", u), ("s1", s1), ("r1", r1), ("a2", a2), ("t", t),
                                                   ("s2", s2), ("r2", r2), ("b2", b2), ("e", e), ("c2", c2),
                                                   ("f", f), ("s3", s3), ("r3", r3), ("d2", d2))})
        return [a2, b2, c2, d2]

    def perm(self, R, mode, rots=None):
        """State words (lists of literals) per step; rots[s][j] for mode fixed."""
        st = [self.word(f"x0w{i}") for i in range(16)]
        states = [st]
        for s in range(R):
            rows = []
            for j in range(4):
                rows += self.row(*st[4 * j:4 * j + 4], mode, None if rots is None else rots[s][j], f"s{s}j{j}")
            st = [rows[ORDER[i]] for i in range(16)]
            states.append(st)
        return states

    def assign_word(self, w, v):
        return [(l if (v >> i) & 1 else -l) for i, l in enumerate(w)]


def lit_val(model_set, l):
    return (l in model_set) if l > 0 else (-l not in model_set)


def word_val(model_set, w):
    return sum(1 << i for i, l in enumerate(w) if lit_val(model_set, l))


def lm_possible_weight(al, be, ga, n=32):
    """Reference Lipmaa-Moriai xdp+ (returns weight or None if impossible)."""
    m = (1 << n) - 1
    sh = lambda x: (x << 1) & m
    eq = lambda x, y, z: (~(x ^ y) & ~(x ^ z)) & m
    if eq(sh(al), sh(be), sh(ga)) & (al ^ be ^ ga ^ sh(be)):
        return None
    return bin(~eq(al, be, ga) & (m >> 1)).count("1")


# ------------------------------------------------------- exact bit-blasted CNF
class BB:
    """Exact Tseitin bit-blasting of the V04_Y2 row (LSB first literals)."""

    def __init__(self):
        self.nv = 1
        self.cl = [[1]]
        self.T, self.F = 1, -1

    def new(self, n=32):
        v = list(range(self.nv + 1, self.nv + 1 + n))
        self.nv += n
        return v

    def const(self, c):
        return [self.T if (c >> i) & 1 else self.F for i in range(32)]

    def xor2(self, a, b):
        if a == self.F:
            return b
        if b == self.F:
            return a
        if a == self.T:
            return -b
        if b == self.T:
            return -a
        z = self.new(1)[0]
        self.cl += [[-a, -b, -z], [a, b, -z], [a, -b, z], [-a, b, z]]
        return z

    def maj(self, a, b, c):
        z = self.new(1)[0]
        self.cl += [[-a, -b, z], [-a, -c, z], [-b, -c, z], [a, b, -z], [a, c, -z], [b, c, -z]]
        return z

    def add(self, x, y, n=32):
        out, c = [], self.F
        for i in range(n):
            out.append(self.xor2(self.xor2(x[i], y[i]), c))
            if i < n - 1:
                c = self._carry(x[i], y[i], c)
        return out

    def _carry(self, a, b, c):
        lits = [a, b, c]
        if self.F in lits:
            o = [l for l in lits if l != self.F]
            if len(o) == 1:
                return self.F
            if len(o) == 0:
                return self.F
            return self.and2(*o)
        return self.maj(a, b, c)

    def and2(self, a, b):
        if a == self.T:
            return b
        if b == self.T:
            return a
        z = self.new(1)[0]
        self.cl += [[-z, a], [-z, b], [z, -a, -b]]
        return z

    def xorw(self, x, y):
        return [self.xor2(a, b) for a, b in zip(x, y)]

    def mulphi_top5(self, x):
        """bits 27..31 of (x * PHI) mod 2^32 (sum of shifted copies)."""
        acc = None
        for s in range(32):
            if (PHI >> s) & 1:
                sh = [self.F] * s + x[:32 - s]
                acc = sh if acc is None else self.add(acc, sh)
        return acc[27:32]

    def mux(self, s, a, b):           # s ? b : a
        z = self.new(1)[0]
        self.cl += [[s, -a, z], [s, a, -z], [-s, -b, z], [-s, b, -z]]
        return z

    def ror_var(self, x, idx5):
        for k in range(5):
            sh = 1 << k
            x = [self.mux(idx5[k], x[j], x[(j + sh) % 32]) for j in range(32)]
        return x

    @staticmethod
    def rev(x):
        return [x[8 * (3 - j // 8) + j % 8] for j in range(32)]

    def row(self, a, b, c, d, r, j):
        rc, k = self.const(rc_of(r, j)), self.const(k_of(r, j))
        u = self.add(d, c)
        i1 = self.mulphi_top5(self.add(u, rc))
        a2 = self.add(a, self.ror_var(self.add(u, k), i1))
        i2 = self.mulphi_top5(self.xorw(a2, rc))
        b2 = self.add(b, self.ror_var(self.add(self.add(a2, d), k), i2))
        c2 = self.add(self.add(c, self.rev(b2)), a2)
        i3 = self.mulphi_top5(self.xorw(c2, rc))
        d2 = self.xorw(d, self.ror_var(self.add(self.add(c2, a2), k), i3))
        return [a2, b2, c2, d2], [i1, i2, i3]

    def perm(self, w, R):
        idx = []
        for r in range(R - 1, -1, -1):
            rows, ii = [], []
            for j in range(4):
                o, i = self.row(*w[4 * j:4 * j + 4], r, j)
                rows += o
                ii.append(i)
            w = [rows[ORDER[i]] for i in range(16)]
            idx.append(ii)
        return w, idx

    def eqw(self, x, y):
        for a, b in zip(x, y):
            self.cl += [[-a, b], [a, -b]]

    def units(self, w, v):
        return [(l if (v >> i) & 1 else -l) for i, l in enumerate(w)]
