"""PLAQUE-256 v0.4.0 round 5-6 battery, test B: deterministic miss-in-the-middle
model for impossible differentials of the locked V04_Y2 row with the g2_best
routing (SPEC.md section 2, ref/plaque256_ref.py).  PREREG.md section B.
SPDX-License-Identifier: MIT

XOR difference of every 32-bit word is tracked as (class, value, bit0):
  class Z   difference 0
        E   exact difference `value` (nonzero)
        N   nonzero, value unknown
        A   any (possibly zero)
  bit0      bit 0 of the difference as an affine GF(2) expression over fresh
            unknowns (int bitmask: bit 0 = constant, bit i >= 1 = unknown i).
Bit 0 is exact through + and - (no carry into bit 0) and ^; a rotation whose
argument or index changes, and rev32 (bit 0 of rev32(x) is x[24]) of a word that
is not exact, give a fresh unknown.  So c' = c + rev32(b') + a' gives
dc'[0] = dc[0] ^ db'[24] ^ da'[0] with db'[24] a fresh unknown unless b' is exact.

Rules (k and rc are constants, so they carry no difference):
  add/sub of terms:  all Z -> Z; only E(M) terms (M = 0x80000000) -> Z or E(M)
                     by parity; exactly one other term T plus any E(M): T = E(v)
                     -> N (x -> x + y is a bijection, and an XOR difference v != M
                     cannot become M after adding M terms); T = N -> N without E(M),
                     else A; T = A -> A; two or more other terms -> A.
                     Negation keeps Z, E(M), N, A and turns E(v != M) into N.
  ror32(x, idx):     idx unchanged (its source word has class Z): Z -> Z,
                     E(0xffffffff) -> itself, E/N -> N, A -> A; idx possibly
                     changed -> A.  bit 0 fresh unless the result is Z or E.
  xor:               Z ^ X = X; E(v) ^ E(w) = Z or E(v ^ w); otherwise A.
  rev32:             Z -> Z, E(v) -> E(rev32 v), N -> N, A -> A.
Forward row:  a' = a + ror(k+d+c, i1(d+c)), b' = b + ror(k+a'+d, i(a')),
              c' = c + rev32(b') + a', d' = d ^ ror(k+c'+a', i(c')).
Backward row: d = d' ^ ror(k+c'+a', i(c')), c = c' - rev32(b') - a',
              b = b' - ror(k+a'+d, i(a')), a = a' - ror(k+d+c, i1(d+c)).
Routing new[i] = old[ORDER[i]].  The model does not use round constants, so a
t-round forward state is the same for every R.

Patterns (408 each side): one word or two words active, all active words of
one type: N (nonzero, bit 0 unknown), E(0x80000000) or E(0x00000001).

A pair (input p, output q) is impossible for R rounds if, for some split
t = 1..R-1, the forward state F = fwd^t(p) and the backward state
B = bwd^(R-t)(q) contradict:
  - class: some word has Z on one side and E/N on the other, or E(v) vs E(w), v != w;
  - parity: the affine system F_i[0] = B_i[0] (i = 0..15) has no solution over
    GF(2) (with separate unknowns for the two sides).  Equivalently some word
    mask m is a constant relation on both sides with different constants.

Usage (from the repository root):
  python3 cryptanalysis/v04_round56/model.py search 3 4 5 6 7 > logs/model_search.txt
      also writes logs/model_spec.txt (patterns, used states, IDs) for idverify.c
"""
import sys
from itertools import combinations

ORDER = (7, 2, 8, 13, 11, 14, 4, 1, 15, 10, 0, 5, 3, 6, 12, 9)
M = 0x80000000
FULL = 0xFFFFFFFF
Zs = (0, 0, 0)
CN = "ZENA"


def rev32(x):
    return int.from_bytes(x.to_bytes(4, "little"), "big")


class Ctx:
    def __init__(self):
        self.n = 0

    def fresh(self):
        self.n += 1
        return 1 << self.n


def E(v):
    return (1, v, v & 1)


def add(terms):
    expr = 0
    nz = []
    for t in terms:
        expr ^= t[2]
        if t[0]:
            nz.append(t)
    if not nz:
        return Zs
    ems = sum(1 for t in nz if t[0] == 1 and t[1] == M)
    others = [t for t in nz if not (t[0] == 1 and t[1] == M)]
    if not others:
        return Zs if ems % 2 == 0 else (1, M, 0)
    if len(others) == 1:
        o = others[0]
        if o[0] == 1:
            return (2, 0, expr)
        if o[0] == 2:
            return (2, 0, expr) if ems == 0 else (3, 0, expr)
    return (3, 0, expr)


def neg(t):
    if t[0] == 1 and t[1] != M:
        return (2, 0, t[2])
    return t


def ror(arg, fixed, ctx):
    if fixed:
        if arg[0] == 0:
            return Zs
        if arg[0] == 1 and arg[1] == FULL:
            return arg
        return (2 if arg[0] in (1, 2) else 3, 0, ctx.fresh())
    return (3, 0, ctx.fresh())


def xor(s, t):
    if s[0] == 0:
        return t
    if t[0] == 0:
        return s
    if s[0] == 1 and t[0] == 1:
        v = s[1] ^ t[1]
        return Zs if v == 0 else E(v)
    return (3, 0, s[2] ^ t[2])


def rv(s, ctx):
    if s[0] == 0:
        return Zs
    if s[0] == 1:
        return E(rev32(s[1]))
    return (s[0], 0, ctx.fresh())


def row_fwd(a, b, c, d, ctx):
    sdc = add([d, c])
    a2 = add([a, ror(sdc, sdc[0] == 0, ctx)])
    b2 = add([b, ror(add([a2, d]), a2[0] == 0, ctx)])
    c2 = add([c, rv(b2, ctx), a2])
    d2 = xor(d, ror(add([c2, a2]), c2[0] == 0, ctx))
    return [a2, b2, c2, d2]


def row_bwd(a2, b2, c2, d2, ctx):
    d = xor(d2, ror(add([c2, a2]), c2[0] == 0, ctx))
    c = add([c2, neg(rv(b2, ctx)), neg(a2)])
    b = add([b2, neg(ror(add([a2, d]), a2[0] == 0, ctx))])
    sdc = add([d, c])
    a = add([a2, neg(ror(sdc, sdc[0] == 0, ctx))])
    return [a, b, c, d]


def round_fwd(s, ctx):
    rows = []
    for j in range(4):
        rows += row_fwd(*s[4 * j:4 * j + 4], ctx)
    return [rows[ORDER[i]] for i in range(16)]


def round_bwd(s, ctx):
    t = [None] * 16
    for i in range(16):
        t[ORDER[i]] = s[i]
    out = []
    for j in range(4):
        out += row_bwd(*t[4 * j:4 * j + 4], ctx)
    return out


def patterns():
    pats = []
    for typ in ("N", "M", "L"):
        for k in (1, 2):
            for ws in combinations(range(16), k):
                pats.append((typ, ws))
    return pats


def start_state(pat, ctx):
    typ, ws = pat
    s = [Zs] * 16
    for w in ws:
        s[w] = (2, 0, ctx.fresh()) if typ == "N" else E(M if typ == "M" else 1)
    return s


def relations(state):
    """basis of constant relations: list of 17-bit ints (word mask | const << 16)"""
    piv = {}
    rel = []
    for i, (_, _, e) in enumerate(state):
        vp, c, u = e >> 1, e & 1, 1 << i
        while vp:
            hb = vp.bit_length() - 1
            if hb not in piv:
                piv[hb] = (vp, c, u)
                break
            pv, pc, pu = piv[hb]
            vp ^= pv; c ^= pc; u ^= pu
        if not vp:
            rel.append(u | (c << 16))
    return canon(rel)


def canon(vecs):
    """reduced row echelon form of 17-bit vectors (pivot = highest mask bit);
    a vector with empty mask and constant 1 (an inconsistent side) is kept as 1 << 16"""
    red = []
    bad = False
    for v in vecs:
        for r in red:
            if (v >> ((r & 0xFFFF).bit_length() - 1)) & 1:
                v ^= r
        if v & 0xFFFF:
            p = (v & 0xFFFF).bit_length() - 1
            red = [r ^ v if (r >> p) & 1 else r for r in red]
            red.append(v)
        elif v:
            bad = True
    return tuple(sorted(red)) + ((1 << 16,) if bad else ())


def parity_conflict(rf, rb):
    """True if (0, 1) lies in span(rf + rb): some mask is a relation on both sides
    with different constants (a basis vector 1 << 16 alone would mean an
    inconsistent single side, which cannot happen for sound states)."""
    piv = {}
    for v in rf + rb:
        while v:
            hb = v.bit_length() - 1
            if hb not in piv:
                piv[hb] = v
                break
            v ^= piv[hb]
    t = 1 << 16
    while t:
        hb = t.bit_length() - 1
        if hb not in piv:
            return False
        t ^= piv[hb]
    return True


def class_conflict(F, B):
    for i in range(16):
        f, b = F[i], B[i]
        if (f[0] == 0 and b[0] in (1, 2)) or (b[0] == 0 and f[0] in (1, 2)):
            return f"class w{i} {CN[f[0]]}/{CN[b[0]]}"
        if f[0] == 1 and b[0] == 1 and f[1] != b[1]:
            return f"class w{i} E{f[1]:08x}/E{b[1]:08x}"
    return None


def sig(state):
    return (tuple((s[0], s[1]) for s in state), relations(state))


def fmt_state(sg):
    cls, rel = sg
    toks = []
    for c, v in cls:
        toks.append(f"E:{v:08x}" if c == 1 else CN[c])
    return " ".join(toks) + f" | {len(rel)} " + " ".join(f"{r & 0xFFFF:04x}:{r >> 16}" for r in rel)


def search(Rs, spec_path):
    pats = patterns()
    tmax = max(Rs) - 1
    fwd = {}   # (p, t) -> sig
    bwd = {}
    for pi, pat in enumerate(pats):
        cf = Ctx(); s = start_state(pat, cf)
        cb = Ctx(); u = start_state(pat, cb)
        for t in range(1, tmax + 1):
            s = round_fwd(s, cf); fwd[(pi, t)] = sig(s)
            u = round_bwd(u, cb); bwd[(pi, t)] = sig(u)
    # self-consistency: a single side must never be inconsistent
    for d in (fwd, bwd):
        for sg in d.values():
            assert (1 << 16) not in sg[1], "inconsistent single-side state"
    print(f"# model: {len(pats)} patterns, states fwd {len(set(fwd.values()))} unique, "
          f"bwd {len(set(bwd.values()))} unique (t = 1..{tmax})")
    for t in range(1, tmax + 1):
        nZ = [sum(1 for c, _ in fwd[(pi, t)][0] if c == 0) for pi in range(len(pats))]
        nA = [sum(1 for c, _ in fwd[(pi, t)][0] if c == 3) for pi in range(len(pats))]
        nr = [len(fwd[(pi, t)][1]) for pi in range(len(pats))]
        mZ = [sum(1 for c, _ in bwd[(pi, t)][0] if c == 0) for pi in range(len(pats))]
        mr = [len(bwd[(pi, t)][1]) for pi in range(len(pats))]
        print(f"# depth {t}: fwd Z words max {max(nZ)} mean {sum(nZ)/len(nZ):.2f}, A words min {min(nA)}, "
              f"parity relations max {max(nr)}; bwd Z words max {max(mZ)} mean {sum(mZ)/len(mZ):.2f}, "
              f"parity relations max {max(mr)}")
    cache = {}
    ids = {}     # (R, p, q) -> list of (t, reason)
    for R in Rs:
        for t in range(1, R):
            fs = {}
            for pi in range(len(pats)):
                fs.setdefault(fwd[(pi, t)], []).append(pi)
            bs = {}
            for qi in range(len(pats)):
                bs.setdefault(bwd[(qi, R - t)], []).append(qi)
            for sf, plist in fs.items():
                for sb, qlist in bs.items():
                    key = (sf, sb)
                    if key not in cache:
                        r = class_conflict([(c, v, 0) for c, v in sf[0]], [(c, v, 0) for c, v in sb[0]])
                        if r is None and parity_conflict(list(sf[1]), list(sb[1])):
                            r = "parity"
                        cache[key] = r
                    r = cache[key]
                    if r:
                        for p in plist:
                            for q in qlist:
                                ids.setdefault((R, p, q), []).append((t, r))
    used = set()
    with open(spec_path, "w") as f:
        for pi, (typ, ws) in enumerate(pats):
            f.write(f"P {pi} {typ} {len(ws)} {' '.join(map(str, ws))}\n")
        for (R, p, q), lst in sorted(ids.items()):
            t, r = lst[0]
            used.add(("F", p, t, R)); used.add(("B", q, R - t, 0))
            f.write(f"ID {R} {t} {p} {q} {r.replace(' ', '_')}\n")
        # forward states depend on the round constants of rounds R-1 .. R-t (empirical
        # check), backward states use rounds 0 .. s-1 for every R (written with R = 0)
        for d, p, t, R in sorted(used):
            sg = fwd[(p, t)] if d == "F" else bwd[(p, t)]
            f.write(f"S {d} {p} {t} {R} {fmt_state(sg)}\n")
    for R in Rs:
        sel = {k: v for k, v in ids.items() if k[0] == R}
        ncls = sum(1 for v in sel.values() if any(r != "parity" for _, r in v))
        npar = sum(1 for v in sel.values() if all(r == "parity" for _, r in v))
        splits = {}
        for v in sel.values():
            for t, _ in v:
                splits[t] = splits.get(t, 0) + 1
        bytype = {}
        for (_, p, q) in sel:
            k = (pats[p][0], len(pats[p][1]), pats[q][0], len(pats[q][1]))
            bytype[k] = bytype.get(k, 0) + 1
        print(f"R={R}: impossible (input, output) pairs {len(sel)} of {len(pats)**2} "
              f"(class {ncls}, parity only {npar}); by split t: {dict(sorted(splits.items()))}")
        for k, v in sorted(bytype.items()):
            print(f"  in {k[0]}x{k[1]} out {k[2]}x{k[3]}: {v}")
        for (R2, p, q), v in sorted(sel.items())[:20]:
            print(f"  e.g. in {pats[p][0]}{list(pats[p][1])} out {pats[q][0]}{list(pats[q][1])}: t={v[0][0]} {v[0][1]}")
    print(f"# states written for verification: {len(used)}; IDs {len(ids)}")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "search":
        search([int(x) for x in sys.argv[2:]], "cryptanalysis/v04_round56/logs/model_spec.txt")
    else:
        print(__doc__)
        sys.exit(2)
