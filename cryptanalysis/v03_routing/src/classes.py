"""Routing permutation enumeration and classification for the v0.3 study.

A routing is a permutation pi of the 16 state words (i = 4*j + h, j row 0..3,
h column 0..3) applied every round as new[i] = old[pi[i]].
Requirements from the task:
  * multiplicative order exactly 8
  * P^4 = half swap: P^4(i) = i ^ 8 (swaps the two 8-word halves)
Conjugacy: renumbering rows by the dihedral group D4 of Z4 (8 elements,
sigma(j) = +/- j + b mod 4), applied to the row index only:
  C(4*j + h) = 4*sigma(j) + h,  pi' = C pi C^-1.
Activity model (word level, necessary condition): a row with >=1 active input
word activates all 4 of its output words; routing permutes actives.
Full activity in k rounds: every single-active-word start covers all 16 words
in <= k rounds.
"""

from itertools import permutations


def compose(p, q):
    """(p o q)[i] = p[q[i]]"""
    return [p[q[i]] for i in range(16)]


def order_of(p):
    ident = list(range(16))
    cur = list(p)
    for k in range(1, 17):
        if cur == ident:
            return k
        cur = compose(p, cur)
    raise ValueError("not a permutation?")


def d4_row_maps():
    """The 8 row renumberings sigma(j) = +/-j + b (mod 4) as full 16-index maps."""
    out = []
    for flip in (False, True):
        for b in range(4):
            def make(flip=flip, b=b):
                def sigma(j):
                    v = -j if flip else j
                    return (v + b) % 4
                return sigma
            sig = make()
            out.append([4 * sig(i // 4) + i % 4 for i in range(16)])
    return out


D4 = d4_row_maps()


def conjugate(pi, C):
    """pi' = C pi C^{-1}  (as index maps)."""
    Cinv = [0] * 16
    for i, v in enumerate(C):
        Cinv[v] = i
    return [C[pi[Cinv[i]]] for i in range(16)]


def enumerate_routings():
    """Constructive enumeration of all routings with ord(P)=8 and P^4 = half swap.

    Cycle structure is two 8-cycles; in each cycle opposite elements are
    tau-partners (i, i^8). Cycle A pinned at 0; count must be 80 640.
    """
    tau = lambda i: i ^ 8
    routings = []
    els = [i for i in range(16) if i not in (0, 8)]
    for a1 in els:
        for a2 in els:
            if a2 in (a1, tau(a1)):
                continue
            for a3 in els:
                if a3 in (a1, tau(a1), a2, tau(a2)):
                    continue
                # cycle A: 0 -> a1 -> a2 -> a3 -> 8 -> tau(a1) -> tau(a2) -> tau(a3) -> 0
                # pi as "value source": new[i] = old[pi[i]]; the position map
                # pos->src is the inverse of the cycle traversal.
                pos2nxt = {0: a1, a1: a2, a2: a3, a3: 8, 8: tau(a1),
                           tau(a1): tau(a2), tau(a2): tau(a3), tau(a3): 0}
                used = set(pos2nxt)
                rest = [i for i in range(16) if i not in used]
                # rest = 4 tau-pairs; cycle B: fix first element x0, choose
                # ordered b1,b2,b3 with partners forced at distance 4.
                x0 = rest[0]
                tx0 = tau(x0)
                rem = [e for e in rest[1:] if e != tx0]
                for b1 in rem:
                    for b2 in rem:
                        if b2 in (b1, tau(b1)):
                            continue
                        for b3 in rem:
                            if b3 in (b1, tau(b1), b2, tau(b2)):
                                continue
                            nxt = dict(pos2nxt)
                            nxt[x0] = b1
                            nxt[b1] = b2
                            nxt[b2] = b3
                            nxt[b3] = tau(x0)
                            nxt[tau(x0)] = tau(b1)
                            nxt[tau(b1)] = tau(b2)
                            nxt[tau(b2)] = tau(b3)
                            nxt[tau(b3)] = x0
                            assert len(nxt) == 16
                            # pi[i] = source of position i = nxt^{-1}(i)
                            pi = [0] * 16
                            for i, v in nxt.items():
                                pi[v] = i
                            routings.append(tuple(pi))
    return routings


def activity_rounds(pi, start):
    """Rounds needed for a single active word `start` to cover all 16 words."""
    active = {start}
    for r in range(1, 17):
        # rows: any active word activates its whole row
        rows = {w // 4 for w in active}
        act = set()
        for w in active:
            act.add(w)
        for j in rows:
            act.update(range(4 * j, 4 * j + 4))
        # routing: new[i] = old[pi[i]] -> active positions i where pi[i] active
        active = {i for i in range(16) if pi[i] in act}
        if len(active) == 16:
            return r
    return 99


def full_activity_rounds(pi):
    return max(activity_rounds(pi, w) for w in range(16))


def classify():
    routings = enumerate_routings()
    print(f"enumerated {len(routings)} routings (expect 80640)")
    assert len(routings) == len(set(routings))

    # sanity: order 8 and P^4 = half swap for all
    for pi in routings[:200]:
        pos2nxt = [pi.index(i) for i in range(16)]  # nxt[i] = position whose source... skip
    # check via cycle: pi defines new[i]=old[pi[i]]; P as map on positions:
    # element at position p moves to position q with pi[q] = p, i.e. q = pi^{-1}(p).
    def pos_map(pi):
        inv = [0] * 16
        for i, v in enumerate(pi):
            inv[v] = i
        return inv
    def check(pi):
        pm = pos_map(pi)
        cur = list(range(16))
        for k in range(1, 9):
            cur = [pm[cur[i]] for i in range(16)]
            if k == 4 and any(cur[i] != (i ^ 8) for i in range(16)):
                return False
            if k == 8 and cur != list(range(16)):
                return False
        return True
    assert all(check(pi) for pi in routings)

    # conjugacy classes
    classes = []
    seen = set()
    for pi in routings:
        if pi in seen:
            continue
        orb = set()
        rep = pi
        stack = [pi]
        while stack:
            p = stack.pop()
            if p in orb:
                continue
            orb.add(p)
            for C in D4:
                q = tuple(conjugate(list(p), C))
                if q not in orb:
                    stack.append(q)
        seen |= orb
        classes.append({"rep": pi, "size": len(orb)})

    print(f"conjugacy classes: {len(classes)} (expect ~1136 total)")

    fa3, fa4, other = [], [], []
    for c in classes:
        fa = full_activity_rounds(list(c["rep"]))
        c["full_activity"] = fa
        (fa3 if fa <= 3 else fa4 if fa == 4 else other).append(c)
    print(f"classes with full activity <=3 rounds: {len(fa3)} (expect ~568)")
    print(f"classes with full activity ==4 rounds : {len(fa4)}")
    print(f"classes with full activity >=5 rounds : {len(other)}")
    return routings, classes, fa3, fa4, other


if __name__ == "__main__":
    classify()
