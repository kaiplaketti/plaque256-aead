#!/usr/bin/env python3
"""Word-level truncated differential, cycle, and routing analysis for map119."""

from collections import deque

# Forward Boolean activity rule for one Feistel-style row update (a, b, c, d).
# a' = a ^ d ^ const; b' = b + L(a'); c' = c ^ b'; d' = d ^ L(c')
def row_active(mask):
    a, b, c, d = mask
    na = a or d
    nb = b or na
    nc = c or nb
    nd = d or nc
    return (na, nb, nc, nd)


def inv_row_active(mask):
    # Exact inverse: d = d' ^ L(c'); c = c' ^ b'; b = b' - L(a'); a = a' ^ d ^ const
    na, nb, nc, nd = mask
    od = nd or nc
    oc = nc or nb
    ob = nb or na
    oa = na or od
    return (oa, ob, oc, od)


def gf16_mul(x, y):
    # GF(2^4) modulo x^4 + x + 1 (0x13)
    z = 0
    while y:
        if y & 1:
            z ^= x
        x <<= 1
        if x & 0x10:
            x ^= 0x13
        y >>= 1
    return z


def build_routings():
    def idx(j, h):
        return 4 * j + h

    def coords(i):
        return divmod(i, 4)

    routings = {}
    # 1. Current map119 routing: P(j,h) = ((j+h)%4, (h+1)%4)
    routings["current_P"] = [idx((j + h) % 4, (h + 1) % 4) for j in range(4) for h in range(4)]

    # 2. Counter-rotating shear: P(j,h) = ((j-h)%4, (h-1)%4)
    routings["shear_neg"] = [idx((j - h) % 4, (h - 1) % 4) for j in range(4) for h in range(4)]

    # 3. Transpose-coupled rotation: P(j,h) = ((h+1)%4, (j+h)%4)
    routings["transpose_rot"] = [idx((h + 1) % 4, (j + h) % 4) for j in range(4) for h in range(4)]

    # 4. GF(2^4) primitive multiplier (alpha = 2, 15-cycle) with fixed XOR offset 1
    alpha_map = [gf16_mul(2, x) ^ 1 for x in range(16)]
    routings["gf16_alpha"] = alpha_map
    return routings


def cycles(perm):
    seen = set()
    lens = []
    for i in range(16):
        if i not in seen:
            cur, n = i, 0
            while cur not in seen:
                seen.add(cur)
                cur = perm[cur]
                n += 1
            lens.append(n)
    return sorted(lens)


def step_fwd(mask, perm):
    out = 0
    for j in range(4):
        m = tuple((mask >> (4 * j + h)) & 1 for h in range(4))
        nm = row_active(m)
        for h in range(4):
            if nm[h]:
                out |= 1 << perm[4 * j + h]
    return out


def step_inv(mask, perm):
    inv = [0] * 16
    for i, p in enumerate(perm):
        inv[p] = i
    out = 0
    for j in range(4):
        m = tuple((mask >> (4 * j + h)) & 1 for h in range(4))
        nm = inv_row_active(m)
        for h in range(4):
            if nm[h]:
                out |= 1 << inv[4 * j + h]
    return out


def analyze(name, perm):
    cyc = cycles(perm)
    p4 = [perm[perm[perm[perm[i]]]] for i in range(16)]
    p4_diag = all((p4[i] % 4) == (i % 4) for i in range(16))

    # Full-diffusion round for every single-word input
    full_rounds = []
    for start in range(16):
        mask = 1 << start
        r_full = None
        for r in range(1, 13):
            mask = step_fwd(mask, perm)
            if mask == 0xFFFF and r_full is None:
                r_full = r
        full_rounds.append(r_full)

    # BFS for shortest path reaching full state or a single specific word
    min_active_by_round = []
    frontier = {1 << i for i in range(16)}
    for r in range(1, 13):
        nxt = {step_fwd(m, perm) for m in frontier}
        min_active_by_round.append(min(bin(m).count("1") for m in nxt))
        frontier = nxt

    # Boomerang middle-round activity bound:
    # min over delta of popcount(F^{r1}(delta)) + popcount(B^{r2}(delta)) - 16 (overlap lower bound)
    best_boom = []
    for r1, r2 in [(4, 2), (5, 1), (6, 6), (3, 3)]:
        if r1 + r2 > 8 and r1 == 6:
            continue
        best_overlap = -1
        for i in range(16):
            f = 1 << i
            for _ in range(r1):
                f = step_fwd(f, perm)
            b = 1 << i
            for _ in range(r2):
                b = step_inv(b, perm)
            best_overlap = max(best_overlap, bin(f & b).count("1"))
        best_boom.append(f"{r1}+{r2}:{best_overlap}")

    print(f"\n=== {name} ===")
    print(f"  Cycles: {cyc} | order={__import__('math').lcm(*cyc)} | P^4 preserves column: {p4_diag}")
    print(f"  Full word diffusion (min..max rounds over 16 start words): {min(full_rounds)}..{max(full_rounds)}")
    print(f"  Min active words/round (single-word start, r=1..12): {min_active_by_round}")
    print(f"  Max forward/backward overlap (boomerang middle density): {', '.join(best_boom)}")


def current_p4_trail():
    perm = build_routings()["current_P"]
    print("\n=== P^4 structural alignment (current_P) ===")
    for r in range(1, 9):
        m = 1 << 0  # w0 = X[0,0]
        hist = []
        for _ in range(r):
            m = step_fwd(m, perm)
            hist.append(bin(m).count("1"))
        active = [f"w{i}" for i in range(16) if (m >> i) & 1]
        print(f"  r={r}: active={hist[-1]:2d} words -> {', '.join(active)}")
    p4 = [perm[perm[perm[perm[i]]]] for i in range(16)]
    print("  P^4 mapping:", [f"w{i}->w{p4[i]}" for i in range(16)])


if __name__ == "__main__":
    for name, perm in build_routings().items():
        analyze(name, perm)
    current_p4_trail()
