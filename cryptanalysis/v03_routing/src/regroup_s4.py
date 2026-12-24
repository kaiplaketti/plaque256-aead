"""Regroup screened routing classes by the two-sided S4 row action.

Orbit of pi: { R1 o pi o R2 | R1, R2 in S4 }, with row maps
R(4*j+h) = 4*sigma(j)+h. Canonical form is the lexicographically
smallest valid member of that orbit. Screened D4-class representatives
that share a canonical form belong to one group.
"""
import json
import os
import sys
from collections import defaultdict
from itertools import permutations

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HERE = os.path.join(ROOT, "cryptanalysis", "v03_routing")
sys.path.insert(0, os.path.join(HERE, "src"))
from classes import compose


def order_of(p):
    ident = list(range(16))
    cur = list(p)
    for k in range(1, 61):
        if cur == ident:
            return k
        cur = compose(p, cur)
    return None

LOG = os.path.join(HERE, "logs", "screen_r4_zero.jsonl")
OUT = os.path.join(HERE, "logs", "top40_s4_canonical.json")
OLD = os.path.join(HERE, "logs", "top40_s4_groups.json")


def row_map(sigma):
    return [4 * sigma[i // 4] + (i % 4) for i in range(16)]


S4 = [row_map(sig) for sig in permutations(range(4))]


def half_swap_ok(pi):
    p2 = compose(pi, pi)
    return compose(p2, p2) == [i ^ 8 for i in range(16)]


def rows_spread(pi):
    dest = [0] * 16
    for i, src in enumerate(pi):
        dest[src] = i
    for j in range(4):
        if len({dest[4 * j + h] // 4 for h in range(4)}) < 2:
            return False
    return True


def is_valid(pi):
    pi = list(pi)
    return (
        sorted(pi) == list(range(16))
        and order_of(pi) == 8
        and half_swap_ok(pi)
        and rows_spread(pi)
    )


def orbit_r1_pi_r2(pi):
    pi = list(pi)
    seen = set()
    for R1 in S4:
        left = compose(R1, pi)
        for R2 in S4:
            seen.add(tuple(compose(left, R2)))
    return seen


def canonical(pi):
    valid = [p for p in orbit_r1_pi_r2(pi) if is_valid(p)]
    if not valid:
        raise ValueError(f"no valid orbit member for {pi}")
    return min(valid), len(valid), len(orbit_r1_pi_r2(pi))


def load_screened():
    rows = []
    with open(LOG) as f:
        for line in f:
            rec = json.loads(line)
            if rec.get("status") == "screened":
                rows.append(rec)
    return rows


def old_g2_g3_diagnosis(screened_set, g2, g3):
    """Reproduce the previous screened-set neighbour union and the two-sided orbit."""
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for pi in screened_set:
        pl = list(pi)
        for R in S4:
            for nxt in (tuple(compose(R, pl)), tuple(compose(pl, R))):
                if nxt in screened_set:
                    union(pi, nxt)

    orb2 = orbit_r1_pi_r2(g2)
    orb3 = orbit_r1_pi_r2(g3)
    screened_in_orb2 = sorted(p for p in orb2 if p in screened_set)
    # one-step neighbours of g2 that are screened
    neigh = []
    pl = list(g2)
    for R in S4:
        for nxt, kind in (
            (tuple(compose(R, pl)), "R∘π"),
            (tuple(compose(pl, R)), "π∘R"),
        ):
            if nxt in screened_set and nxt != tuple(g2):
                neigh.append((kind, list(nxt)))
    return {
        "old_same_group": find(tuple(g2)) == find(tuple(g3)),
        "same_two_sided_orbit": tuple(g3) in orb2 and orb2 == orb3,
        "g2_orbit": len(orb2),
        "g3_in_g2_orbit": tuple(g3) in orb2,
        "screened_members_of_g2_orbit": [list(p) for p in screened_in_orb2],
        "g2_screened_one_step_neighbours": neigh,
        "g3_is_one_step_screened_neighbour_of_g2": any(
            tuple(x[1]) == tuple(g3) for x in neigh
        ),
    }


def main():
    os.chdir(ROOT)
    screened = load_screened()
    print("screened", len(screened), flush=True)
    groups = defaultdict(list)
    canon_info = {}
    for rec in screened:
        pi = tuple(rec["pi_tab"])
        can, n_valid, n_orbit = canonical(pi)
        groups[can].append(rec)
        canon_info[pi] = {
            "canonical": list(can),
            "orbit": n_orbit,
            "valid": n_valid,
        }

    reps = []
    for can, members in groups.items():
        best = min(
            members,
            key=lambda r: (r["aggregate_median"], r["aggregate_max"], r["pi_tab"]),
        )
        reps.append({
            "canonical": list(can),
            "pi_tab": best["pi_tab"],
            "fa": best["fa"],
            "aggregate_median": best["aggregate_median"],
            "aggregate_min": best["aggregate_min"],
            "aggregate_max": best["aggregate_max"],
            "group_size_screened": len(members),
            "members": [
                {
                    "pi_tab": m["pi_tab"],
                    "fa": m["fa"],
                    "aggregate_median": m["aggregate_median"],
                    "aggregate_min": m["aggregate_min"],
                    "aggregate_max": m["aggregate_max"],
                }
                for m in sorted(
                    members,
                    key=lambda r: (r["aggregate_median"], r["pi_tab"]),
                )
            ],
        })
    reps.sort(key=lambda r: (r["aggregate_median"], r["aggregate_max"], r["pi_tab"]))

    old = json.load(open(OLD))
    g2 = old["top40"][1]["pi_tab"]
    g3 = old["top40"][2]["pi_tab"]
    screened_set = {tuple(r["pi_tab"]) for r in screened}
    diagnosis = old_g2_g3_diagnosis(screened_set, g2, g3)
    diagnosis["new_canonical_g2"] = canon_info[tuple(g2)]["canonical"]
    diagnosis["new_canonical_g3"] = canon_info[tuple(g3)]["canonical"]
    diagnosis["new_same_group"] = (
        diagnosis["new_canonical_g2"] == diagnosis["new_canonical_g3"]
    )

    payload = {
        "screened": len(screened),
        "groups": len(groups),
        "action": "R1 o pi o R2, R1,R2 row maps in S4",
        "canonical": "lexicographically smallest valid orbit member",
        "old_groups": old.get("groups"),
        "g2_g3": diagnosis,
        "top40": [
            {k: v for k, v in rec.items() if k != "members"} | {
                "members": rec["members"]
            }
            for rec in reps[:40]
        ],
        "id0": reps[0],
        "id1": reps[1],
    }
    with open(OUT, "w") as f:
        json.dump(payload, f, indent=2)

    print("groups", len(groups))
    print("g2_g3", json.dumps(diagnosis, indent=2))
    print("TOP40")
    for i, r in enumerate(reps[:40], 1):
        print(
            f"{i:2d} med={r['aggregate_median']} "
            f"range={r['aggregate_min']}-{r['aggregate_max']} "
            f"fa={r['fa']} group={r['group_size_screened']} "
            f"pi={r['pi_tab']} canon={r['canonical']}"
        )
    print("wrote", OUT)


if __name__ == "__main__":
    main()
