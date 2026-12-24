"""Select class representatives for the r4 screen.

Screen set: D4 (8 element row-renumbering) conjugacy class reps of routings
with loose word-level full activity <= 3 rounds; FA == 4 list kept separately.
Outputs logs/classes.json with reps, sizes, FA values.
"""
import json, sys
sys.path.insert(0, "cryptanalysis/v03_routing/src")
from classes import enumerate_routings, D4, conjugate

def activity_rounds(pi, start):
    act = 1 << start
    for r in range(1, 17):
        rows = {w // 4 for w in range(16) if act >> w & 1}
        nxt = 0
        for j in rows:
            for o in range(4):
                nxt |= 1 << (4 * j + o)
        act = 0
        for i in range(16):
            if nxt >> pi[i] & 1:
                act |= 1 << i
        if act == 0xFFFF:
            return r
    return 99

def full_activity(pi):
    return max(activity_rounds(pi, w) for w in range(16))

def main():
    routings = enumerate_routings()
    fa = {}
    for pi in routings:
        fa[pi] = full_activity(list(pi))
    seen = set()
    classes = []
    for pi in routings:
        if pi in seen:
            continue
        orb = set()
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
        classes.append({"rep": list(pi), "size": len(orb),
                        "fa": fa[pi]})
    fa3 = [c for c in classes if c["fa"] <= 3]
    fa4 = [c for c in classes if c["fa"] == 4]
    other = [c for c in classes if c["fa"] > 4]
    from ref import pi_tab_current, PI_CAND1
    def find(pi):
        return fa.get(tuple(pi))
    out = {
        "total_routings": len(routings),
        "total_classes": len(classes),
        "fa3_classes": len(fa3),
        "fa4_classes": len(fa4),
        "other_classes": len(other),
        "fa3_reps": sorted(fa3, key=lambda c: c["rep"]),
        "fa4_reps": sorted(fa4, key=lambda c: c["rep"]),
        "current_fa": find(pi_tab_current()),
        "cand1_fa": find(PI_CAND1),
    }
    with open("cryptanalysis/v03_routing/logs/classes.json", "w") as f:
        json.dump(out, f)
    print("total routings:", len(routings), "classes:", len(classes))
    print("FA<=3 classes:", len(fa3), " FA==4 classes:", len(fa4), " other:", len(other))
    print("current FA:", out["current_fa"], " cand1 FA:", out["cand1_fa"])

if __name__ == "__main__":
    main()
