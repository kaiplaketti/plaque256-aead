"""Post-hoc calibration of the V04_EXTRA_AUDIT.md word MILP trails (test 2).

Reads the class transition table written by `v04t_ddt table` (counts of
output class patterns per input class pattern, M exact, G a fresh uniform
difference) and the OPT trails of cryptanalysis/v04_extra/logs/milp.jsonl
(1to1 mode B, R = 4..6; gen R = 1, 2) and milp_gen600_posthoc.jsonl
(gen R = 2..6). For each trail it sums log2 P(out | in) over the active rows,
assuming independent rows and uniform G. A transition with count 0 uses
the 99 % upper bound 4.605 / N and the sum is then an upper bound ("<=").
This is a heuristic estimate of the trail probability in the class model,
not a bound on any differential: G is not uniform in a real trail, rows are
not independent, and many bit-level trails share one class trail.

Run: python3 cryptanalysis/v04_targeted/milp_calib.py <table> <milp.jsonl> <gen600.jsonl>
"""
import json, math, sys
from collections import defaultdict


def load_table(path):
    cnt = defaultdict(dict); tot = defaultdict(int)
    for line in open(path):
        if line.startswith("#"): continue
        i, o, c = line.split(); cnt[i][o] = int(c); tot[i] += int(c)
    return cnt, tot


def trail_log2(trail, cnt, tot):
    s, bound, zeros, rows = 0.0, False, 0, 0
    for step in trail:
        for rt in step["rows"]:
            io = rt.split("(")[0]
            i, o = io.split("->")
            if i == "....": continue
            rows += 1
            n = tot[i]; c = cnt[i].get(o, 0)
            if c == 0:
                s += math.log2(4.605 / n); bound = True; zeros += 1
            else:
                s += math.log2(c / n)
    return s, bound, zeros, rows


def main():
    table, milp, gen600 = sys.argv[1:4]
    cnt, tot = load_table(table)
    groups = defaultdict(list)
    for path, tag in ((milp, "60s"), (gen600, "600s")):
        for line in open(path):
            d = json.loads(line)
            if d.get("kind") != "cell" or d["status"] != "OPT": continue
            if d["mode"] == "1to1" and not (d["B"] and d["R"] >= 4): continue
            if d["mode"] == "gen" and tag == "60s" and d["R"] > 2: continue
            s, b, z, rows = trail_log2(d["trail"], cnt, tot)
            key = (d["mode"], d["R"], "B" if d["B"] else "A", tag)
            groups[key].append((s, b, z, rows, d["rows"], d["cancels"], d.get("i"), d.get("o")))
    print(f"table: {sum(tot.values())} samples over {len(tot)} input patterns "
          f"(N = {min(tot.values())} per pattern)")
    print("mode R  B  run  | trails | log2 P best (max)   | log2 P worst (min) | trails with a zero-count row")
    for key in sorted(groups, key=lambda k: (k[0], k[1], k[2], k[3])):
        g = groups[key]
        best = max(g, key=lambda t: t[0]); worst = min(g, key=lambda t: t[0])
        nb = sum(1 for t in g if t[1])
        fb = lambda t: f"{'<=' if t[1] else '  '}{t[0]:8.2f} ({t[4]}+{t[5]}c)"
        print(f"{key[0]:4s} {key[1]}  {key[2]}  {key[3]:4s} | {len(g):6d} | {fb(best):20s} | {fb(worst):19s} | {nb}")
        if key[0] == "1to1":
            print(f"      best 1to1 pair (i, o) = ({best[6]}, {best[7]})")


if __name__ == "__main__":
    main()
