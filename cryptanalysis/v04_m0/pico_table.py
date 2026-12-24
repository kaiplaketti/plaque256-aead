"""Summarise Pico serial logs from pico_measure.sh (SPDX-License-Identifier: MIT).

  python3 cryptanalysis/v04_m0/pico_table.py LOGDIR NAME...

Only runs that end in '160 RESULT -> PASS' count. For each function and
length the minimum warm cycle count over those runs is printed, with the
spread of warm minima across runs, the stack watermark and the image size.
"""
import collections
import re
import sys

logdir, names = sys.argv[1], sys.argv[2:]
print("name,variant,image_bytes,func,bytes,warm_min,warm_min_max_over_runs,stack_bytes,runs")
for name in names:
    t = open(f"{logdir}/{name}.txt", encoding="utf-8", errors="replace").read().replace("\r", "")
    blocks = [b for b in t.split("=== 160 |")[1:] if "160 RESULT -> PASS" in b]
    variant = re.search(r"^PLAQUE-256 v0\.\d\.\d (.*?) \|", blocks[0], re.M).group(1) if blocks else "?"
    image = re.search(r"kernel=(\d+) B", blocks[0]).group(1) if blocks else "?"
    runs = collections.defaultdict(list)
    for b in blocks:
        assert b.count("VERIFY") == 6 and b.count(" PASS |") == 6 and "goals PASS" in b, name
        for m in re.finditer(r"^(\S+)\s+(\d+) \|\s+(\d+)\s+(\d+) \|\s+(\d+)\s+(\d+) \|\s+(\d+)", b, re.M):
            runs[m.group(1), int(m.group(2))].append((int(m.group(5)), int(m.group(7))))
    for (f, n), v in sorted(runs.items(), key=lambda k: (k[0][1], k[0][0])):
        print(f"{name},{variant},{image},{f},{n},{min(x[0] for x in v)},{max(x[0] for x in v)},"
              f"{max(x[1] for x in v)},{len(v)}")
