"""Turn Pico serial logs into the RP2040 CSV and the benchmarks/BENCHMARKS.md tables (SPDX-License-Identifier: MIT).

  python3 -B benchmarks/pico_csv.py LOGDIR OUT.csv [OLD.csv]

LOGDIR holds compact_normal.txt, compact_extra_safe.txt, fast_normal.txt and
fast_extra_safe.txt from cryptanalysis/v04_m0/pico_measure.sh. Each image
contributes its first complete run: six VERIFY PASS lines, goals PASS and
'160 RESULT -> PASS'. The CSV has the columns of benchmarks/rp2040_v030.csv.
Markdown for benchmarks/BENCHMARKS.md goes to stdout; OLD.csv (optional) adds a warm XIP
open_private comparison against an earlier release.
"""
import csv
import re
import sys

IMAGES = (("compact", "Compact"), ("fast", "Fast"))
PROFILES = ("normal", "extra_safe")
PATHS = ("open", "work", "private")
COLS = ("variant,profile,code_bytes,context_bytes,func,bytes,cold_min,cold_avg,warm_min,"
        "warm_avg,stack_bytes,work_bytes,ram_total_bytes,mb_s").split(",")
ROW = re.compile(r"^(\S+)\s+(\d+) \|\s+(\d+)\s+(\d+) \|\s+(\d+)\s+(\d+) \|\s+(\d+)\s+(\d+)\s+(\d+) \| (\S+)$", re.M)


def first_run(path, variant, profile):
    text = open(path, encoding="utf-8", errors="replace").read().replace("\r", "")
    for block in text.split("=== 160 |")[1:]:
        if "160 RESULT -> PASS" not in block or "goals PASS" not in block:
            continue
        if block.count("VERIFY") != 6 or block.count(" PASS |") != 6:
            continue
        banner = re.search(r"^PLAQUE-256 (v\d+\.\d+\.\d+) (\S+) (\S+) \|", block, re.M)
        assert banner and banner.group(2) == profile and banner.group(3) == variant, path
        code, ctx = re.search(r"code=(\d+) B context=(\d+) B", block).groups()
        rows = ROW.findall(block)
        assert len(rows) == 24, (path, len(rows))
        peak = int(re.search(r"Peak stack=(\d+) B", block).group(1))
        return banner.group(1), code, ctx, rows, peak
    raise SystemExit(f"{path}: no complete PASS run")


def fmt(x):
    return f"{int(x):,}"


def main():
    logdir, out = sys.argv[1], sys.argv[2]
    old = {}
    if len(sys.argv) > 3:
        with open(sys.argv[3], newline="", encoding="ascii") as f:
            for r in csv.DictReader(f):
                old[r["variant"], r["profile"], r["func"], int(r["bytes"])] = r
    records, peaks, version = [], {}, set()
    for name, variant in IMAGES:
        for profile in PROFILES:
            ver, code, ctx, rows, peak = first_run(f"{logdir}/{name}_{profile}.txt", variant, profile)
            version.add(ver)
            peaks[variant, profile] = (int(code), peak)
            for func, n, cmin, cavg, wmin, wavg, stk, work, ram, mbs in rows:
                records.append(dict(zip(COLS, (variant, profile, code, ctx, func, n, cmin, cavg,
                                               wmin, wavg, stk, work, ram, mbs))))
    assert len(version) == 1 and len(records) == 96
    with open(out, "w", newline="", encoding="ascii") as f:
        w = csv.DictWriter(f, COLS, lineterminator="\n")
        w.writeheader()
        w.writerows(records)
    idx = {(r["variant"], r["profile"], r["func"], int(r["bytes"])): r for r in records}

    print(f"Firmware {version.pop()}, {len(records)} records -> {out}\n")
    print("| Build | Packet image | Peak stack | 1,024 B private normal | 1,024 B private extra_safe |")
    print("|---|---:|---:|---:|---:|")
    for _, variant in IMAGES:
        code, peak = peaks[variant, "normal"]
        assert peaks[variant, "extra_safe"] == (code, peak)
        speeds = [idx[variant, p, "XIP-private", 1024]["mb_s"] for p in PROFILES]
        print(f"| {variant} | {fmt(code)} B | {peak} B | {speeds[0]} MB/s | {speeds[1]} MB/s |")

    if old:
        print("\n| Build | Profile | 8 B | 64 B | 1,024 B |\n|---|---|---:|---:|---:|")
        for _, variant in reversed(IMAGES):
            for profile in PROFILES:
                cells = []
                for n in (8, 64, 1024):
                    a = int(old[variant, profile, "XIP-private", n]["warm_min"])
                    b = int(idx[variant, profile, "XIP-private", n]["warm_min"])
                    cells.append(f"{fmt(a)} → {fmt(b)} ({(b - a) / a * 100:+.1f} %)")
                print(f"| {variant} | {profile} | " + " | ".join(cells) + " |")

    print("\n| Build | Profile | B | Path | Cold min | Cold avg | Common cycles | MB/s "
          "| Stack | Work | XIP RAM | SRAM RAM |")
    print("|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for _, variant in IMAGES:
        for profile in PROFILES:
            for n in (0, 8, 64, 1024):
                for path in PATHS:
                    x = idx[variant, profile, "XIP-" + path, n]
                    r = idx[variant, profile, "RAM-" + path, n]
                    # "Common cycles": the warm XIP minimum equals the SRAM minimum.
                    assert x["warm_min"] == r["warm_min"], (variant, profile, path, n)
                    print(f"| {variant} | {profile} | {fmt(n)} | {path} | {fmt(x['cold_min'])} "
                          f"| {fmt(x['cold_avg'])} | {fmt(x['warm_min'])} | {x['mb_s']} "
                          f"| {x['stack_bytes']} | {fmt(x['work_bytes'])} "
                          f"| {fmt(x['ram_total_bytes'])} | {fmt(r['ram_total_bytes'])} |")


if __name__ == "__main__":
    main()
