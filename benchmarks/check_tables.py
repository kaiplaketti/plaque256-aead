"""Check published RP2040 tables against the recorded CSVs.

The README tables moved to benchmarks/BENCHMARKS.md; SPEC.md and the v0.2.0
paper are checked as before. The v0.4.0 table is checked against
benchmarks/rp2040_v040.csv (the v0.3.0 table is not checked)."""

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SIZES = (8, 64, 1024)


def load(number, keys, count):
    path = ROOT / f"benchmarks/rp2040_{number}.csv"
    with path.open(newline="", encoding="ascii") as f:
        rows = list(csv.DictReader(f))
    index = {tuple(r[k] for k in keys) + (int(r["bytes"]),): r for r in rows}
    if len(index) != len(rows) or len(index) != count:
        raise ValueError(f"{path.name}: missing or duplicate rows")
    for row in rows:
        hz = row.get("hz", row.get("clock_hz"))
        reps = row.get("repetitions", row.get("reps"))
        if hz != "125000000" or reps != "64":
            raise ValueError(f"{path.name}: measurement settings changed")
    return index


def line(*cells):
    return "| " + " | ".join(cells) + " |"


def tables():
    old = load(157, ("implementation", "operation"), 33)
    new = load(158, ("mode",), 24)
    for name, label in [
        ("155C-XIP", "PLAQUE-256 155C"),
        ("Ascon128", "Ascon-AEAD128, ascon-c ARMv6-M"),
        ("ChaChaPoly", "ChaCha20-Poly1305 IETF, Monocypher"),
        ("AES256GCM", "AES-256-GCM, BearSSL-based"),
    ]:
        times = []
        for n in SIZES:
            seal, op = [old[name, fn, n] for fn in ("seal", "open")]
            times.append(f"{int(seal['warm_min']):,} / {int(op['warm_min']):,}")
        yield line(label, *times, f"{int(seal['code_bytes']):,}")
    for mode, label in [
        ("157-open", "157 open, control"),
        ("XIP-open", "158 open"),
        ("XIP-work", "158 open_work"),
        ("XIP-private", "158 open_private"),
        ("AES256GCM", "AES-256-GCM"),
    ]:
        r = new[mode, 1024]
        times = [f"{int(new[mode, n]['warm_min']):,}" for n in SIZES]
        ratio = int(new["AES256GCM", 1024]["warm_min"]) / int(r["warm_min"])
        yield line(
            label, *times, f"{r['stack_written']} B", f"{int(r['work_bytes']):,} B", f"{ratio:.2f}×"
        )


BOARDS = {  # release: (build, packet image bytes, peak stack bytes)
    "v020": (("Compact", 3932, 160), ("Fast", 6524, 168)),
    "v040": (("Compact", 3884, 168), ("Fast", 6404, 168)),
}


def board_rows(release="v020"):
    """Validate all 96 physical measurements before combining identical timings."""
    with (ROOT / f"benchmarks/rp2040_{release}.csv").open(newline="", encoding="ascii") as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 96:
        raise ValueError("Expected 96 RP2040 records")
    index = {(r["variant"], r["profile"], r["func"], int(r["bytes"])): r for r in rows}
    for build, code, peak in BOARDS[release]:
        for profile in ("normal", "extra_safe"):
            for n in (0, *SIZES):
                for method in ("open", "work", "private"):
                    stack = peak - 8 * (method == "open")
                    work = n if method == "work" else 0
                    pair = []
                    for loc in ("XIP", "RAM"):
                        key = build, profile, loc + "-" + method, n
                        row = index[key]
                        total = 48 + stack + work + (code if loc == "RAM" else 0)
                        fields = ("code_bytes", "context_bytes", "stack_bytes", "work_bytes", "ram_total_bytes")
                        if tuple(int(row[k]) for k in fields) != (code, 48, stack, work, total):
                            raise ValueError(f"{key}: inconsistent memory accounting")
                        cold, avg, warm, mean = (int(row[k]) for k in
                                                 ("cold_min", "cold_avg", "warm_min", "warm_avg"))
                        if not (0 < cold <= avg and 0 < warm == mean):
                            raise ValueError(f"{key}: inconsistent timing")
                        if row["mb_s"] != f"{125*n/warm:.2f}":
                            raise ValueError(f"{key}: inconsistent MB/s")
                        pair.append((cold, avg, warm, mean))
                    cold, avg, warm, _ = pair[0]
                    if pair[1] != (warm,) * 4:
                        raise ValueError(f"{key}: SRAM requires a separate column")
                    yield (build, profile, f"{n:,}", method, f"{cold:,}", f"{avg:,}",
                           f"{warm:,}", row["mb_s"], str(stack), f"{work:,}",
                           f"{total-code:,}", f"{total:,}")


def board_markdown(release="v020"):
    for build, profile, n, method, cold, avg, warm, rate, stack, work, xip, ram in board_rows(release):
        yield line(build, profile, n, method, cold, avg, warm, rate, stack, work, xip, ram)


def board_tex():
    for build, profile, *cells in board_rows():
        yield " & ".join(cells) + r" \\"


if __name__ == "__main__":
    expected = list(tables())
    for name in ("benchmarks/BENCHMARKS.md", "SPEC.md"):
        lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
        for row in expected:
            if lines.count(row) != 1:
                raise ValueError(f"{name} expected exactly one row: {row}")
        print(f"{name}: 157/158 RP2040 tables match both CSVs")
    for name, fmt in (("benchmarks/BENCHMARKS.md", board_markdown), ("paper/plaque256_v0.2.0.tex", board_tex)):
        lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
        start = next(i for i, x in enumerate(lines) if "BEGIN RP2040 V020" in x)
        end = next(i for i, x in enumerate(lines) if "END RP2040 V020" in x)
        actual = [x for x in lines[start:end] if x.startswith(("| Compact |", "| Fast |", "0 & ", "8 & ", "64 & ", "1,024 & "))]
        if actual != list(fmt()):
            raise ValueError(f"{name}: v0.2.0 table mismatch")
        print(f"{name}: 96 RP2040 records verified")
    lines = (ROOT / "benchmarks/BENCHMARKS.md").read_text(encoding="utf-8").splitlines()
    start = next(i for i, x in enumerate(lines) if "BEGIN RP2040 V040" in x)
    end = next(i for i, x in enumerate(lines) if "END RP2040 V040" in x)
    actual = [x for x in lines[start:end] if x.startswith(("| Compact |", "| Fast |"))]
    if actual != list(board_markdown("v040")):
        raise ValueError("benchmarks/BENCHMARKS.md: v0.4.0 table mismatch")
    print("benchmarks/BENCHMARKS.md: 96 v0.4.0 RP2040 records verified (48 table rows)")

def check_sweep():
    base = load(168, ("implementation", "operation"), 103)
    folder = ROOT / "benchmarks"
    with (folder / "rp2040_169.csv").open(newline="", encoding="ascii") as f:
        rows = list(csv.DictReader(f))
    log = " ".join((folder / "rp2040_169.txt").read_text().split())
    tex = (ROOT / "paper/plaque256_v0.2.0.tex").read_text(encoding="utf-8")
    readme = (ROOT / "benchmarks/BENCHMARKS.md").read_text(encoding="utf-8")
    data = {}
    shared = 0
    for row in rows:
        key = row["implementation"], row["operation"], int(row["bytes"])
        if key in data:
            raise ValueError(f"Duplicate row {key}")
        fields = ("cold_min", "cold_avg", "warm_min", "warm_avg")
        cold, cold_avg, warm, warm_avg = (int(row[k]) for k in fields)
        if not (0 < cold <= cold_avg and 0 < warm <= warm_avg):
            raise ValueError(f"Invalid cycles at {key}")
        if key in base:
            shared += 1
            if any(row[k] != base[key][k] for k in fields[::2]):
                raise ValueError(f"Different minima at {key}")
        raw = "{} {} {} | {} {} | {} {} | {} {}".format(
            *key, *(row[k] for k in fields), row["stack_bytes"], row["work_bytes"])
        if raw not in log or row["status"] != "ok":
            raise ValueError(f"Log mismatch at {key}")
        data[key] = row
    if (len(rows), len(data), shared) != (528, 528, 48):
        raise ValueError("Unexpected coverage")
    if log.count("169 RESULT -> PASS") != 1 or "169 RESULT -> FAIL" in log:
        raise ValueError("Expected one passing run")
    if "RP2040 125000000 Hz | XIP | AAD=16 tag=16 | N=64 SysTick=2" not in log:
        raise ValueError("Unexpected measurement settings")
    for op in ("seal", "open", "open_work", "open_private"):
        ends, cells = [], []
        for r in ("8", "12"):
            for temp in ("cold", "warm"):
                col = temp + "_min"
                gains = {n: int(data["Compact"+r, op, n][col]) - int(data["Fast"+r, op, n][col])
                         for n in range(0, 1025, 32)}
                first = min(n for n, gain in gains.items() if gain > 0)
                summary = f"CROSS {r}r {op} {temp} first={first} stable={first}"
                if summary not in log or any(gains[n] <= 0 for n in gains if n >= first):
                    raise ValueError(summary)
                if temp == "cold":
                    ends.append(f"{first} B")
                    cells.extend([f"{first-32}--{first}", str(gains[first])])
                elif first:
                    raise ValueError("Warm crossover changed")
        if line(f"`{op}`", *ends) not in readme or " & ".join(cells) not in tex:
            raise ValueError(f"Crossover table mismatch for {op}")
    for name in ("Compact8", "Fast8", "Compact12", "Fast12", "Ascon128", "ChaChaPoly", "AES256GCM"):
        label = {"Ascon128": "Ascon-AEAD128", "ChaChaPoly": "ChaCha20-Poly1305",
                 "AES256GCM": "AES-256-GCM"}.get(name, name.replace("Compact", "Small image")
                 .replace("Fast", "Large image").replace("8", " / 8").replace("12", " / 12"))
        for cache in ("cold", "warm"):
            panel = tex.split(r"\textbf{" + cache.title() + " XIP}", 1)[1].split(r"\bottomrule", 1)[0]
            cells = [f"{int(base[name, op, n][cache + '_min']):,}"
                     for n in (8, 64, 1024) for op in ("seal", "open")]
            if label + " & " + " & ".join(cells) not in panel:
                raise ValueError(f"Comparison table mismatch for {name} ({cache})")
    print("168/169: 528 complete rows, 48 matched pairs, 16 crossover checks passed")


if __name__ == "__main__":
    check_sweep()
