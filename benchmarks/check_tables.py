"""Check published RP2040 tables against the recorded CSVs."""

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


def board_rows():
    """Validate all 96 physical measurements before combining identical timings."""
    with (ROOT / "benchmarks/rp2040_v020.csv").open(newline="", encoding="ascii") as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 96:
        raise ValueError("Expected 96 RP2040 records")
    index = {(r["variant"], r["profile"], r["func"], int(r["bytes"])): r for r in rows}
    for build, code, peak in (("Compact", 3932, 160), ("Fast", 6524, 168)):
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


def board_markdown():
    for build, profile, n, method, cold, avg, warm, rate, stack, work, xip, ram in board_rows():
        yield line(build, profile, n, method, cold, avg, warm, rate, stack, work, xip, ram)


def board_tex():
    for build, profile, *cells in board_rows():
        yield " & ".join(cells) + r" \\"


if __name__ == "__main__":
    expected = list(tables())
    for name in ("README.md", "SPEC.md"):
        lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
        for row in expected:
            if lines.count(row) != 1:
                raise ValueError(f"{name} expected exactly one row: {row}")
        print(f"{name}: 157/158 RP2040 tables match both CSVs")
    for name, fmt in (("README.md", board_markdown), ("paper/plaque256_v0.2.0.tex", board_tex)):
        lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
        start = next(i for i, x in enumerate(lines) if "BEGIN RP2040 V020" in x)
        end = next(i for i, x in enumerate(lines) if "END RP2040 V020" in x)
        actual = [x for x in lines[start:end] if x.startswith(("| Compact |", "| Fast |", "0 & ", "8 & ", "64 & ", "1,024 & "))]
        if actual != list(fmt()):
            raise ValueError(f"{name}: v0.2.0 table mismatch")
        print(f"{name}: 96 RP2040 records verified")
