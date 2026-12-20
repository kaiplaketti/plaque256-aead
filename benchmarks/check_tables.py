"""Check both published RP2040 tables against the recorded CSVs."""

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


if __name__ == "__main__":
    expected = list(tables())
    for name in ("README.md", "SPEC.md"):
        lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
        for row in expected:
            if lines.count(row) != 1:
                raise ValueError(f"{name} expected exactly one row: {row}")
        print(f"{name}: 157/158 RP2040 tables match both CSVs")
