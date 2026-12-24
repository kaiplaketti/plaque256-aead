"""Regenerate the v0.4.0 vector figures from physical RP2040 timing records.

Inputs: benchmarks/rp2040_v040.csv (v0.4.0), benchmarks/rp2040_v030.csv
(v0.3.0) and benchmarks/rp2040_168.csv (same-board comparators). Output:
paper/figures/v040/*.pdf. Style follows benchmarks/plot_pico_v030.py.
"""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "paper" / "figures" / "v040"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({
    "pdf.fonttype": 42, "font.size": 9,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.spines.left": False, "axes.spines.bottom": False,
    "axes.titleweight": "bold", "axes.axisbelow": True,
    "xtick.major.size": 0, "ytick.major.size": 0,
})
blue, orange, teal, purple, gray = "#164789", "#ac4310", "#007669", "#714595", "#6c7a89"


def read_placement(name):
    with (ROOT / "benchmarks" / name).open(encoding="utf-8-sig") as src:
        return {(r["variant"], r["profile"], r["func"], int(r["bytes"])): r
                for r in csv.DictReader(src)}


def read_168():
    with (ROOT / "benchmarks/rp2040_168.csv").open(encoding="utf-8-sig") as src:
        return {(r["implementation"], r["operation"], int(r["bytes"])): r
                for r in csv.DictReader(src)}


def save(fig, name):
    fig.savefig(OUT / (name + ".pdf"), metadata={"CreationDate": None})
    plt.close(fig)


def pipeline_v040():
    fig, ax = plt.subplots(figsize=(7.1, 2.44))
    ax.set_xlim(0, 7.1)
    ax.set_ylim(0, 2.44)
    ax.axis("off")
    fig.subplots_adjust(left=0, bottom=0, top=1, right=1)
    for j, (title, first, second, top) in enumerate([
            ("Initialize", "PLQ4 · pre-mix once", "71 · XOR key", "Profile, nonce, key"),
            ("Absorb AAD", "73 per full block", "Pad · 74", "Associated data"),
            ("Process data", "75 per full block", "Pad final block", "Message or ciphertext"),
            ("Finalize", "Key and lengths", "76 · 32 B tag", "Key and lengths")]):
        x = .87 + j * 1.78
        ax.text(x, 2.26, top, ha="center", fontsize=8.2, color="#26344b")
        ax.annotate("", (x, 1.88), (x, 2.18), arrowprops=dict(arrowstyle="->", color=blue))
        ax.add_patch(plt.Rectangle((x - .757, .88), 1.514, 1, ec=blue, fc="#eef4fd", lw=1))
        ax.text(x, 1.61, title, ha="center", weight="bold", color=blue)
        ax.text(x, 1.31, first, ha="center", fontsize=8.2)
        ax.text(x, 1.06, second, ha="center", fontsize=8.2)
        if j < 3:
            ax.annotate("", (x + 1.04, 1.38), (x + .74, 1.38), arrowprops=dict(arrowstyle="->"))
    ax.annotate("", (5.94, .59), (5.94, .87), arrowprops=dict(arrowstyle="->", color=teal))
    ax.add_patch(plt.Rectangle((1.08, .04), 4.93, .53, ec=teal, fc="#f0faf7"))
    ax.text(3.545, .24, "Seal: emit 32 B tag     /     Open: compare 32 B tag before accepting output",
            ha="center", color=teal, weight="bold", fontsize=8.0)
    save(fig, "packet-flow-v040")


def footprint_v040():
    d = read_placement("rp2040_v040.csv")
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 2.76), sharey=True)
    fig.subplots_adjust(left=.10, bottom=.22, right=.97, top=.75, wspace=.14)
    top = max(int(r["cold_min"]) for k, r in d.items() if k[2] == "XIP-private") / 1000
    for ax, n in zip(axes, [8, 1024]):
        for mode, col, marker in [("cold_min", orange, "s"), ("warm_min", blue, "o")]:
            for prof, r, style in [("normal", 8, "-"), ("extra_safe", 12, "--")]:
                pair = [d[v, prof, "XIP-private", n] for v in ("Compact", "Fast")]
                x = [int(t["code_bytes"]) for t in pair]
                y = [int(t[mode]) / 1000 for t in pair]
                ax.plot(x, y, ls=style, marker=marker, color=col,
                        mfc=col if r == 8 else "white",
                        label=f"{mode[:4]} · {r} rounds", lw=1.5)
        ax.set_xticks(x, [f"Small\n{x[0]:,} B", f"Large\n{x[1]:,} B"])
        ax.set_xlim(3250, 6900)
        ax.set_title(f"{n:,} B payload (open_private)", loc="left", fontsize=9.8)
        ax.set_ylim(0, top * 1.1)
        ax.grid(axis="y", color="#dce1e6", lw=.6)
    axes[0].set_ylabel("Latency (kilocycles)")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=4,
               frameon=False, fontsize=8.1, columnspacing=1.3)
    save(fig, "footprint-v040")


def v040_vs_v030():
    d4 = read_placement("rp2040_v040.csv")
    d3 = read_placement("rp2040_v030.csv")
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 2.85))
    fig.subplots_adjust(left=.10, bottom=.19, right=.98, top=.78, wspace=.25)
    cats = ["Small 8", "Large 8", "Small 12", "Large 12"]
    keys = [("Compact", "normal"), ("Fast", "normal"), ("Compact", "extra_safe"), ("Fast", "extra_safe")]
    x = np.arange(len(cats))
    w = 0.34
    for ax, n, title in zip(axes, [8, 1024], ["8 B payload (warm XIP)", "1,024 B payload (warm XIP)"]):
        y3 = [int(d3[v, p, "XIP-private", n]["warm_min"]) / 1000 for v, p in keys]
        y4 = [int(d4[v, p, "XIP-private", n]["warm_min"]) / 1000 for v, p in keys]
        ax.grid(axis="y", color="#dce1e6", lw=.6)
        ax.bar(x - w/2, y3, w, color=gray, label="v0.3.0 row")
        ax.bar(x + w/2, y4, w, color=blue, label="v0.4.0 row (V04_Y2)")
        for i in range(len(cats)):
            pct = 100.0 * (y4[i] - y3[i]) / y3[i]
            ax.text(x[i] + w/2 + 0.03, y4[i] + max(y4) * 0.025, f"+{pct:.0f}%",
                    ha="center", va="bottom", fontsize=7.2, color=blue, weight="bold")
        ax.set_xticks(x, cats, fontsize=8.4)
        ax.set_title(title, loc="left", fontsize=9.5)
        ax.set_ylim(0, max(y4) * 1.22)
    axes[0].set_ylabel("Warm cycles (kilocycles)")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=2, frameon=False, fontsize=8.6)
    save(fig, "v040-vs-v030")


def rates_v040():
    d4 = read_placement("rp2040_v040.csv")
    a = read_168()
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 3.5), sharey=True)
    fig.subplots_adjust(bottom=.16, top=.90, left=.27, right=.975, wspace=.13)
    rows = [("Small 8, open", "Compact", "normal", "XIP-open"),
            ("Large 8, open", "Fast", "normal", "XIP-open"),
            ("Small 12, open", "Compact", "extra_safe", "XIP-open"),
            ("Large 12, open", "Fast", "extra_safe", "XIP-open"),
            ("Large 8, open_private", "Fast", "normal", "XIP-private"),
            ("Large 12, open_private", "Fast", "extra_safe", "XIP-private")]
    rivals = [("Ascon-AEAD128, open", "Ascon128"), ("ChaCha20-Poly1305, open", "ChaChaPoly"),
              ("AES-256-GCM, open", "AES256GCM")]
    labels = [r[0] for r in rows] + [r[0] for r in rivals]
    hi = 0.0
    for ax, cache in zip(axes, ["cold", "warm"]):
        ax.set_title(cache.capitalize() + " XIP", loc="left", fontsize=10)
        ax.grid(axis="x", color="#e2e6eb", lw=.6)
        vals = [128000 / int(d4[v, p, f, 1024][cache + "_min"]) for _, v, p, f in rows]
        vals += [128000 / int(a[impl, "open", 1024][cache + "_min"]) for _, impl in rivals]
        cols = [blue] * 4 + [teal] * 2 + [gray] * 3
        hi = max(hi, max(vals))
        for i, (rate, col) in enumerate(zip(vals, cols)):
            ax.barh(i, rate, color=col, height=.44)
            ax.text(rate + .045, i, f"{rate:.2f}", va="center", fontsize=8)
        ax.set_xlabel("Payload rate (MB/s)")
        ax.set_yticks(range(len(labels)), labels)
        ax.set_ylim(len(labels) - .4, -.6)
        ax.axhline(5.5, color="#9ba5ae", lw=.6)
    for ax in axes:
        ax.set_xlim(0, np.ceil(hi * 1.15 * 2) / 2)
    save(fig, "ordinary-open-v040")


if __name__ == "__main__":
    pipeline_v040()
    footprint_v040()
    v040_vs_v030()
    rates_v040()
    print("Generated 4 v0.4.0 figures in", OUT)
