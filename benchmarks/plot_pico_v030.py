"""Regenerate the v0.3.0 vector figures from physical RP2040 timing records."""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "paper" / "figures" / "v030"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({
    "pdf.fonttype": 42, "font.size": 9,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.spines.left": False, "axes.spines.bottom": False,
    "axes.titleweight": "bold", "axes.axisbelow": True,
    "xtick.major.size": 0, "ytick.major.size": 0,
})
blue, orange, teal, purple, gray = "#164789", "#ac4310", "#007669", "#714595", "#6c7a89"


def read_placement(path):
    with path.open(encoding="utf-8-sig") as src:
        return {(r["variant"], r["profile"], r["func"], int(r["bytes"])): r
                for r in csv.DictReader(src)}


def read_168():
    with (ROOT / "benchmarks/rp2040_168.csv").open(encoding="utf-8-sig") as src:
        return {(r["implementation"], r["operation"], int(r["bytes"])): r
                for r in csv.DictReader(src)}


def save(fig, name):
    fig.savefig(OUT / (name + ".pdf"), metadata={"CreationDate": None})
    plt.close(fig)


def pipeline_v030():
    fig, ax = plt.subplots(figsize=(7.1, 2.44))
    ax.set_xlim(0, 7.1)
    ax.set_ylim(0, 2.44)
    ax.axis("off")
    fig.subplots_adjust(left=0, bottom=0, top=1, right=1)
    for j, (title, first, second, top) in enumerate([
            ("Initialize", "Pre-mix once", "71 · XOR key", "Profile, nonce, key"),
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
    save(fig, "packet-flow-v030")


def footprint_v030():
    d = read_placement(ROOT / "benchmarks/rp2040_v030.csv")
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 2.76), sharey=True)
    fig.subplots_adjust(left=.10, bottom=.22, right=.97, top=.75, wspace=.14)
    for ax, n in zip(axes, [8, 1024]):
        for mode, col, marker in [("cold_min", orange, "s"), ("warm_min", blue, "o")]:
            for prof, r, style in [("normal", 8, "-"), ("extra_safe", 12, "--")]:
                pair = [d[v, prof, "XIP-private", n] for v in ("Compact", "Fast")]
                x = [int(t["code_bytes"]) for t in pair]
                y = [int(t[mode]) / 1000 for t in pair]
                ax.plot(x, y, ls=style, marker=marker, color=col,
                        mfc=col if r == 8 else "white",
                        label=f"{mode[:4]} · {r} rounds", lw=1.5)
        ax.set_xticks(x, ["Small\n3,804 B", "Large\n6,340 B"])
        ax.set_xlim(3250, 6900)
        ax.set_title(f"{n:,} B payload (open_private)", loc="left", fontsize=9.8)
        ax.set_ylim(0, 115)
        ax.grid(axis="y", color="#dce1e6", lw=.6)
    axes[0].set_ylabel("Latency (kilocycles)")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=4,
               frameon=False, fontsize=8.1, columnspacing=1.3)
    save(fig, "footprint-v030")


def v030_vs_v020():
    d3 = read_placement(ROOT / "benchmarks/rp2040_v030.csv")
    d2 = read_placement(ROOT / "benchmarks/rp2040_v020.csv")
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 2.85))
    fig.subplots_adjust(left=.10, bottom=.19, right=.98, top=.78, wspace=.25)

    cats = ["Small 8", "Large 8", "Small 12", "Large 12"]
    keys = [("Compact", "normal"), ("Fast", "normal"), ("Compact", "extra_safe"), ("Fast", "extra_safe")]
    x = np.arange(len(cats))
    w = 0.34

    for ax, n, title in zip(axes, [8, 1024], ["8 B payload (warm XIP)", "1,024 B payload (warm XIP)"]):
        y2 = [int(d2[v, p, "XIP-private", n]["warm_min"]) / 1000 for v, p in keys]
        y3 = [int(d3[v, p, "XIP-private", n]["warm_min"]) / 1000 for v, p in keys]
        ax.grid(axis="y", color="#dce1e6", lw=.6)
        ax.bar(x - w/2, y2, w, color=gray, label="v0.2.0 (16 B tag)")
        ax.bar(x + w/2, y3, w, color=blue, label="v0.3.0 (32 B tag)")
        for i in range(len(cats)):
            pct = 100.0 * (y3[i] - y2[i]) / y2[i]
            ax.text(x[i] + w/2 + 0.03, y3[i] + max(y2) * 0.025, f"{pct:.0f}%",
                    ha="center", va="bottom", fontsize=7.2, color=blue, weight="bold")
        ax.set_xticks(x, cats, fontsize=8.4)
        ax.set_title(title, loc="left", fontsize=9.5)
        ax.set_ylim(0, max(y2) * 1.22)
    axes[0].set_ylabel("Warm cycles (kilocycles)")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=2, frameon=False, fontsize=8.6)
    save(fig, "v030-vs-v020")


def rates_v030():
    d3 = read_placement(ROOT / "benchmarks/rp2040_v030.csv")
    a = read_168()
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 3.04), sharey=True)
    fig.subplots_adjust(bottom=.18, top=.89, left=.245, right=.975, wspace=.13)
    labels = ["Small 8 (v0.3)", "Large 8 (v0.3)", "Small 12 (v0.3)", "Large 12 (v0.3)",
              "Ascon-AEAD128", "ChaCha20-Poly1305", "AES-256-GCM"]
    for ax, cache in zip(axes, ["cold", "warm"]):
        ax.set_title(cache.capitalize() + " XIP", loc="left", fontsize=10)
        ax.grid(axis="x", color="#e2e6eb", lw=.6)
        vals = [
            128000 / int(d3["Compact", "normal", "XIP-open", 1024][cache + "_min"]),
            128000 / int(d3["Fast", "normal", "XIP-open", 1024][cache + "_min"]),
            128000 / int(d3["Compact", "extra_safe", "XIP-open", 1024][cache + "_min"]),
            128000 / int(d3["Fast", "extra_safe", "XIP-open", 1024][cache + "_min"]),
            128000 / int(a["Ascon128", "open", 1024][cache + "_min"]),
            128000 / int(a["ChaChaPoly", "open", 1024][cache + "_min"]),
            128000 / int(a["AES256GCM", "open", 1024][cache + "_min"]),
        ]
        cols = [blue, blue, blue, blue, gray, gray, gray]
        for i, (rate, col) in enumerate(zip(vals, cols)):
            ax.barh(i, rate, color=col, height=.44)
            ax.text(rate + .045, i, f"{rate:.2f}", va="center", fontsize=8)
        ax.set_xlim(0, 2.05)
        ax.set_xticks([0, .5, 1.0, 1.5, 2.0])
        ax.set_xlabel("Payload rate (MB/s)")
        ax.set_yticks(range(7), labels)
        ax.set_ylim(6.6, -.6)
        ax.axhline(3.5, color="#9ba5ae", lw=.6)
    save(fig, "ordinary-open-v030")


if __name__ == "__main__":
    pipeline_v030()
    footprint_v030()
    v030_vs_v020()
    rates_v030()
    print("Generated 4 v0.3.0 figures in", OUT)
