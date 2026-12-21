"""Regenerate the vector figures from physical timing records."""
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "paper" / "figures"
OUT.mkdir(exist_ok=True)
plt.rcParams.update({"pdf.fonttype": 42, "font.size": 9, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.spines.left": False,
                     "axes.spines.bottom": False, "axes.titleweight": "bold",
                     "axes.axisbelow": True, "xtick.major.size": 0, "ytick.major.size": 0})
blue, orange, teal, purple = "#164789", "#ac4310", "#007669", "#714595"


def read(num):
    with (ROOT / f"benchmarks/rp2040_{num}.csv").open(encoding="utf-8-sig") as src:
        return {(r["implementation"], r["operation"], int(r["bytes"])): r
                for r in csv.DictReader(src)}


def save(fig, name):
    fig.savefig(OUT / (name + ".pdf"), metadata={"CreationDate": None})
    plt.close(fig)


def sweep():
    data = read(169)
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 2.92), sharey=True)
    fig.subplots_adjust(bottom=.22, top=.77, left=.10, right=.97, wspace=.12)
    lengths = range(0, 1025, 32)
    for ax, rounds in zip(axes, ["8", "12"]):
        ax.grid(axis="y", color="#dce1e6", lw=.6)
        ax.axhline(0, color="black", lw=.8)
        ax.set_title(rounds + " rounds", loc="left", fontsize=10)
        for op, col, style, marker in zip(["seal","open","open_work","open_private"],
                                         [blue, orange, purple, teal],
                                         ["-", "--", "-.", ":"], ["o","s","^","D"]):
            def values(build):
                return np.array([float(data[build+rounds,op,n]["cold_min"] or "nan")
                                 for n in lengths])
            gain = (values("Compact") - values("Fast")) / 1000
            ax.plot(lengths, gain, color=col, ls=style, lw=1.5, label=op,
                    marker=marker, ms=3, markevery=4)
        ax.set_xticks(range(0, 1025, 256))
        ax.set_xlim(-16, 1040)
        ax.set_xlabel("Payload (bytes)")
    axes[0].set_ylabel("Compact − Fast (kilocycles)")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=4, frameon=False)
    save(fig, "cold-crossover")


def rates():
    a = read(168)
    fig, axes = plt.subplots(1, 2, figsize=(7.1, 3.04), sharey=True)
    fig.subplots_adjust(bottom=.18, top=.89, left=.238, right=.975, wspace=.13)
    labels = ["Compact 8", "Fast 8", "Compact 12", "Fast 12", "Ascon-AEAD128",
              "ChaCha20-Poly1305", "AES-256-GCM"]
    names = ["Compact8","Fast8","Compact12","Fast12","Ascon128","ChaChaPoly","AES256GCM"]
    for ax, cache in zip(axes, ["cold", "warm"]):
        ax.set_title(cache.capitalize() + " XIP", loc="left", fontsize=10)
        ax.grid(axis="x", color="#e2e6eb", lw=.6)
        for i, name in enumerate(names):
            rate = 128000 / int(a[name,"open",1024][cache+"_min"])
            ax.barh(i,rate,color=blue,height=.44)
            ax.text(rate+.045,i,f"{rate:.2f}",va="center",fontsize=8)
        ax.set_xlim(0,1.94)
        ax.set_xticks([0,.5,1,1.5])
        ax.set_xlabel("Payload rate (MB/s)")
        ax.set_yticks(range(7),labels)
        ax.set_ylim(6.6,-.6)
        ax.axhline(3.5,color="#9ba5ae",lw=.6)
    save(fig, "ordinary-open")


def pipeline():
    fig, ax = plt.subplots(figsize=(7.1, 2.44))
    ax.set_xlim(0, 7.1)
    ax.set_ylim(0, 2.44)
    ax.axis("off")
    fig.subplots_adjust(left=0, bottom=0, top=1, right=1)
    for j, (title, first, second, top) in enumerate([
            ("Initialize", "Pre-mix once", "71, 72 · XOR key", "Profile, nonce, key"),
            ("Absorb AAD", "73 per full block", "Pad · 74", "Associated data"),
            ("Process data", "75 per full block", "Pad final block", "Message or ciphertext"),
            ("Finalize", "Key and lengths", "76, 77 · extract", "Key and lengths")]):
        x = .87 + j*1.78
        ax.text(x, 2.26, top, ha="center", fontsize=8.2, color="#26344b")
        ax.annotate("", (x,1.88), (x,2.18), arrowprops=dict(arrowstyle="->",color=blue))
        ax.add_patch(plt.Rectangle((x-.757,.88),1.514,1,ec=blue,fc="#eef4fd",lw=1))
        ax.text(x,1.61,title,ha="center",weight="bold",color=blue)
        ax.text(x,1.31,first,ha="center",fontsize=8.2)
        ax.text(x,1.06,second,ha="center",fontsize=8.2)
        if j<3:
            ax.annotate("",(x+1.04,1.38),(x+.74,1.38),arrowprops=dict(arrowstyle="->"))
    ax.annotate("",(5.94,.59),(5.94,.87),arrowprops=dict(arrowstyle="->",color=teal))
    ax.add_patch(plt.Rectangle((1.08,.04),4.93,.53,ec=teal,fc="#f0faf7"))
    ax.text(3.545,.24,"Seal: emit tag     /     Open: compare tag before accepting output",
            ha="center",color=teal,weight="bold",fontsize=8.1)
    save(fig,"packet-flow")


def footprint():
    a=read(168)
    fig, axes=plt.subplots(1,2,figsize=(7.1,2.76),sharey=True)
    fig.subplots_adjust(left=.1,bottom=.22,right=.97,top=.75,wspace=.14)
    for ax, n in zip(axes,[8,1024]):
        for k,(mode,col,marker) in enumerate([("cold_min",orange,"s"),("warm_min",blue,"o")]):
            for r,style in [(8,"-"),(12,"--")]:
                pair=[a[x+str(r),"seal",n] for x in ("Compact","Fast")]
                x=[int(t["code_bytes"]) for t in pair]
                y=[int(t[mode])/1000 for t in pair]
                ax.plot(x,y,ls=style,marker=marker,color=col,mfc=col if r==8 else "white",
                        label=f"{mode[:4]} · {r} rounds",lw=1.5)
        ax.set_xticks(x,["Compact\n3,932 B","Fast\n6,524 B"])
        ax.set_xlim(3370,7090)
        ax.set_title(f"{n:,} B payload",loc="left",fontsize=10)
        ax.set_ylim(0,125)
        ax.grid(axis="y",color="#dce1e6",lw=.6)
    axes[0].set_ylabel("Seal (kilocycles)")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=4,
               frameon=False,fontsize=8.1,columnspacing=1.3)
    save(fig,"footprint")


if __name__ == "__main__":
    pipeline()
    footprint()
    sweep()
    rates()
