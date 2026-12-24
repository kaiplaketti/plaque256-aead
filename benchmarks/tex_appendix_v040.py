"""Write or check the v0.4.0 paper appendix tables from benchmarks/rp2040_v040.csv.

  python3 -B benchmarks/tex_appendix_v040.py           # print the LaTeX block
  python3 -B benchmarks/tex_appendix_v040.py --check   # compare with the paper

The block sits between '% BEGIN RP2040 V040' and '% END RP2040 V040' in
paper/plaque256_v0.4.0.tex, in the format of the v0.3.0 paper appendix.
"""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "paper" / "plaque256_v0.4.0.tex"
PREAMBLE = r"""Each row combines one XIP and one SRAM record. Cold and Avg are
the XIP cold minimum and integer average in cycles. Common gives
the warm XIP minimum and average as well as both SRAM minima and
averages. All six values coincide at the recorded precision.
The last two columns give total RAM for XIP and SRAM placement.
Lengths, stack, workspace and RAM totals are bytes. Rates use the
warm minimum. Work and private denote \work{} and \priv{}."""


def fmt(x):
    return f"{int(x):,}"


def block():
    with (ROOT / "benchmarks/rp2040_v040.csv").open(encoding="ascii") as f:
        d = {(r["variant"], r["profile"], r["func"], int(r["bytes"])): r for r in csv.DictReader(f)}
    out = ["% BEGIN RP2040 V040"]
    for variant, title in (("Compact", "Small-code-size packet image"),
                           ("Fast", "Large-code-size packet image")):
        if variant == "Fast":
            out.append(r"\clearpage")
        out += [rf"\subsection{{{title}}}", PREAMBLE]
        for profile, head in (("normal", r"\code{normal} (8 rounds)"),
                              ("extra_safe", r"\xs{} (12 rounds)")):
            out += [rf"\subsubsection*{{{head}}}", r"\begin{center}\small",
                    r"\renewcommand{\arraystretch}{1.17}", r"\setlength{\tabcolsep}{4pt}",
                    r"\begin{tabular*}{\linewidth}{@{\extracolsep{\fill}}rlrrrrrrrr@{}}",
                    r"\toprule",
                    r"Bytes & Path & Cold & Avg & Common & MB/s & Stack & Work & XIP & SRAM\\",
                    r"\midrule"]
            for i, n in enumerate((0, 8, 64, 1024)):
                if i:
                    out.append(r"\addlinespace")
                for path in ("open", "work", "private"):
                    x = d[variant, profile, "XIP-" + path, n]
                    r = d[variant, profile, "RAM-" + path, n]
                    assert x["warm_min"] == x["warm_avg"] == r["warm_min"] == r["warm_avg"] \
                        == r["cold_min"] == r["cold_avg"], (variant, profile, path, n)
                    out.append(f"{fmt(n)} & {path} & {fmt(x['cold_min'])} & {fmt(x['cold_avg'])} & "
                               f"{fmt(x['warm_min'])} & {x['mb_s']} & {x['stack_bytes']} & "
                               f"{fmt(x['work_bytes'])} & {fmt(x['ram_total_bytes'])} & "
                               f"{fmt(r['ram_total_bytes'])} \\\\")
            out += [r"\bottomrule", r"\end{tabular*}", r"\end{center}"]
    out.append("% END RP2040 V040")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    text = block()
    if "--check" in sys.argv:
        paper = PAPER.read_text(encoding="utf-8")
        start = paper.index("% BEGIN RP2040 V040")
        end = paper.index("% END RP2040 V040") + len("% END RP2040 V040\n")
        if paper[start:end] != text:
            raise SystemExit("paper/plaque256_v0.4.0.tex appendix differs from rp2040_v040.csv")
        print("paper/plaque256_v0.4.0.tex: 96 RP2040 v0.4.0 records verified")
    else:
        sys.stdout.write(text)
