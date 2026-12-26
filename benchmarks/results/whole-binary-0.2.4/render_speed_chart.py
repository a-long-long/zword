"""Render the Zword vs Kuna, Borer and Ghidra speed and memory image.

Usage: python render_speed_chart.py speed-chart-data.json out.png
Three headline tiles and the replay count, then one group of four bars per binary for wall time
and for peak memory, both on log axes.
"""
import json
import sys
import textwrap

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.ticker import FixedLocator, NullLocator

data = json.load(open(sys.argv[1], encoding="utf-8"))
out = sys.argv[2]

FONT = next((f for f in ("Segoe UI", "Noto Sans", "DejaVu Sans")
             if any(f == x.name for x in font_manager.fontManager.ttflist)), "DejaVu Sans")
plt.rcParams.update({"font.family": FONT})
INK, MUTED, GRID = "#1F2328", "#6B7280", "#E5E7EB"
TOOLS = [("ghidra", "Ghidra 12.2", "#9CA3AF"), ("kuna", "Kuna 1.1017", "#2563EB"),
         ("borer", "Borer 0.3", "#4B5563"),
         ("zword", "Zword 0.2.3", "#E8240C")]


def seconds(v):
    if v < 1:
        return f"{v * 1000:.0f} ms"
    if v < 10:
        return f"{v:.1f} s"
    if v < 60:
        return f"{v:.0f} s"
    return f"{v / 60:.1f} min"


def mib(v):
    return f"{v:.0f} MiB" if v < 1024 else f"{v / 1024:.1f} GiB"


rows = data["rows"]
fig = plt.figure(figsize=(14.0, 11.6), dpi=150, facecolor="white")
fig.text(0.04, 0.965, data["title"], fontsize=22, fontweight="bold", color=INK, va="top")
fig.text(0.04, 0.925, data["subtitle"], fontsize=12, color=MUTED, va="top")

for i, (big, head, sub) in enumerate(data["tiles"]):
    x = 0.04 + i * 0.315
    fig.text(x, 0.878, big, fontsize=40, fontweight="bold", color=TOOLS[-1][2], va="top")
    fig.text(x + 0.085, 0.872, head, fontsize=15, fontweight="bold", color=INK, va="top")
    fig.text(x + 0.085, 0.842, sub, fontsize=11, color=MUTED, va="top")


big, rest = data["replay"]
fig.text(0.04, 0.792, big, fontsize=17, fontweight="bold", color=TOOLS[-1][2], va="top")
fig.text(0.185, 0.789, rest, fontsize=12.5, color=INK, va="top")


def panel(rect, key, title, fmt, ticks, labels, names):
    ax = fig.add_axes(rect)
    low = ticks[0] * 0.3
    for r, row in enumerate(rows):
        for t, (tool, _, colour) in enumerate(TOOLS):
            y = -(r * 4.5 + t)
            value = row[f"{tool}_{key}"]
            ax.barh(y, value - low, left=low, height=0.92, color=colour)
            bold = tool == "zword"
            ax.text(value * 1.05, y, fmt(value), va="center", fontsize=10,
                    color=INK if bold else MUTED, fontweight="bold" if bold else "normal")
        if names:
            ax.text(low * 0.93, -(r * 4.5 + 1.5), row["name"], ha="right", va="center",
                    fontsize=12, color=INK)
    ax.set_xscale("log")
    ax.set_xlim(low, max(row[f"{t}_{key}"] for row in rows for t, _, _ in TOOLS) * 2.6)
    ax.set_ylim(-(len(rows) * 4.5 - 0.3), 1.2)
    ax.xaxis.set_major_locator(FixedLocator(ticks))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.set_xticklabels(labels, fontsize=10.5, color=MUTED)
    ax.set_yticks([])
    ax.grid(axis="x", color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)
    for side in ax.spines.values():
        side.set_visible(False)
    ax.set_title(title, fontsize=14.5, fontweight="bold", color=INK, loc="left", pad=10)


panel([0.20, 0.15, 0.36, 0.565], "wall", "Time to decompile everything (log scale)", seconds,
      [1, 10, 60, 600], ["1 s", "10 s", "1 min", "10 min"], True)
panel([0.64, 0.15, 0.32, 0.565], "rss", "Peak memory (log scale)", mib,
      [30, 100, 300, 1024, 3072], ["30 MiB", "100 MiB", "300 MiB", "1 GiB", "3 GiB"], False)

for i, (_, label, colour) in enumerate(reversed(TOOLS)):
    x = 0.05 + i * 0.14
    fig.patches.append(plt.Rectangle((x, 0.104), 0.014, 0.012, color=colour,
                                     transform=fig.transFigure))
    fig.text(x + 0.022, 0.110, label, fontsize=12.5, color=INK, va="center")
fig.text(0.04, 0.078, "\n".join(textwrap.wrap(data["footnote"], 190)), fontsize=9.5,
         color=MUTED, va="top", linespacing=1.5)
fig.savefig(out, facecolor="white", metadata={"Software": None})
print("wrote", out)
