"""Render the DecBench comparison image for the 0.2.5 release.

Usage: python render_chart.py chart-data.json out.png
Style follows docs/assets/zword-vs-ghidra.png (launch chart): Zword red, others gray,
direct value labels on every bar, recessive axes, footnote with method.
"""
import json, sys, textwrap
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager

data = json.load(open(sys.argv[1], encoding="utf-8"))
out = sys.argv[2]

FONT = next((f for f in ("Segoe UI", "Noto Sans", "DejaVu Sans")
             if any(f == x.name for x in font_manager.fontManager.ttflist)), "DejaVu Sans")
plt.rcParams.update({"font.family": FONT})
RED, GRAY, INK, MUTED, GRID = "#E8240C", "#858C98", "#1F2328", "#6B7280", "#E5E7EB"

sets = data["sets"]
W, H = 14.0, 9.6
fig = plt.figure(figsize=(W, H), dpi=150, facecolor="white")

# Title, subtitle
fig.text(0.04, 0.955, f"{data['zword_label']} vs IDA Pro, Ghidra, Binary Ninja, angr and Kuna on DecBench",
         fontsize=22, fontweight="bold", color=INK, va="top")
fig.text(0.04, 0.905, "DecBench Union score measures the share of functions with a perfect match on at least one metric. Higher is better.",
         fontsize=11.5, color=MUTED, va="top")

# Hero tiles
assert all(max(s["scores"], key=s["scores"].get) == "Zword" for s in sets)
o0, o2 = sets[1]["scores"], sets[2]["scores"]
tiles = [
    ("1st", "of these six decompilers", "on all three DecBench sets"),
    (f"+{o0['Zword'] - o0['IDA Pro']:.1f}", "points over IDA Pro", "on unoptimized code"),
    (f"+{o2['Zword'] - o2['Ghidra']:.1f}", "points over Ghidra", "on optimized code"),
]
renderer = fig.canvas.get_renderer()
for i, (big, head, sub) in enumerate(tiles):
    x = 0.04 + i * 0.315
    t = fig.text(x, 0.835, big, fontsize=44, fontweight="bold", color=RED, va="top")
    bb = t.get_window_extent(renderer).transformed(fig.transFigure.inverted())
    off = bb.width + 0.015
    fig.text(x + off, 0.822, head, fontsize=15, fontweight="bold", color=INK, va="top")
    fig.text(x + off, 0.782, sub, fontsize=11, color=MUTED, va="top")

# Three panels
left0, width, gap, bottom, height = 0.105, 0.245, 0.075, 0.15, 0.5
for i, s in enumerate(sets):
    ax = fig.add_axes([left0 + i * (width + gap), bottom, width, height])
    items = sorted(s["scores"].items(), key=lambda kv: kv[1])
    names = [k for k, _ in items]
    vals = [v for _, v in items]
    colors = [RED if k == "Zword" else GRAY for k in names]
    ys = range(len(items))
    ax.barh(list(ys), vals, height=0.68, color=colors, edgecolor="white", linewidth=2)
    for y, (k, v) in zip(ys, items):
        is_z = k == "Zword"
        ax.text(v + 1.0, y, f"{v:.1f}%", va="center", fontsize=12.5 if is_z else 11.5,
                fontweight="bold" if is_z else "normal", color=INK if is_z else MUTED)
    ax.set_yticks(list(ys))
    ax.set_yticklabels(names, fontsize=12.5)
    for lbl in ax.get_yticklabels():
        if lbl.get_text() == "Zword":
            lbl.set_fontweight("bold"); lbl.set_color(INK)
        else:
            lbl.set_color("#374151")
    ax.set_xlim(0, 70)
    ax.set_xticks([0, 20, 40, 60])
    ax.set_xticklabels(["0%", "20%", "40%", "60%"], fontsize=10, color=MUTED)
    ax.grid(axis="x", color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(axis="y", length=0, pad=6)
    ax.tick_params(axis="x", length=0)
    ax.set_title(f"{s['name']}\n", fontsize=14, fontweight="bold", color=INK, loc="left", pad=2)
    ax.text(0, 1.02, s["detail"], transform=ax.transAxes, fontsize=11, color=MUTED)

# Footnote, wrapped to the measured width so no line runs past the right margin.
FOOTNOTE = ("Local run of the DecBench scorer (decbench.com), December 2026, under the rules of the other five tools' published results. "
            "The three metrics compare control flow (GED), variable types and exact bytes after recompilation. "
            "Not shown: other entries, AI agents among them, that score up to "
            + " and ".join(f"{v:.1f}% on {k}" for k, v in data["left_out_highest"].items()) + ". "
            "Percentage-point differences use the scores shown.")
RIGHT = 0.96
for columns in range(220, 60, -2):
    note = fig.text(0.04, 0.085, textwrap.fill(FOOTNOTE, columns), fontsize=9.5, color=MUTED, va="top",
                    linespacing=1.5)
    box = note.get_window_extent(renderer).transformed(fig.transFigure.inverted())
    if box.x1 <= RIGHT:
        break
    note.remove()
assert box.x1 <= RIGHT and box.y0 >= 0.005, (box.x1, box.y0)

if data.get("draft_note"):
    fig.text(0.5, 0.5, "DRAFT", fontsize=140, color=RED, alpha=0.08, ha="center", va="center",
             rotation=18, fontweight="bold")
    fig.text(0.96, 0.015, data["draft_note"], fontsize=9, color=RED, ha="right", va="bottom")

fig.savefig(out, dpi=150, facecolor="white", metadata={"Software": None}, pil_kwargs={"dpi": None})
print("wrote", out, FONT)
