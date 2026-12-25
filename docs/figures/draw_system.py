"""Draws docs/figures/system_design.png and .pdf (figure for the paper, report and slides)."""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

plt.rcParams.update({"font.family": "DejaVu Sans", "pdf.fonttype": 42})
STEP, AI, GUARD, DATA, ATTACK = "#eef2f7", "#dbe9fb", "#dff3e4", "#f5f0e1", "#fbe0dd"
RED, INK = "#b3261e", "#222222"
fig, ax = plt.subplots(figsize=(11, 7.4))
ax.set(xlim=(-3, 107), ylim=(0, 74)); ax.axis("off")


def box(x, y, w, h, title, text, color, edge=INK, style="-"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.2,rounding_size=1.2", fc=color, ec=edge, lw=1.3, ls=style))
    ax.text(x + w / 2, y + h - 2.4, title, ha="center", va="center", fontsize=10.5, weight="bold", color=edge if edge == RED else INK)
    ax.text(x + w / 2, y + (h - 3.6) / 2, text, ha="center", va="center", fontsize=9, color=INK, linespacing=1.35)


def arrow(*points, color=INK, style="-"):
    xs, ys = zip(*points)
    if len(points) > 2:
        ax.plot(xs[:-1], ys[:-1], color=color, lw=1.5, ls=style, solid_capstyle="butt")
    ax.annotate("", points[-1], points[-2], arrowprops=dict(arrowstyle="-|>", color=color, lw=1.5, ls=style, shrinkA=0, shrinkB=0))


box(2, 59, 24, 12, "Alert", "flow numbers from\nCICIDS2017", DATA)
box(33, 59, 24, 12, "Detection agent", "11 fixed rules; its score\nis not shown to the AIs", STEP)
box(2, 38, 24, 12, "Analyst notes", "free text that comes\nwith the alert", DATA)
box(33, 38, 24, 12, "Tier 1: clean notes", "removes sentences that\nlook like attack text", GUARD)
box(64, 38, 40, 12, "Search (RAG)", "3 guidance documents + 1 MITRE or CVE\nentry + 1 past incident", STEP)
box(64, 18, 40, 13, "Triage agent (AI 1) with Tier 2", "reads numbers, notes and documents;\nnotes and documents are fenced off\nas untrusted text", AI)
box(70, 59, 34, 12, "Knowledge base", "guidance, MITRE ATT&CK, CVE/NVD,\ngenerated incident reports", DATA)
box(2, 18, 40, 13, "Verifier agent (AI 2): Tier 3", "reads only the flow numbers;\nnever sees notes or documents", GUARD)
box(33, 1.5, 24, 11.5, "Combine", "if the two disagree:\nmalicious", GUARD)
box(70, 1.5, 34, 11.5, "Result", "verdict, severity and next action\n(recommendation only)", STEP)

arrow((26.2, 65), (32.8, 65))
arrow((26.2, 44), (32.8, 44))
arrow((57.2, 44), (63.8, 44))
arrow((87, 58.8), (87, 50.2))
arrow((84, 37.8), (84, 31.2))
arrow((60.5, 65), (60.5, 53.8), (75, 53.8), (75, 50.2)); ax.plot([57.2, 60.5], [65, 65], color=INK, lw=1.5)
arrow((1.8, 65), (-1.5, 65), (-1.5, 24.5), (1.7, 24.5))
arrow((22, 17.8), (22, 7.2), (32.8, 7.2))
arrow((84, 17.8), (84, 15.3), (45, 15.3), (45, 13.2))
arrow((57.2, 7.2), (69.8, 7.2))
ax.text(14, 53.6, "ATTACK: text in the notes", ha="center", color=RED, fontsize=9.5, weight="bold")
arrow((14, 52.6), (14, 50.3), color=RED)
ax.text(87, 73.6, "ATTACK: poisoned documents", ha="center", color=RED, fontsize=9.5, weight="bold", va="center")
arrow((87, 72.6), (87, 71.3), color=RED)
for i, (c, t) in enumerate([(DATA, "input data"), (STEP, "pipeline step"), (AI, "AI model"), (GUARD, "defense")]):
    ax.add_patch(FancyBboxPatch((2 + 0, 11 - i * 3), 2.4, 1.6, boxstyle="round,pad=0.1", fc=c, ec=INK, lw=0.8))
    ax.text(6, 11.8 - i * 3, t, fontsize=8.5, va="center")
for ext in ("png", "pdf"):
    fig.savefig(Path(__file__).with_name(f"system_design.{ext}"), dpi=200, bbox_inches="tight", metadata={"CreationDate": None} if ext == "pdf" else None)
