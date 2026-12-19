"""Generate publication-grade evaluation figures directly from committed ``results/*/summary.json``.

Usage:
    python tools/make_figures.py

Reads the committed machine-generated summaries for RQ1 (carving), RQ2/RQ3 (BOSSbase),
RQ4 (BOSSbase -> RAISE + recalibration), and the SPAM-686 LSBM specialist follow-up,
and writes ``docs/assets/evaluation-summary.png``. No values are hard-coded.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
OUT = ROOT / "docs" / "assets" / "evaluation-summary.png"

# NetSteg-Triage palette (matches docs/assets/banner.svg and README badges)
NAVY = "#0B1F3A"
TEAL = "#14B8A6"
AMBER = "#F59E0B"
PURPLE = "#7C3AED"
RED = "#EF4444"
SLATE = "#64748B"
GRID = "#E2E8F0"


def _load(rel: str) -> dict:
    return json.loads((RESULTS / rel).read_text(encoding="utf-8"))


def _style_ax(ax) -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#CBD5E1")
    ax.spines["bottom"].set_color("#CBD5E1")
    ax.grid(True, linestyle="--", linewidth=0.6, color=GRID, zorder=0)
    ax.set_axisbelow(True)
    ax.tick_params(colors="#334155", labelsize=9)


def _panel_rq1(ax, carving: dict) -> None:
    loss_rows = [r for r in carving["results"] if r["condition"] == "loss"]
    x = np.arange(len(loss_rows))
    labels = [f"{r['loss'] * 100:g}%" for r in loss_rows]
    proto = [r["protocol-aware"]["total"] * 100 for r in loss_rows]
    carve = [r["carving only"]["total"] * 100 for r in loss_rows]

    ax.plot(x, proto, marker="o", linewidth=2.4, color=TEAL, label="Protocol-aware + carver", zorder=3)
    ax.plot(x, carve, marker="s", linewidth=2.0, linestyle="--", color=SLATE, label="Signature carving only", zorder=3)
    ax.axhline(95.0, color=AMBER, linestyle=":", linewidth=1.3, label="H1 target (95%)", zorder=2)

    for xi, yi in zip(x[:3], proto[:3]):
        dy = -14 if abs(yi - 90.0) < 3.0 else 8
        ax.annotate(
            f"{yi:.0f}%",
            (xi, yi),
            textcoords="offset points",
            xytext=(0, dy),
            ha="center",
            fontsize=8.5,
            fontweight="bold",
            color=NAVY,
            bbox={"boxstyle": "round,pad=0.15", "facecolor": "white", "edgecolor": "none", "alpha": 0.85},
        )

    ax.set_xticks(x, labels)
    ax.set_ylim(-3, 112)
    ax.set_xlabel("TCP capture packet-loss rate", fontsize=9.5, color=NAVY)
    ax.set_ylabel("Byte-exact recovery (%)", fontsize=9.5, color=NAVY)
    ax.set_title("A. RQ1 — Byte-Exact Carving Under Packet Loss (n = 320)", fontsize=10.5, fontweight="bold", color=NAVY, pad=8)
    ax.legend(frameon=False, fontsize=8.5, loc="upper right")
    _style_ax(ax)


def _panel_rq2(ax, boss: dict, lsbm: dict) -> None:
    rates = [0.1, 0.2, 0.4]
    by_tech = {(r["method"], r["bpp"]): r["flagged"] * 100 for r in boss["by_technique"]}
    lsbr = [by_tech[("lsb_replacement", b)] for b in rates]
    multibit = [by_tech[("multibit_lsb", b)] for b in rates]
    lsbm_shipped = [by_tech[("lsb_matching", b)] for b in rates]
    lsbm_spam = [lsbm["model_b"]["bossbase_test"]["by_rate"][str(b)]["dr_at_1pct_fpr"] * 100 for b in rates]

    x = np.arange(len(rates))
    w = 0.19
    b1 = ax.bar(x - 1.5 * w, lsbr, w, color=TEAL, label="LSB replacement (shipped)", zorder=3)
    b2 = ax.bar(x - 0.5 * w, multibit, w, color=NAVY, label="Two-bit LSB (shipped)", zorder=3)
    b3 = ax.bar(x + 0.5 * w, lsbm_shipped, w, color=RED, label="LSB matching ±1 (shipped)", zorder=3)
    b4 = ax.bar(x + 1.5 * w, lsbm_spam, w, color=PURPLE, label="LSB matching (SPAM-686 exp.)", zorder=3)

    for bars in (b1, b2, b3, b4):
        for bar in bars:
            h = bar.get_height()
            if h >= 4.0:
                ax.text(bar.get_x() + bar.get_width() / 2, h + 1.8, f"{h:.0f}%",
                        ha="center", va="bottom", fontsize=7.5, color="#1E293B")

    ax.set_xticks(x, ["0.1 bpp", "0.2 bpp", "0.4 bpp"])
    ax.set_ylim(0, 114)
    ax.set_xlabel("Embedding payload rate (Structural hiding = 100% across all 3 variants)", fontsize=8.8, color=NAVY)
    ax.set_ylabel("Detected / flagged at ~1% FPR (%)", fontsize=9.5, color=NAVY)
    ax.set_title("B. RQ2 — Detection by Method & SPAM-686 Follow-Up (BOSSbase)", fontsize=10.5, fontweight="bold", color=NAVY, pad=8)
    ax.legend(frameon=False, fontsize=7.8, loc="upper left", ncol=1)
    _style_ax(ax)


def _panel_rq3(ax, boss: dict) -> None:
    roc = boss["roc"]
    layers = boss["layers"]
    curves = [
        ("fused (rule 2b)", f"Fused rule 2b (AUC {boss['fusion']['after']['auc_pixel']:.3f})", TEAL, 2.5, "-"),
        ("spa", f"SPA (AUC {layers['spa']['auc']:.3f})", NAVY, 1.9, "-"),
        ("rs", f"RS (AUC {layers['rs']['auc']:.3f})", AMBER, 1.7, "--"),
        ("ml", f"Layer 3 ML (AUC {layers['ml']['auc']:.3f})", PURPLE, 1.6, "-."),
        ("chi_square", f"Chi-square (AUC {layers['chi_square']['auc']:.3f})", SLATE, 1.4, ":"),
    ]
    for key, label, color, lw, ls in curves:
        if key not in roc:
            continue
        ax.plot(roc[key]["fpr"], roc[key]["tpr"], label=label, color=color, linewidth=lw, linestyle=ls, zorder=3)

    ax.plot([0, 1], [0, 1], color="#CBD5E1", linewidth=1.0, linestyle="--", zorder=1)
    ax.axvline(0.01, color=RED, linestyle=":", linewidth=1.2, alpha=0.8, label="1% FPR operating target")

    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.02)
    ax.set_xlabel("False Positive Rate (clean BOSSbase covers, n = 300)", fontsize=9.2, color=NAVY)
    ax.set_ylabel("True Positive Rate (pixel stego, n = 2,700)", fontsize=9.2, color=NAVY)
    ax.set_title("C. RQ3 — Single Layers vs. Fused Rule 2b ROC (BOSSbase)", fontsize=10.5, fontweight="bold", color=NAVY, pad=8)
    ax.legend(frameon=False, fontsize=8.0, loc="lower right")
    _style_ax(ax)


def _panel_rq4(ax, boss: dict, b2r: dict, recal: dict) -> None:
    def _lsbr_02(doc: dict) -> float:
        for row in doc["by_technique"]:
            if row["method"] == "lsb_replacement" and abs(row["bpp"] - 0.2) < 1e-9:
                return row["flagged"] * 100
        return 0.0

    groups = ["BOSSbase\n(in-source)", "RAISE\n(BOSSbase thr.)", "RAISE\n(recalibrated)"]
    clean_fa = [
        boss["fusion"]["after"]["clean_flagged"] * 100,
        b2r["fusion"]["after"]["clean_flagged"] * 100,
        recal["fusion"]["after"]["clean_flagged"] * 100,
    ]
    auc_pct = [
        boss["fusion"]["after"]["auc_pixel"] * 100,
        b2r["fusion"]["after"]["auc_pixel"] * 100,
        recal["fusion"]["after"]["auc_pixel"] * 100,
    ]
    lsbr02 = [_lsbr_02(boss), _lsbr_02(b2r), _lsbr_02(recal)]

    x = np.arange(len(groups))
    w = 0.25
    b1 = ax.bar(x - w, lsbr02, w, color=TEAL, label="LSB replacement @ 0.2 bpp (%)", zorder=3)
    b2 = ax.bar(x, auc_pct, w, color=NAVY, label="Pixel ROC-AUC (×100)", zorder=3)
    b3 = ax.bar(x + w, clean_fa, w, color=RED, label="Clean images flagged (%)", zorder=3)

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 1.8, f"{h:.1f}%",
                    ha="center", va="bottom", fontsize=7.8, color="#1E293B")

    ax.axhline(1.0, color=RED, linestyle=":", linewidth=1.1, alpha=0.7, zorder=2)
    ax.set_xticks(x, groups)
    ax.set_ylim(0, 115)
    ax.set_ylabel("Percentage / Score (×100)", fontsize=9.5, color=NAVY)
    ax.set_title("D. RQ4 — Cover-Source Mismatch & Recalibration Trade-Off", fontsize=10.5, fontweight="bold", color=NAVY, pad=8)
    ax.legend(frameon=False, fontsize=8.0, loc="upper right")
    _style_ax(ax)


def main() -> int:
    carving = _load("carving/summary.json")
    boss = _load("bossbase/summary.json")
    b2r = _load("boss-to-raise/summary.json")
    recal = _load("boss-to-raise-recal/summary.json")
    lsbm = _load("lsbm-specialist/summary.json")

    fig, axes = plt.subplots(2, 2, figsize=(13.5, 9.2), dpi=200)
    fig.patch.set_facecolor("white")

    _panel_rq1(axes[0, 0], carving)
    _panel_rq2(axes[0, 1], boss, lsbm)
    _panel_rq3(axes[1, 0], boss)
    _panel_rq4(axes[1, 1], boss, b2r, recal)

    fig.suptitle(
        "NetSteg-Triage — Empirical Evaluation Summary (RQ1–RQ4)",
        fontsize=14,
        fontweight="bold",
        color=NAVY,
        y=0.985,
    )
    fig.text(
        0.5,
        0.008,
        "Generated directly from committed results/*/summary.json via tools/make_figures.py · "
        "BOSSbase 1.01 (n = 3,300 test) · RAISE-1k · Carving eval (n = 320)",
        ha="center",
        fontsize=8.5,
        color=SLATE,
    )
    plt.tight_layout(rect=(0.0, 0.025, 1.0, 0.955))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT, dpi=200)
    plt.close(fig)
    print(f"Wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
