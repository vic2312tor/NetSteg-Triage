"""Evaluation metrics (task T-023): ROC, detection rate at a fixed FPR, CIs, McNemar.

Everything here takes plain sequences of labels (1 = stego, 0 = cover) and
scores (higher = more suspicious) so it works for the fused suspicion score and
for any single detection layer alike. Only numpy is needed.

Conventions
-----------
* An image is *flagged* when ``score >= threshold``.
* "Detection rate at 1% FPR" is the best true-positive rate reachable while the
  false-positive rate stays at or below 1%. With fewer than 100 covers that
  means zero false positives, so always report ``n_negative`` next to it.
"""
from __future__ import annotations

import math

import numpy as np


def _arrays(y_true, scores) -> tuple[np.ndarray, np.ndarray]:
    y = np.asarray(y_true, dtype=int)
    s = np.asarray(scores, dtype=float)
    if y.shape != s.shape or y.ndim != 1:
        raise ValueError("y_true and scores must be 1-D and the same length")
    if not np.isin(y, (0, 1)).all():
        raise ValueError("labels must be 0 (cover) or 1 (stego)")
    return y, s


def roc_curve(y_true, scores) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return ``(fpr, tpr, thresholds)``, one point per distinct score.

    The curve starts at (0, 0) with threshold ``inf`` (nothing flagged) and ends
    at (1, 1). Tied scores share one point, so ties never inflate the curve.
    """
    y, s = _arrays(y_true, scores)
    n_pos, n_neg = int(y.sum()), int((1 - y).sum())
    if n_pos == 0 or n_neg == 0:
        raise ValueError("need at least one stego and one cover image")
    order = np.argsort(-s, kind="stable")
    y, s = y[order], s[order]
    last = np.r_[np.nonzero(np.diff(s))[0], len(s) - 1]     # last index of each tie group
    tp = np.cumsum(y)[last]
    fp = np.cumsum(1 - y)[last]
    return (np.r_[0.0, fp / n_neg], np.r_[0.0, tp / n_pos], np.r_[np.inf, s[last]])


def roc_auc(y_true, scores) -> float:
    """Area under the ROC curve (trapezoid rule; ties count as half)."""
    fpr, tpr, _ = roc_curve(y_true, scores)
    return float(np.sum(np.diff(fpr) * (tpr[1:] + tpr[:-1]) / 2.0))


def operating_point(y_true, scores, target_fpr: float = 0.01) -> dict:
    """Best operating point with ``FPR <= target_fpr``.

    Returns ``{"threshold", "tpr", "fpr"}``. When no real threshold satisfies the
    target the point is (0, 0) with threshold ``inf``.
    """
    fpr, tpr, thr = roc_curve(y_true, scores)
    ok = np.nonzero(fpr <= target_fpr + 1e-12)[0]
    i = ok[np.argmax(tpr[ok])]
    return {"threshold": float(thr[i]), "tpr": float(tpr[i]), "fpr": float(fpr[i])}


def dr_at_fpr(y_true, scores, target_fpr: float = 0.01) -> float:
    """Detection rate (TPR) at the operating point with ``FPR <= target_fpr``."""
    return operating_point(y_true, scores, target_fpr)["tpr"]


def bootstrap_ci(y_true, scores, metric, n_boot: int = 1000, alpha: float = 0.05,
                 seed: int = 0) -> tuple[float, float]:
    """Percentile bootstrap confidence interval for ``metric(y, scores)``.

    Resampling is stratified (covers and stego are resampled separately), so
    every replicate keeps both classes and the original class balance.
    """
    y, s = _arrays(y_true, scores)
    pos, neg = np.nonzero(y == 1)[0], np.nonzero(y == 0)[0]
    if len(pos) == 0 or len(neg) == 0:
        raise ValueError("need at least one stego and one cover image")
    rng = np.random.default_rng(seed)
    values = np.empty(n_boot)
    for b in range(n_boot):
        idx = np.r_[rng.choice(pos, len(pos)), rng.choice(neg, len(neg))]
        values[b] = metric(y[idx], s[idx])
    lo, hi = np.quantile(values, [alpha / 2, 1 - alpha / 2])
    return float(lo), float(hi)


def mcnemar(y_true, pred_a, pred_b) -> dict:
    """Exact (binomial) McNemar test for two detectors on the same images.

    ``pred_a`` / ``pred_b`` are 0/1 decisions. Only images where exactly one
    detector is right carry information: ``a_only`` (A right, B wrong) and
    ``b_only``. The two-sided p-value tests whether those are equally likely.
    """
    y = np.asarray(y_true, dtype=int)
    a_ok = np.asarray(pred_a, dtype=int) == y
    b_ok = np.asarray(pred_b, dtype=int) == y
    a_only = int(np.sum(a_ok & ~b_ok))
    b_only = int(np.sum(~a_ok & b_ok))
    n = a_only + b_only
    if n == 0:
        p = 1.0
    else:
        tail = sum(math.comb(n, k) for k in range(min(a_only, b_only) + 1)) / 2 ** n
        p = min(1.0, 2.0 * tail)
    return {"a_only_correct": a_only, "b_only_correct": b_only, "p_value": float(p)}


def brier_score(y_true, probabilities) -> float:
    """Mean squared error between probabilities and outcomes (0 is perfect)."""
    y, p = _arrays(y_true, probabilities)
    return float(np.mean((p - y) ** 2))


def expected_calibration_error(y_true, probabilities, n_bins: int = 10) -> float:
    """Average gap between stated probability and observed stego rate, over equal-width bins."""
    y, p = _arrays(y_true, probabilities)
    bins = np.minimum((p * n_bins).astype(int), n_bins - 1)
    ece = 0.0
    for b in range(n_bins):
        in_bin = bins == b
        if in_bin.any():
            ece += in_bin.mean() * abs(p[in_bin].mean() - y[in_bin].mean())
    return float(ece)


def recall_in_top(y_true, scores, fraction: float = 0.10) -> float:
    """Share of all stego images found by reviewing the top ``fraction`` of the ranking."""
    y, s = _arrays(y_true, scores)
    if y.sum() == 0:
        raise ValueError("need at least one stego image")
    k = max(1, math.ceil(fraction * len(y)))
    top = np.argsort(-s, kind="stable")[:k]
    return float(y[top].sum() / y.sum())


def recall_at_prevalence(y_true, scores, ratio: int = 100, fraction: float = 0.10,
                         n_trials: int = 200, seed: int = 0) -> dict:
    """Workload measure for RQ5: stego found in the top ``fraction`` at 1:``ratio`` prevalence.

    Lab datasets hold far more stego than real traffic would. This keeps every
    cover, draws ``n_cover / ratio`` stego images at random (at least one), and
    averages ``recall_in_top`` over ``n_trials`` draws.
    """
    y, s = _arrays(y_true, scores)
    pos, neg = np.nonzero(y == 1)[0], np.nonzero(y == 0)[0]
    if len(pos) == 0 or len(neg) == 0:
        raise ValueError("need at least one stego and one cover image")
    k = min(len(pos), max(1, round(len(neg) / ratio)))
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n_trials):
        idx = np.r_[neg, rng.choice(pos, k, replace=False)]
        vals.append(recall_in_top(y[idx], s[idx], fraction))
    return {
        "ratio": f"1:{ratio}",
        "review_fraction": fraction,
        "covers": int(len(neg)),
        "stego_sampled": int(k),
        "effective_ratio": f"1:{round(len(neg) / k)}",
        "mean_recall": float(np.mean(vals)),
        "trials": n_trials,
    }
