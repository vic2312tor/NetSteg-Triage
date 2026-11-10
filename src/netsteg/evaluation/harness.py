"""Evaluation harness (task T-023): score a triage run against the dataset manifest.

Input is the folder written by ``netsteg triage`` plus the dataset manifest
(``docs/interfaces.md`` section 1). Recovered images are matched to their ground
truth by SHA-256, so only byte-exact recoveries are scored; the rest are counted
and reported, never guessed.

Output (``evaluation.json`` and ``roc.csv``):

* fused score: ROC-AUC and detection rate at 1% FPR, with bootstrap CIs
* each single layer: the same, plus a McNemar test against the fused score (RQ3)
* detection rate by embedding method and payload rate (RQ2 / error analysis)
* stego found in the top 10% of the ranking at 1:100 and 1:1,000 prevalence (RQ5)
* when the run was calibrated (T-028): Brier score and expected calibration
  error of the raw suspicion and of the calibrated probability
"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path

from netsteg.evaluation import metrics

TARGET_FPR = 0.01
_BASE_FIELDS = ("artifact_id", "label", "method", "payload_bpp", "fused", "probability")
LAYERS = ("structural", "chi_square", "rs", "spa", "ml")


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def read_manifest(path: str | Path) -> dict[str, dict]:
    """Load a manifest (CSV or JSONL) indexed by SHA-256."""
    path = Path(path)
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        rows = _read_jsonl(path)
    else:
        with path.open(newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
    out = {}
    for r in rows:
        r["label"] = int(r["label"])
        r["payload_bpp"] = float(r.get("payload_bpp") or 0.0)
        out[r["sha256"]] = r
    return out


def join_ground_truth(triage: list[dict], manifest: dict[str, dict],
                      detections: list[dict] | None = None) -> tuple[list[dict], int]:
    """Attach ground truth and per-layer scores to each triage record.

    Returns ``(rows, unmatched)``. Each row has ``artifact_id``, ``label``,
    ``method``, ``payload_bpp``, ``fused`` and one score per layer that ran.
    A layer that reported nothing for an artifact scores 0 for it.
    """
    layer_scores: dict[str, dict[str, float]] = {}
    for d in detections or []:
        per = layer_scores.setdefault(d["artifact_id"], {})
        per[d["layer"]] = max(per.get(d["layer"], 0.0), float(d.get("score") or 0.0))
    layers_seen = sorted({layer for per in layer_scores.values() for layer in per},
                         key=lambda name: LAYERS.index(name) if name in LAYERS else len(LAYERS))

    rows, unmatched = [], 0
    for t in triage:
        truth = manifest.get(t.get("sha256", ""))
        if truth is None:
            unmatched += 1
            continue
        row = {
            "artifact_id": t["artifact_id"],
            "label": truth["label"],
            "method": truth.get("method", ""),
            "payload_bpp": truth["payload_bpp"],
            "fused": float(t["suspicion"]),
        }
        if t.get("probability") is not None:
            row["probability"] = float(t["probability"])
        for layer in layers_seen:
            row[layer] = layer_scores.get(t["artifact_id"], {}).get(layer, 0.0)
        rows.append(row)
    return rows, unmatched


def _score_block(y, s, n_boot: int, seed: int) -> tuple[dict, float]:
    """Headline numbers for one score, plus its raw threshold at the target FPR.

    The threshold is ``inf`` (written as null) when no cut-off keeps FPR in bounds.
    """
    op = metrics.operating_point(y, s, TARGET_FPR)
    auc_ci = metrics.bootstrap_ci(y, s, metrics.roc_auc, n_boot=n_boot, seed=seed)
    dr_ci = metrics.bootstrap_ci(y, s, lambda a, b: metrics.dr_at_fpr(a, b, TARGET_FPR),
                                 n_boot=n_boot, seed=seed)
    block = {
        "roc_auc": round(metrics.roc_auc(y, s), 4),
        "roc_auc_ci95": [round(v, 4) for v in auc_ci],
        "dr_at_1pct_fpr": round(op["tpr"], 4),
        "dr_at_1pct_fpr_ci95": [round(v, 4) for v in dr_ci],
        "threshold_at_1pct_fpr": op["threshold"] if math.isfinite(op["threshold"]) else None,
    }
    return block, op["threshold"]


def evaluate(rows: list[dict], n_boot: int = 1000, seed: int = 0) -> dict:
    """Compute every headline metric from joined rows (see ``join_ground_truth``)."""
    y = [r["label"] for r in rows]
    n_pos, n_neg = sum(y), len(y) - sum(y)
    if n_pos == 0 or n_neg == 0:
        raise ValueError(f"need both classes to evaluate (stego {n_pos}, cover {n_neg})")

    fused = [r["fused"] for r in rows]
    fused_block, fused_thr = _score_block(y, fused, n_boot, seed)
    result = {
        "n_scored": len(rows), "n_stego": n_pos, "n_cover": n_neg,
        "target_fpr": TARGET_FPR,
        "fused": fused_block,
    }
    fused_pred = [int(v >= fused_thr) for v in fused]

    layers = {}
    for layer in (k for k in rows[0] if k not in _BASE_FIELDS):
        s = [r[layer] for r in rows]
        block, thr = _score_block(y, s, n_boot, seed)
        pred = [int(v >= thr) for v in s]
        test = metrics.mcnemar(y, fused_pred, pred)
        block["mcnemar_vs_fused"] = {
            "fused_only_correct": test["a_only_correct"],
            "layer_only_correct": test["b_only_correct"],
            "p_value": round(test["p_value"], 6),
        }
        layers[layer] = block
    result["layers"] = layers

    by_condition = []
    for method, bpp in sorted({(r["method"], r["payload_bpp"]) for r in rows if r["label"] == 1}):
        hits = [p for r, p in zip(rows, fused_pred) if (r["method"], r["payload_bpp"]) == (method, bpp)]
        by_condition.append({"method": method, "payload_bpp": bpp, "n": len(hits),
                             "detection_rate": round(sum(hits) / len(hits), 4)})
    result["fused_detection_by_condition"] = by_condition
    result["fused_false_positive_rate"] = round(
        sum(p for r, p in zip(rows, fused_pred) if r["label"] == 0) / n_neg, 4)

    if all("probability" in r for r in rows):
        prob = [r["probability"] for r in rows]
        result["calibration"] = {
            "brier_raw_suspicion": round(metrics.brier_score(y, fused), 4),
            "brier_calibrated": round(metrics.brier_score(y, prob), 4),
            "ece_raw_suspicion": round(metrics.expected_calibration_error(y, fused), 4),
            "ece_calibrated": round(metrics.expected_calibration_error(y, prob), 4),
        }

    result["workload"] = {
        "recall_in_top_10pct_as_run": round(metrics.recall_in_top(y, fused, 0.10), 4),
        "at_prevalence": [metrics.recall_at_prevalence(y, fused, ratio=n, seed=seed)
                          for n in (100, 1000)],
    }
    return result


def evaluate_run(run_dir: str | Path, manifest: str | Path, out_dir: str | Path | None = None,
                 n_boot: int = 1000, seed: int = 0) -> dict:
    """Evaluate one ``netsteg triage`` output folder and write the result files."""
    run = Path(run_dir)
    triage = _read_jsonl(run / "triage.jsonl")
    det_path = run / "detections.jsonl"
    detections = _read_jsonl(det_path) if det_path.exists() else None

    rows, unmatched = join_ground_truth(triage, read_manifest(manifest), detections)
    if not rows:
        raise ValueError("no recovered image matches the manifest by SHA-256")

    result = evaluate(rows, n_boot=n_boot, seed=seed)
    result = {
        "run_dir": str(run), "manifest": str(manifest),
        "n_triaged": len(triage), "n_unmatched": unmatched,
        "notes": ([] if detections is not None else
                  ["detections.jsonl not found: single-layer comparison skipped."]),
        **result,
    }

    out = Path(out_dir) if out_dir else run
    out.mkdir(parents=True, exist_ok=True)
    (out / "evaluation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    fpr, tpr, thr = metrics.roc_curve([r["label"] for r in rows], [r["fused"] for r in rows])
    with (out / "roc.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["fpr", "tpr", "threshold"])
        w.writerows(zip(fpr.tolist(), tpr.tolist(), thr.tolist()))     # first row: threshold inf = nothing flagged
    result["evaluation_json"] = str(out / "evaluation.json")
    result["roc_csv"] = str(out / "roc.csv")
    return result
