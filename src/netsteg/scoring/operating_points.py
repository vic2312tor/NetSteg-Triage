"""Per-layer operating points: where each detector "fires" (WS4/WS5, task T-005 in code).

Every statistical layer (chi-square, RS, SPA, ML) gives clean images a small,
non-zero score, and how small depends on the kind of photo. A fixed built-in
threshold therefore fires on many clean images from one source and too few from
another. An operating point fixes that from data: for each layer it records the
raw score that only ``target_fpr`` of clean images exceed (1% by default, the
operating point the evaluation reports detection rates at). Fusion then rescales
the layer's score so that this raw value sits exactly at the fire threshold:

* raw score at or below the clean-image threshold -> scaled into ``[0, fire)``;
* above it -> ``[fire, 1]``, so the layer fires.

Design choices worth knowing:

* **Fit on clean images the detectors were not tuned on, and not the ones you
  will evaluate.** Use a separate calibration set. Where the cover source differs
  from the evaluation images, expect the real false-positive rate to drift (RQ4).
* **Structural evidence is not rescaled.** A payload after IEND is decisive on its
  own (fusion rule 1), so the structural layer keeps its own score.
* **At least 1 / target_fpr clean images are needed** to resolve the threshold
  (100 for 1%). With fewer, the file records a warning.
* **The model is a small JSON file**, readable and safe to load, like the
  calibration file. The team signs off ``target_fpr`` (thresholds H1-H5).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

TYPE = "netsteg-operating-points"
VERSION = 1
RESCALED_LAYERS = ("chi_square", "rs", "spa", "ml")


def fit(clean_scores: dict[str, list[float]], target_fpr: float = 0.01) -> dict:
    """Fit per-layer thresholds from clean-image scores.

    ``clean_scores`` maps a layer name to the raw scores that layer gave clean
    images. Returns a JSON-serialisable model.
    """
    if not 0 < target_fpr < 1:
        raise ValueError("target_fpr must be between 0 and 1")
    layers, warnings = {}, []
    for layer, values in sorted(clean_scores.items()):
        if layer not in RESCALED_LAYERS:
            continue
        v = np.asarray(values, dtype=float)
        if v.size == 0:
            continue
        # "higher" picks an observed score, so at most target_fpr of clean images exceed it.
        thr = float(np.quantile(v, 1.0 - target_fpr, method="higher"))
        layers[layer] = {"threshold": round(thr, 6), "n_clean": int(v.size),
                         "clean_median": round(float(np.median(v)), 6)}
        if v.size < round(1 / target_fpr):
            warnings.append(f"{layer}: {v.size} clean images cannot resolve a {target_fpr:.1%} "
                            f"false-positive rate (need {round(1 / target_fpr)})")
    if not layers:
        raise ValueError("no clean-image scores for any rescaled layer")
    return {"type": TYPE, "version": VERSION, "target_fpr": target_fpr, "layers": layers,
            "warnings": warnings,
            "fitted_on": {"date": datetime.now(timezone.utc).strftime("%Y-%m-%d")}}


def rescale(score: float, threshold: float, fire_threshold: float = 0.5) -> float:
    """Map a raw layer score so that ``threshold`` lands on ``fire_threshold``."""
    score = float(score)
    if score <= 0:
        return 0.0
    t = max(float(threshold), 1e-9)
    if score <= t:
        return fire_threshold * score / t
    return min(1.0, fire_threshold + (1 - fire_threshold) * (score - t) / max(1e-9, 1 - t))


def apply(detections, model: dict, fire_threshold: float = 0.5) -> list[dict]:
    """Return detections with rescaled ``score``; the original goes into ``raw_score``."""
    layers = model.get("layers", {})
    out = []
    for d in detections:
        spec = layers.get(d.get("layer"))
        if spec is None:
            out.append(d)
            continue
        raw = float(d.get("score") or 0.0)
        out.append({**d, "raw_score": raw,
                    "score": round(rescale(raw, spec["threshold"], fire_threshold), 6)})
    return out


def clean_scores_from(detections, labels: dict[str, int]) -> dict[str, list[float]]:
    """Group raw layer scores of clean images (label 0) by layer."""
    out: dict[str, list[float]] = {}
    for d in detections:
        if labels.get(d.get("artifact_id")) == 0:
            out.setdefault(d["layer"], []).append(float(d.get("score") or 0.0))
    return out


def fit_from_run(run_dir: str | Path, manifest: str | Path, target_fpr: float = 0.01,
                 split: str | None = None) -> dict:
    """Fit from a ``netsteg triage`` folder on labelled data and its manifest.

    Images are matched to ground truth by SHA-256 through ``triage.jsonl``; the
    per-layer scores come from ``detections.jsonl``. Only clean images are used.
    """
    from netsteg.evaluation.harness import read_manifest

    run = Path(run_dir)
    truth = read_manifest(manifest)
    labels = {}
    for line in (run / "triage.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        row = truth.get(rec.get("sha256", ""))
        if row is not None and (split is None or row.get("split") == split):
            labels[rec["artifact_id"]] = row["label"]
    detections = [json.loads(x) for x in (run / "detections.jsonl").read_text(encoding="utf-8").splitlines()
                  if x.strip()]
    model = fit(clean_scores_from(detections, labels), target_fpr)
    model["fitted_on"].update({"run": str(run_dir), "manifest": str(manifest),
                               "split": split or "all", "clean_images": sum(v == 0 for v in labels.values())})
    return model


def save(model: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
    return path


def load(path: str | Path) -> dict:
    model = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(model, dict) or model.get("type") != TYPE:
        raise ValueError(f"{path} is not a NetSteg operating-points file")
    return model
