"""Score calibration (WS4, task T-028; owner Shiella Muvengwi): Platt and isotonic.

The fused suspicion (``scoring.fusion``) ranks images well but is not a
probability: a suspicion of 0.8 does not mean "80% of such images hold a
payload". Calibration learns that mapping from a labelled run, so the report can
state a probability an analyst can reason about.

* **Platt scaling** fits ``p = 1 / (1 + exp(-(a * s + b)))``. Two parameters, so
  it is stable on small sets, but it assumes an S-shaped relationship.
* **Isotonic regression** fits any non-decreasing step function. More flexible,
  but needs more data and can tie neighbouring scores to the same probability.

Design choices worth knowing:

* **Calibration never changes the ranking.** Both mappings are non-decreasing,
  and ``rank``, ``suspicion`` and ``tier`` are left untouched; a ``probability``
  field is added beside them.
* **Fit and test on different images.** ``fit_from_run`` uses only the manifest's
  ``train`` split by default. Splits are pair-aware (a cover and its stego
  versions share a split), so reporting on ``test`` is not contaminated.
* **Prefer images the Layer 3 model has not seen.** The ML layer is overconfident
  on its own training images, so a calibration fitted on those same images
  inherits that bias. A separate validation split is the cleaner choice once the
  dataset has one.
* **The model is a small JSON file**, not a pickle: it can be read, reviewed and
  committed, and loading it cannot run code.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

METHODS = ("platt", "isotonic")
SMALL_SAMPLE = 50          # per class; below this a note is recorded in the model


def _arrays(scores, labels) -> tuple[np.ndarray, np.ndarray]:
    s = np.asarray(scores, dtype=float)
    y = np.asarray(labels, dtype=int)
    if s.shape != y.shape or s.ndim != 1:
        raise ValueError("scores and labels must be 1-D and the same length")
    if not np.isin(y, (0, 1)).all():
        raise ValueError("labels must be 0 (cover) or 1 (stego)")
    if y.sum() == 0 or y.sum() == len(y):
        raise ValueError("calibration needs both stego and cover images")
    return s, y


def _fit_platt(s: np.ndarray, y: np.ndarray, max_iter: int = 200) -> tuple[float, float]:
    """Platt (1999) scaling by damped Newton steps, with his smoothed targets.

    The targets are pulled slightly away from 0 and 1 so that perfectly separated
    data still gives a finite slope.
    """
    n_pos, n_neg = int(y.sum()), int(len(y) - y.sum())
    t = np.where(y == 1, (n_pos + 1.0) / (n_pos + 2.0), 1.0 / (n_neg + 2.0))

    def loss(a: float, b: float) -> float:
        z = a * s + b
        return float(np.sum(np.logaddexp(0.0, z) - t * z))

    a, b = 0.0, float(np.log((n_pos + 1.0) / (n_neg + 1.0)))
    current = loss(a, b)
    for _ in range(max_iter):
        p = 1.0 / (1.0 + np.exp(-(a * s + b)))
        g = np.array([np.sum((p - t) * s), np.sum(p - t)])
        w = p * (1.0 - p)
        h = np.array([[np.sum(w * s * s), np.sum(w * s)], [np.sum(w * s), np.sum(w)]]) + 1e-12 * np.eye(2)
        step = np.linalg.solve(h, g)
        scale = 1.0
        while scale > 1e-10:                       # halve the step until the loss goes down
            na, nb = a - scale * step[0], b - scale * step[1]
            new = loss(na, nb)
            if new <= current:
                break
            scale /= 2.0
        else:
            break
        done = current - new < 1e-12
        a, b, current = float(na), float(nb), new
        if done:
            break
    return a, b


def fit(scores, labels, method: str = "platt") -> dict:
    """Fit a calibrator and return it as a JSON-serialisable dict."""
    if method not in METHODS:
        raise ValueError(f"unknown method {method!r} (use 'platt' or 'isotonic')")
    s, y = _arrays(scores, labels)
    n_pos, n_neg = int(y.sum()), int(len(y) - y.sum())
    model = {
        "type": "netsteg-score-calibration", "version": 1, "method": method,
        "input": "suspicion", "fitted_on": {"n": len(y), "stego": n_pos, "cover": n_neg},
        "notes": [],
    }
    if min(n_pos, n_neg) < SMALL_SAMPLE:
        model["notes"].append(
            f"Fitted on few images ({n_pos} stego, {n_neg} cover); treat probabilities as rough.")

    if method == "platt":
        a, b = _fit_platt(s, y)
        if a < 0:
            model["notes"].append("Negative slope: higher suspicion meant fewer stego in the fitting data.")
        model["a"], model["b"] = a, b
    else:
        from sklearn.isotonic import IsotonicRegression
        iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip").fit(s, y)
        model["x"] = [float(v) for v in iso.X_thresholds_]
        model["y"] = [float(v) for v in iso.y_thresholds_]
    return model


def apply(model: dict, scores) -> np.ndarray:
    """Map raw scores to calibrated probabilities in [0, 1]."""
    s = np.asarray(scores, dtype=float)
    method = model.get("method")
    if method == "platt":
        return 1.0 / (1.0 + np.exp(-(model["a"] * s + model["b"])))
    if method == "isotonic":
        return np.interp(s, model["x"], model["y"])        # clips outside the fitted range
    raise ValueError(f"unknown calibration method {method!r}")


def save(model: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
    return path


def load(path: str | Path) -> dict:
    model = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(model, dict) or model.get("type") != "netsteg-score-calibration":
        raise ValueError(f"{path} is not a NetSteg calibration file")
    if model.get("method") not in METHODS:
        raise ValueError(f"{path}: unknown calibration method {model.get('method')!r}")
    return model


def calibrate_records(records: list[dict], model: dict) -> list[dict]:
    """Add ``probability`` to each Triage record. Rank, suspicion and tier are unchanged."""
    if records:
        probs = apply(model, [r["suspicion"] for r in records])
        for r, p in zip(records, probs):
            r["probability"] = round(float(p), 4)
    return records


def fit_from_run(run_dir: str | Path, manifest: str | Path, method: str = "platt",
                 split: str | None = "train") -> dict:
    """Fit a calibrator from a ``netsteg triage`` folder and the dataset manifest.

    Images are matched to ground truth by SHA-256. Only manifest rows in ``split``
    are used (``None`` uses every matched image -- then do not evaluate on them).
    """
    from netsteg.evaluation.harness import read_manifest

    truth = read_manifest(manifest)
    scores, labels = [], []
    for line in (Path(run_dir) / "triage.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        row = truth.get(rec.get("sha256", ""))
        if row is None or (split is not None and row.get("split") != split):
            continue
        scores.append(float(rec["suspicion"]))
        labels.append(row["label"])
    if not scores:
        where = f"the '{split}' split of " if split is not None else ""
        raise ValueError(f"no image in {run_dir} matches {where}the manifest by SHA-256")
    model = fit(scores, labels, method)
    model["fitted_on"]["split"] = split if split is not None else "all"
    model["fitted_on"]["manifest"] = str(manifest)
    return model
