"""Layer 3: machine-learning steganalysis (WS4, task T-027; owner Shiella Muvengwi).

Layers 1 and 2 look for one specific trace (structural anomalies, or the
pair-of-values signature of LSB replacement). Layer 3 learns the difference
between cover and stego from data, so it can also catch LSB *matching* and low
payloads that the fixed attacks miss.

Features (folding in the T-016 design)
--------------------------------------
Steganography disturbs the relationship between neighbouring pixels. We capture
that with a compact SPAM-style second-order model plus first-order summaries,
all on the grayscale plane and all scale-free (histograms, not raw counts):

* **SPAM-lite** -- clip the horizontal and vertical pixel differences to
  [-T, T] and take the co-occurrence of consecutive differences. T=3 gives a
  7x7 matrix per direction (98 features). LSB embedding flattens these.
* **First-order diff histogram** -- the clipped-difference histogram per
  direction (14 features).
* **Global cues** -- LSB-plane mean, mean absolute difference, and the
  chi-square pair-equalisation statistic (3 features).

Pair-aware cross-validation
---------------------------
A cover and all of its stego versions share one ``cover_id`` and must never be
split across train and test, or the model learns the cover, not the hiding
(leakage). We group folds by ``cover_id`` with scikit-learn ``GroupKFold``.

Output follows the Detection result contract (``docs/interfaces.md`` S3) with
``layer = "ml"`` and ``score`` the model's stego probability.

Usage:
    python -m netsteg.detection.ml train --manifest m.csv --images imgs/ --out models/ml.joblib
    python -m netsteg.detection.ml predict image.png --model models/ml.joblib
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
from PIL import Image

# spam-lite-2: features are computed per colour channel and averaged. Version 1
# converted colour images to luminance first, which rounds away most +/-1 LSB
# changes, so it was nearly blind on RGB images. Models saved under v1 must be retrained.
FEATURE_VERSION = "spam-lite-2"
T = 3                                   # difference clip range [-T, T]
_BINS = 2 * T + 1                       # 7
_PE_MIN_EXPECTED = 5.0


# --------------------------------------------------------------------------- features
def _channels(path_or_array) -> list[np.ndarray]:
    """The image's sample planes as int16 arrays: one for grayscale, R/G/B for colour.

    LSB embedding changes individual channel values by one. Converting to
    luminance first (0.299R + 0.587G + 0.114B, rounded) averages most of those
    changes away, so features are taken on each channel the payload can live in.
    Alpha is dropped; palette images are expanded to RGB.
    """
    if isinstance(path_or_array, np.ndarray):
        arr = path_or_array
    else:
        with Image.open(path_or_array) as im:
            if im.mode in ("L", "LA", "I;16", "I", "1"):
                im = im.convert("L")
            elif im.mode != "RGB":
                im = im.convert("RGB")
            arr = np.asarray(im)
    if arr.ndim == 2:
        return [arr.astype(np.int16)]
    return [arr[..., c].astype(np.int16) for c in range(min(3, arr.shape[-1]))]


def _cooccurrence(diff: np.ndarray, along_axis: int) -> np.ndarray:
    """Normalised co-occurrence of consecutive clipped differences along an axis."""
    d = np.clip(diff, -T, T) + T
    if along_axis == 1:
        a, b = d[:, :-1].ravel(), d[:, 1:].ravel()
    else:
        a, b = d[:-1, :].ravel(), d[1:, :].ravel()
    if a.size == 0:
        return np.zeros(_BINS * _BINS)
    idx = a * _BINS + b
    h = np.bincount(idx, minlength=_BINS * _BINS).astype(np.float64)
    return h / (h.sum() + 1e-9)


def _diff_hist(diff: np.ndarray) -> np.ndarray:
    d = np.clip(diff, -T, T) + T
    h = np.bincount(d.ravel(), minlength=_BINS).astype(np.float64)
    return h / (h.sum() + 1e-9)


def _pair_equalisation(x: np.ndarray) -> float:
    """Chi-square statistic for pair-of-values equality (low for clean, high for LSB-R)."""
    hist = np.bincount(x.ravel().astype(np.uint8), minlength=256).astype(np.float64)
    even, odd = hist[0::2], hist[1::2]
    expected = (even + odd) / 2.0
    keep = expected >= _PE_MIN_EXPECTED
    if keep.sum() < 2:
        return 0.0
    return float((((even[keep] - expected[keep]) ** 2) / expected[keep]).sum() / keep.sum())


def _plane_features(x: np.ndarray) -> np.ndarray:
    """SPAM-lite + first-order features for one sample plane."""
    dh = np.diff(x, axis=1)
    dv = np.diff(x, axis=0)
    parts = [
        _cooccurrence(dh, along_axis=1),
        _cooccurrence(dv, along_axis=0),
        _diff_hist(dh),
        _diff_hist(dv),
        np.array([
            float((x & 1).mean()),
            float(np.abs(dh).mean() + np.abs(dv).mean()) / 2.0,
            _pair_equalisation(x),
        ]),
    ]
    return np.concatenate(parts)


def extract_features(path_or_array) -> np.ndarray:
    """Return the Layer 3 feature vector for one image (SPAM-lite + first-order).

    Computed on each channel and averaged, so grayscale and colour images give a
    vector of the same length and a grayscale image is scored exactly as before.
    """
    return np.mean([_plane_features(x) for x in _channels(path_or_array)], axis=0)


N_FEATURES = 2 * _BINS * _BINS + 2 * _BINS + 3


# --------------------------------------------------------------------------- data
def _read_manifest(path) -> list[dict]:
    """Minimal manifest reader (CSV or JSON Lines) for the fields Layer 3 needs.

    Kept self-contained; the richer loader lives in netsteg.extraction.provenance.
    """
    import csv

    path = Path(path)
    text = path.read_text()
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return list(csv.DictReader(text.splitlines()))


def load_dataset(manifest, image_dir):
    """Read features, labels and cover-id groups for every image in the manifest."""
    rows = _read_manifest(manifest)
    image_dir = Path(image_dir)
    X, y, groups, split = [], [], [], []
    for r in rows:
        path = image_dir / r.get("path", f"{r['image_id']}.png")
        if not path.exists():
            path = image_dir / f"{r['image_id']}.png"
        X.append(extract_features(path))
        y.append(int(r["label"]))
        groups.append(r.get("cover_id", r["image_id"]))
        split.append(r.get("split", "train"))
    return np.array(X), np.array(y), np.array(groups), np.array(split)


# --------------------------------------------------------------------------- model
def _make_model(algo: str):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    if algo == "lr":
        return make_pipeline(StandardScaler(),
                             LogisticRegression(max_iter=2000, class_weight="balanced"))
    if algo == "rf":
        return make_pipeline(StandardScaler(),
                             RandomForestClassifier(n_estimators=300, min_samples_leaf=2,
                                                    class_weight="balanced", random_state=0, n_jobs=-1))
    raise ValueError(f"unknown algo {algo!r} (use 'lr' or 'rf')")


def _dr_at_fpr(y_true, scores, target_fpr=0.01) -> float:
    """Detection rate (recall) at the operating point with FPR <= target_fpr."""
    from sklearn.metrics import roc_curve

    fpr, tpr, _ = roc_curve(y_true, scores)
    ok = fpr <= target_fpr
    return float(tpr[ok].max()) if ok.any() else 0.0


def cross_validate(X, y, groups, algo="rf", n_splits=5) -> dict:
    """Pair-aware GroupKFold CV. Returns mean ROC-AUC and DR@1%FPR across folds."""
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import GroupKFold

    n_splits = min(n_splits, len(np.unique(groups)))
    gkf = GroupKFold(n_splits=n_splits)
    aucs, drs = [], []
    for tr, te in gkf.split(X, y, groups):
        if len(np.unique(y[tr])) < 2 or len(np.unique(y[te])) < 2:
            continue
        model = _make_model(algo)
        model.fit(X[tr], y[tr])
        p = model.predict_proba(X[te])[:, 1]
        aucs.append(roc_auc_score(y[te], p))
        drs.append(_dr_at_fpr(y[te], p))
    return {"folds": len(aucs),
            "roc_auc_mean": round(float(np.mean(aucs)), 4) if aucs else None,
            "roc_auc_std": round(float(np.std(aucs)), 4) if aucs else None,
            "dr_at_1pct_fpr_mean": round(float(np.mean(drs)), 4) if drs else None}


def train(manifest, image_dir, out="models/ml_layer.joblib", algo="rf", n_splits=5) -> dict:
    """Train the Layer 3 model with pair-aware CV and save it. Returns the metrics."""
    import joblib

    X, y, groups, split = load_dataset(manifest, image_dir)
    if len(np.unique(y)) < 2:
        raise ValueError("training needs both cover (0) and stego (1) labels")

    metrics = cross_validate(X, y, groups, algo=algo, n_splits=n_splits)

    # Final model: fit on the train split (fall back to all data if no split column).
    fit = split != "test"
    if not fit.any() or len(np.unique(y[fit])) < 2:
        fit = np.ones(len(y), dtype=bool)
    model = _make_model(algo)
    model.fit(X[fit], y[fit])

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "algo": algo, "feature_version": FEATURE_VERSION,
                 "n_features": int(X.shape[1]), "cv": metrics}, out)
    metrics = {**metrics, "trained_on": int(fit.sum()), "model": str(out)}
    return metrics


# --------------------------------------------------------------------------- detector
class Layer3Detector:
    """Load a trained model and score one image as a Detection result (layer='ml')."""

    def __init__(self, model_path="models/ml_layer.joblib", fire_threshold: float = 0.5):
        import joblib

        obj = joblib.load(model_path)
        if obj.get("feature_version") != FEATURE_VERSION:
            raise ValueError(f"model feature_version {obj.get('feature_version')} "
                             f"!= {FEATURE_VERSION}; retrain")
        self.model = obj["model"]
        self.fire_threshold = fire_threshold

    def predict(self, path, artifact_id: str | None = None) -> dict:
        prob = float(self.model.predict_proba(extract_features(path).reshape(1, -1))[0, 1])
        fired = prob >= self.fire_threshold
        return {
            "artifact_id": artifact_id,
            "layer": "ml",
            "score": round(prob, 4),
            "payload_estimate": None,
            "flags": ["ml_high"] if fired else [],
            "explanation": f"Layer 3 model stego probability {prob:.2f}",
        }


# --------------------------------------------------------------------------- cli
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Layer 3 ML steganalysis")
    sub = ap.add_subparsers(dest="command", required=True)

    tr = sub.add_parser("train", help="train the Layer 3 model with pair-aware CV")
    tr.add_argument("--manifest", required=True)
    tr.add_argument("--images", required=True, help="folder holding the PNGs")
    tr.add_argument("--out", default="models/ml_layer.joblib")
    tr.add_argument("--algo", default="rf", choices=("rf", "lr"))

    pr = sub.add_parser("predict", help="score one PNG")
    pr.add_argument("image")
    pr.add_argument("--model", default="models/ml_layer.joblib")
    pr.add_argument("--artifact-id")

    a = ap.parse_args(argv)
    if a.command == "train":
        print(json.dumps(train(a.manifest, a.images, a.out, a.algo), indent=2))
    else:
        print(json.dumps(Layer3Detector(a.model).predict(a.image, a.artifact_id), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
