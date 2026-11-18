"""Tests for the Layer 3 ML detector (T-027).

Uses small synthetic covers (smooth + light noise) and LSB-replacement stego, so
the pipeline is exercised end to end without any committed dataset.
"""
import hashlib

import pytest
import numpy as np
from PIL import Image

from netsteg.detection import ml


def _cover(seed, n=96):
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:n, 0:n]
    base = 128 + 55 * np.sin(xx / 7.0 + seed) + 35 * np.cos(yy / 9.0 + seed)
    base = base + rng.normal(0, 2, (n, n))
    return np.clip(base, 0, 255).astype(np.uint8)


def _embed(cover, rate, seed):
    rng = np.random.default_rng(seed + 10_000)
    flat = cover.ravel().copy()
    k = int(len(flat) * rate)
    idx = rng.choice(len(flat), k, replace=False)
    flat[idx] = (flat[idx] & 0xFE) | rng.integers(0, 2, k).astype(flat.dtype)
    return flat.reshape(cover.shape)


def _dataset(tmp_path, n_covers=18, rate=0.6):
    """Write covers + stego, return the manifest path and image dir."""
    img_dir = tmp_path / "imgs"
    img_dir.mkdir()
    rows = ["image_id,cover_id,label,split,sha256"]
    for c in range(n_covers):
        cover = _cover(c)
        stego = _embed(cover, rate, c)
        split = "test" if c % 4 == 0 else "train"
        for label, arr, suffix in ((0, cover, "cover"), (1, stego, "stego")):
            name = f"c{c:02d}_{suffix}"
            Image.fromarray(arr).save(img_dir / f"{name}.png")
            sha = hashlib.sha256(arr.tobytes()).hexdigest()
            rows.append(f"{name},c{c:02d},{label},{split},{sha}")
    manifest = tmp_path / "manifest.csv"
    manifest.write_text("\n".join(rows) + "\n")
    return manifest, img_dir


def test_feature_vector_length_and_finite():
    f = ml.extract_features(_cover(1))
    assert f.shape == (ml.N_FEATURES,)
    assert np.all(np.isfinite(f))


def test_embedding_shifts_features():
    cover = _cover(2)
    stego = _embed(cover, 0.5, 2)
    fc, fs = ml.extract_features(cover), ml.extract_features(stego)
    assert not np.allclose(fc, fs)                       # the hiding is visible to the features


@pytest.mark.slow
def test_train_reports_pair_aware_cv(tmp_path):
    manifest, img_dir = _dataset(tmp_path)
    metrics = ml.train(manifest, img_dir, out=tmp_path / "ml.joblib", algo="rf")
    assert metrics["folds"] >= 2
    assert metrics["roc_auc_mean"] is not None
    assert metrics["roc_auc_mean"] >= 0.70              # clearly better than chance (0.5)


@pytest.mark.slow
def test_detector_scores_stego_above_cover(tmp_path):
    manifest, img_dir = _dataset(tmp_path)
    model_path = tmp_path / "ml.joblib"
    ml.train(manifest, img_dir, out=model_path, algo="rf")

    det = ml.Layer3Detector(model_path)
    # a fresh cover/stego pair the model never saw
    cover = _cover(999)
    stego = _embed(cover, 0.5, 999)
    Image.fromarray(cover).save(tmp_path / "fresh_cover.png")
    Image.fromarray(stego).save(tmp_path / "fresh_stego.png")

    r_cover = det.predict(tmp_path / "fresh_cover.png", artifact_id="A-1")
    r_stego = det.predict(tmp_path / "fresh_stego.png", artifact_id="A-2")
    assert r_stego["layer"] == "ml"
    assert r_stego["score"] > r_cover["score"]
    assert r_stego["artifact_id"] == "A-2"


def test_detector_result_matches_contract(tmp_path):
    manifest, img_dir = _dataset(tmp_path)
    model_path = tmp_path / "ml.joblib"
    ml.train(manifest, img_dir, out=model_path, algo="lr")
    r = ml.Layer3Detector(model_path).predict(img_dir / "c00_stego.png", artifact_id="A-000001")
    assert set(r) == {"artifact_id", "layer", "score", "payload_estimate", "flags", "explanation"}
    assert 0.0 <= r["score"] <= 1.0
