"""Tests for Layer 2 (src/netsteg/detection/classical.py): T-024 chi-square + T-025 RS/SPA.

Run from the repo root:   python -m pytest tests/test_classical.py -q
"""
import json
import sys
from pathlib import Path

import numpy as np
import pytest
from PIL import Image
from scipy.ndimage import gaussian_filter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from netsteg.detection.classical import (  # noqa: E402
    analyze, chi_square_pvalue, detection_results, rs_estimate, spa_estimate, to_json,
)


# ------------------------------------------------------------------ test images
def natural_cover(seed=0, h=256, w=256, rgb=True):
    rng = np.random.default_rng(seed)
    chans = []
    for _ in range(3 if rgb else 1):
        b = gaussian_filter(rng.normal(0, 1, (h, w)), 12)
        b = (b - b.min()) / (np.ptp(b) + 1e-9)
        b = b + gaussian_filter(rng.normal(0, 0.02, (h, w)), 1.0)
        b = np.clip(b, 0, 1) ** (1 / 2.2)
        b = np.round(b * 200 + 20)
        b = np.round(b * 1.12 - 10)
        chans.append(np.clip(b, 0, 255).astype(np.uint8))
    return np.stack(chans, -1) if rgb else chans[0]

def noisy_cover(seed=0, h=256, w=256):
    """Textured photo-like cover with stronger sensor noise (harder case)."""
    rng = np.random.default_rng(seed)
    chans = []
    for _ in range(3):
        b = gaussian_filter(rng.normal(0, 1, (h, w)), 6)
        b = (b - b.min()) / (np.ptp(b) + 1e-9) * 190 + 30
        b += rng.normal(0, 2.5, (h, w))
        chans.append(np.clip(np.round(b), 0, 255).astype(np.uint8))
    return np.stack(chans, -1)

def lsb_replace_sequential(arr, frac, seed=1):
    out = arr.copy().reshape(-1)
    n = int(out.size * frac)
    out[:n] = (out[:n] & 0xFE) | np.random.default_rng(seed).integers(0, 2, n, dtype=np.uint8)
    return out.reshape(arr.shape)

def lsb_replace_random(arr, frac, seed=1):
    out = arr.copy().reshape(-1)
    rng = np.random.default_rng(seed)
    idx = rng.choice(out.size, int(out.size * frac), replace=False)
    out[idx] = (out[idx] & 0xFE) | rng.integers(0, 2, idx.size, dtype=np.uint8)
    return out.reshape(arr.shape)

def lsb_match_random(arr, frac, seed=1):
    out = arr.copy().reshape(-1).astype(np.int16)
    rng = np.random.default_rng(seed)
    idx = rng.choice(out.size, int(out.size * frac), replace=False)
    bits = rng.integers(0, 2, idx.size)
    seg = out[idx]
    wrong = (seg & 1) != bits
    step = rng.choice([-1, 1], idx.size)
    step[seg == 0] = 1; step[seg == 255] = -1
    seg[wrong] += step[wrong]
    out[idx] = seg
    return np.clip(out, 0, 255).astype(np.uint8).reshape(arr.shape)


def save(tmp_path, arr, name="x.png"):
    p = tmp_path / name
    Image.fromarray(arr).save(p)
    return p


# ------------------------------------------------------------------ chi-square (T-024)
def test_chi_equalised_histogram_gives_high_p():
    p, _, df = chi_square_pvalue(np.repeat(np.arange(256), 100))
    assert p > 0.99 and df == 127


def test_chi_skewed_histogram_gives_low_p():
    vals = np.concatenate([np.repeat(np.arange(0, 256, 2), 150), np.repeat(np.arange(1, 256, 2), 50)])
    assert chi_square_pvalue(vals)[0] < 1e-6


@pytest.mark.parametrize("frac", [0.25, 0.5, 1.0])
def test_chi_catches_sequential(tmp_path, frac):
    r = analyze(save(tmp_path, lsb_replace_sequential(natural_cover(3), frac)))
    assert r.chi_square.verdict == "stego_suspected"
    assert abs(r.chi_square.estimated_embedded_fraction - frac) <= 0.1


# ------------------------------------------------------------------ RS / SPA (T-025)
@pytest.mark.parametrize("rate", [0.1, 0.25, 0.5])
def test_rs_estimates_payload(rate):
    est = rs_estimate(lsb_replace_random(natural_cover(1), rate)[..., 0])
    assert abs(est - rate) < 0.05, est


@pytest.mark.parametrize("rate", [0.1, 0.25, 0.5, 1.0])
def test_spa_estimates_payload(rate):
    est = spa_estimate(lsb_replace_random(natural_cover(2), rate)[..., 0])
    assert abs(est - rate) < 0.05, est


@pytest.mark.parametrize("rate", [0.1, 0.5])
def test_rs_spa_catches_random_scatter_that_chi_misses(tmp_path, rate):
    r = analyze(save(tmp_path, lsb_replace_random(natural_cover(4), rate)))
    assert r.rs_spa.verdict == "stego_suspected"
    assert r.chi_square.verdict == "no_evidence"
    assert abs(r.rs_spa.estimated_payload - rate) < 0.07


# ------------------------------------------------------------------ combined Layer 2
@pytest.mark.parametrize("seed", range(5))
@pytest.mark.parametrize("cover", [natural_cover, noisy_cover])
def test_clean_covers_not_flagged(tmp_path, seed, cover):
    r = analyze(save(tmp_path, cover(seed)))
    assert r.verdict == "no_evidence", (r.score, r.flagged_by)
    assert r.score < 0.5


@pytest.mark.parametrize("embed", [
    lambda c: lsb_replace_sequential(c, 0.05),   # caught by chi-square
    lambda c: lsb_replace_random(c, 0.25),       # caught by RS/SPA
    lambda c: lsb_replace_random(c, 1.0),        # caught by both
])
def test_layer2_flags_lsb_replacement(tmp_path, embed):
    r = analyze(save(tmp_path, embed(natural_cover(5))))
    assert r.verdict == "stego_suspected" and r.score >= 0.5


def test_lsb_matching_evades_layer2(tmp_path):
    """Documented limitation: +/-1 embedding is Layer 3's job."""
    r = analyze(save(tmp_path, lsb_match_random(natural_cover(6), 1.0)))
    assert r.verdict == "no_evidence"


def test_grayscale_supported(tmp_path):
    r = analyze(save(tmp_path, lsb_replace_random(natural_cover(7, rgb=False), 0.5)))
    assert r.rs_spa.channels[0].channel == "L" and r.verdict == "stego_suspected"


def test_json_output_is_valid(tmp_path):
    d = json.loads(to_json(analyze(save(tmp_path, natural_cover(8)))))
    for key in ("layer", "sha256", "score", "verdict", "flagged_by", "chi_square", "rs_spa"):
        assert key in d
    assert d["layer"] == "L2" and 0.0 <= d["score"] <= 1.0


def test_flat_image_is_inconclusive(tmp_path):
    r = analyze(save(tmp_path, np.full((8, 8), 128, np.uint8)))
    assert r.verdict == "inconclusive"


# ------------------------------------------------------------------ team contract (docs/interfaces.md §3)
CONTRACT_KEYS = {"artifact_id", "layer", "score", "payload_estimate", "flags", "explanation"}


def test_contract_records_have_exact_fields(tmp_path):
    recs = detection_results(save(tmp_path, natural_cover(9), "A-000137.png"))
    assert [r["layer"] for r in recs] == ["chi_square", "rs", "spa"]
    for r in recs:
        assert set(r) == CONTRACT_KEYS
        assert r["artifact_id"] == "A-000137"
        assert 0.0 <= r["score"] <= 1.0
        assert isinstance(r["flags"], list) and isinstance(r["explanation"], str)
    json.dumps(recs)   # must be serialisable


def test_contract_clean_scores_below_half(tmp_path):
    for cover in (natural_cover, noisy_cover):
        for r in detection_results(save(tmp_path, cover(1))):
            assert r["score"] < 0.5, r


def test_contract_stego_scores_and_payload(tmp_path):
    recs = {r["layer"]: r for r in detection_results(
        save(tmp_path, lsb_replace_random(natural_cover(2), 0.3)), artifact_id="A-1")}
    assert recs["rs"]["score"] >= 0.5 and recs["spa"]["score"] >= 0.5
    assert abs(recs["spa"]["payload_estimate"] - 0.3) < 0.05
    assert "lsb_payload_detected" in recs["spa"]["flags"]


def test_contract_marks_overruled_chi_square(tmp_path):
    rec = detection_results(save(tmp_path, noisy_cover(1)))[0]
    assert "overruled_by_rs_spa" in rec["flags"] and rec["score"] < 0.5
