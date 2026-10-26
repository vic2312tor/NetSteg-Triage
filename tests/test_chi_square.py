"""Tests for T-024 chi-square attack. Run:  python -m pytest -q"""
import json

import numpy as np
import pytest
from PIL import Image
from scipy.ndimage import gaussian_filter

from netsteg.detection.chi_square import analyze, chi_square_pvalue, to_json


def natural_cover(seed=0, h=256, w=256, rgb=True):
    """Photo-like cover. Smooth scene + sensor noise, then a gamma tone curve and a
    contrast stretch, like camera/editor processing. That processing leaves the
    uneven even/odd histogram that real photos have (pure noise would not).
    These are stand-ins: the real check is on BOSSbase / RAISE covers (T-007, T-008)."""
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


def lsb_replace_sequential(arr, frac, seed=1):
    out = arr.copy().reshape(-1)
    n = int(out.size * frac)
    bits = np.random.default_rng(seed).integers(0, 2, n, dtype=np.uint8)
    out[:n] = (out[:n] & 0xFE) | bits
    return out.reshape(arr.shape)


def lsb_replace_random(arr, frac, seed=1):
    out = arr.copy().reshape(-1)
    rng = np.random.default_rng(seed)
    idx = rng.choice(out.size, int(out.size * frac), replace=False)
    out[idx] = (out[idx] & 0xFE) | rng.integers(0, 2, idx.size, dtype=np.uint8)
    return out.reshape(arr.shape)


def lsb_match_sequential(arr, frac, seed=1):
    out = arr.copy().reshape(-1).astype(np.int16)
    rng = np.random.default_rng(seed)
    n = int(out.size * frac)
    bits = rng.integers(0, 2, n)
    seg = out[:n]
    wrong = (seg & 1) != bits
    step = rng.choice([-1, 1], n)
    step[seg == 0] = 1
    step[seg == 255] = -1
    seg[wrong] += step[wrong]
    out[:n] = seg
    return np.clip(out, 0, 255).astype(np.uint8).reshape(arr.shape)


def save(tmp_path, arr, name):
    p = tmp_path / name
    Image.fromarray(arr).save(p)
    return p


# --------------------------------------------------------------- core statistic
def test_equalised_histogram_gives_high_p():
    vals = np.repeat(np.arange(256), 100)          # every pair perfectly equal
    p, _, df = chi_square_pvalue(vals)
    assert p > 0.99 and df == 127


def test_skewed_histogram_gives_low_p():
    vals = np.concatenate([np.repeat(np.arange(0, 256, 2), 150), np.repeat(np.arange(1, 256, 2), 50)])
    p, _, _ = chi_square_pvalue(vals)
    assert p < 1e-6


# --------------------------------------------------------------- image behaviour
@pytest.mark.parametrize("seed", range(5))
def test_clean_covers_not_flagged(tmp_path, seed):
    r = analyze(save(tmp_path, natural_cover(seed), "cover.png"))
    assert r.verdict == "no_evidence", r.score


@pytest.mark.parametrize("frac", [0.25, 0.5, 1.0])
def test_sequential_lsb_replacement_detected(tmp_path, frac):
    stego = lsb_replace_sequential(natural_cover(3), frac)
    r = analyze(save(tmp_path, stego, "stego.png"))
    assert r.verdict == "stego_suspected"
    assert abs(r.estimated_embedded_fraction - frac) <= 0.1, r.estimated_embedded_fraction


def test_grayscale_supported(tmp_path):
    stego = lsb_replace_sequential(natural_cover(4, rgb=False), 0.5)
    r = analyze(save(tmp_path, stego, "g.png"))
    assert r.channels[0].channel == "L" and r.verdict == "stego_suspected"


def test_lsb_matching_mostly_evades(tmp_path):
    """Documented limitation: +/-1 embedding does not equalise pairs."""
    stego = lsb_match_sequential(natural_cover(5), 1.0)
    r = analyze(save(tmp_path, stego, "m.png"))
    assert r.verdict == "no_evidence"


def test_json_output_is_valid(tmp_path):
    r = analyze(save(tmp_path, natural_cover(6), "c.png"))
    d = json.loads(to_json(r))
    for key in ("layer", "method", "sha256", "score", "verdict", "channels"):
        assert key in d
    assert d["layer"] == "L2" and 0.0 <= d["score"] <= 1.0


def test_flat_image_is_inconclusive(tmp_path):
    r = analyze(save(tmp_path, np.full((64, 64), 128, np.uint8), "flat.png"))
    assert r.verdict == "inconclusive"
