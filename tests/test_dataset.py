"""Tests for the WS2 dataset: embedders (T-009), splits and manifest (T-011)."""
import csv
from io import BytesIO
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from netsteg.dataset import build_dataset, capacity_bits, check_leakage, embed, import_covers
from netsteg.dataset.build import assign_splits


def _cover_png(size=(64, 64), mode="L", seed=0) -> bytes:
    rng = np.random.default_rng(seed)
    arr = rng.integers(0, 256, (*size[::-1], 3) if mode == "RGB" else size[::-1], dtype=np.uint8)
    buf = BytesIO()
    Image.fromarray(arr, mode).save(buf, format="PNG")
    return buf.getvalue()


def _pixels(png: bytes) -> np.ndarray:
    return np.asarray(Image.open(BytesIO(png)))


# ---------------------------------------------------------------- embedders (T-009)
@pytest.mark.parametrize("method", ["lsb_replacement", "lsb_matching", "multibit_lsb"])
def test_embed_is_reproducible(method):
    cover = _cover_png()
    a = embed(cover, method, 0.4, seed=7)
    b = embed(cover, method, 0.4, seed=7)
    assert a == b                       # same seed -> identical bytes
    assert embed(cover, method, 0.4, seed=8) != a   # different seed -> different


def test_lsb_replacement_changes_only_last_bit():
    cover = _cover_png()
    out = embed(cover, "lsb_replacement", 1.0, seed=1)
    diff = np.abs(_pixels(cover).astype(int) - _pixels(out).astype(int))
    assert diff.max() <= 1


def test_lsb_matching_changes_by_at_most_one():
    cover = _cover_png()
    out = embed(cover, "lsb_matching", 1.0, seed=2)
    diff = np.abs(_pixels(cover).astype(int) - _pixels(out).astype(int))
    assert diff.max() <= 1               # +/-1 only, and never wraps past 0/255
    assert _pixels(out).min() >= 0 and _pixels(out).max() <= 255


def test_multibit_changes_at_most_two_bits():
    cover = _cover_png()
    out = embed(cover, "multibit_lsb", 1.0, seed=3)
    diff = np.abs(_pixels(cover).astype(int) - _pixels(out).astype(int))
    assert diff.max() <= 3               # lowest two bits -> value changes by <= 3


def test_higher_bpp_changes_more_pixels():
    cover = _cover_png()
    low = (_pixels(cover) != _pixels(embed(cover, "lsb_replacement", 0.1, seed=4))).sum()
    high = (_pixels(cover) != _pixels(embed(cover, "lsb_replacement", 0.8, seed=4))).sum()
    assert high > low


def test_unknown_method_and_overflow_rejected():
    cover = _cover_png()
    with pytest.raises(ValueError):
        embed(cover, "jpeg_magic", 0.1, seed=0)
    with pytest.raises(ValueError):
        embed(cover, "lsb_replacement", 2.0, seed=0)      # > capacity for 1-bit method
    assert capacity_bits(cover, "multibit_lsb") == 2 * capacity_bits(cover, "lsb_replacement")


# ---------------------------------------------------------------- splits + manifest (T-011)
def test_assign_splits_pair_aware_and_deterministic():
    ids = [f"cov_{i:03d}" for i in range(20)]
    a = assign_splits(ids, 0.3, seed=1337)
    b = assign_splits(ids, 0.3, seed=1337)
    assert a == b
    assert sum(v == "test" for v in a.values()) == 6     # round(20 * 0.3)


def test_check_leakage_detects_a_cover_in_two_splits():
    bad = [{"cover_id": "c1", "split": "train"}, {"cover_id": "c1", "split": "test"}]
    with pytest.raises(AssertionError):
        check_leakage(bad)


def test_build_dataset_end_to_end(tmp_path):
    covers = tmp_path / "covers"
    covers.mkdir()
    for i in range(6):
        (covers / f"cov_{i:03d}.png").write_bytes(_cover_png(seed=i))

    manifest = build_dataset(covers, tmp_path / "ds", methods=("lsb_replacement", "lsb_matching"),
                             bpps=(0.1, 0.4), source="unit-test", seed=1337, test_fraction=0.5)
    rows = list(csv.DictReader(manifest.read_text().splitlines()))

    # 6 covers * (1 cover + 2 methods * 2 bpps) = 6 * 5 = 30 images
    assert len(rows) == 30
    assert sum(r["label"] == "0" for r in rows) == 6
    assert {r["method"] for r in rows} == {"cover", "lsb_replacement", "lsb_matching"}

    # Every image file exists and its sha256 matches the manifest.
    import hashlib
    for r in rows:
        data = (tmp_path / "ds" / "images" / f"{r['image_id']}.png").read_bytes()
        assert hashlib.sha256(data).hexdigest() == r["sha256"]

    # Pair-aware: a cover and all its stego children share one split; no leakage.
    split_of = {r["image_id"]: r["split"] for r in rows if r["label"] == "0"}
    for r in rows:
        assert r["split"] == split_of[r["cover_id"]]
    check_leakage([{"cover_id": r["cover_id"], "split": r["split"]} for r in rows])


def test_import_covers_normalises_size(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    Image.fromarray(np.zeros((100, 140, 3), np.uint8), "RGB").save(src / "a.png")
    out = import_covers(src, tmp_path / "out", source="RAISE", size=64, grayscale=True)
    assert len(out) == 1
    im = Image.open(out[0]["path"])
    assert im.size == (64, 64) and im.mode == "L"


# ---------------------------------------------------------------- interim covers (T-007/T-008 stand-in)
def test_interim_covers_deterministic_and_shaped(tmp_path):
    from netsteg.dataset import make_interim_covers
    a = make_interim_covers(tmp_path / "a", count=5, size=48, grayscale=True, seed=42)
    b = make_interim_covers(tmp_path / "b", count=5, size=48, grayscale=True, seed=42)
    assert len(a) == 5
    for ra, rb in zip(a, b):
        assert ra["source"] == "interim-synthetic"
        with Image.open(ra["path"]) as im:
            assert im.size == (48, 48) and im.mode == "L"
        assert Path(ra["path"]).read_bytes() == Path(rb["path"]).read_bytes()   # deterministic


def test_interim_rgb_mode(tmp_path):
    from netsteg.dataset import make_interim_covers
    rows = make_interim_covers(tmp_path / "c", count=2, size=32, grayscale=False, seed=1)
    with Image.open(rows[0]["path"]) as im:
        assert im.mode == "RGB"


def test_check_leakage_still_runs_under_python_O():
    # An `assert` is stripped by `python -O`, which silently turned the leakage check off.
    import subprocess
    import sys
    code = ("from netsteg.dataset import check_leakage\n"
            "check_leakage([{'cover_id': 'c1', 'split': 'train'}, {'cover_id': 'c1', 'split': 'test'}])")
    r = subprocess.run([sys.executable, "-O", "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "split leakage" in r.stderr, r.stderr[-500:]
