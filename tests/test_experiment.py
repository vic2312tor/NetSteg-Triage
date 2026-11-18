"""`netsteg experiment` end to end on a tiny stand-in for BOSSbase (grayscale .pgm covers)."""
import json

import pytest
import numpy as np
from PIL import Image

from netsteg.experiment import find_results, run_experiment


def fake_boss(folder, n=24, size=96):
    folder.mkdir()
    rng = np.random.default_rng(0)
    y, x = np.mgrid[0:size, 0:size]
    for i in range(n):
        base = (np.sin(x / (5 + i % 7)) * 60 + np.cos(y / (4 + i % 5)) * 50 + 120 + rng.normal(0, 6, (size, size)))
        Image.fromarray(np.clip(base, 0, 255).astype(np.uint8), "L").save(folder / f"{i:05d}.pgm")


def test_experiment_runs_and_reports_every_research_question(tmp_path):
    fake_boss(tmp_path / "boss")
    out = tmp_path / "results" / "tiny"
    r = run_experiment(tmp_path / "boss", out, name="tiny", count=24, size=96, use_ml=False, workers=2, n_boot=20,
                       log=lambda m: None)
    assert r["split"] == {"train": 12, "calib": 5, "test": 7} and r["n"]["images"] == 7 * 11
    assert {"before", "after"} <= set(r["fusion"]) and "ci" in r["fusion"]["after"]
    assert {"rs", "spa", "chi_square", "structural"} <= set(r["layers"])                      # RQ3
    assert len(r["by_technique"]) == 12                                                     # RQ2: 9 pixel + 3 structural
    assert [p["prevalence"] for p in r["prevalence"]] == ["1:100", "1:1,000"]                  # RQ5
    s = json.loads((out / "summary.json").read_text())
    assert s["name"] == "tiny" and (out / "summary.md").read_text().startswith("# NetSteg evaluation: tiny")
    assert (out / "roc.png").exists() and (out / "thresholds.json").exists()
    assert find_results(tmp_path)[0]["name"] == "tiny"


def test_recalibration_splits_the_new_source_between_calibration_and_test(tmp_path):
    fake_boss(tmp_path / "boss")
    fake_boss(tmp_path / "raise", n=12, size=96)
    out = tmp_path / "results" / "recal"
    r = run_experiment(tmp_path / "boss", out, name="recal", test_covers=tmp_path / "raise", calib_covers=tmp_path / "raise",
                       count=24, size=96, use_ml=False, workers=2, n_boot=10, log=lambda m: None)
    assert r["recalibrated"] and r["mismatch"]
    assert "fusion" in r["without_recalibration"]          # baseline on the same test images
    assert "without recalibration" in (out / "summary.md").read_text()
    assert r["split"]["train"] == 12 and r["split"]["calib"] == 5 and r["split"]["test"] == 7
    cal = {p.stem for p in (out / "work" / "covers_new_source").glob("*.png")}
    assert len(cal) == 12                           # one import from the new source, split by cover: 5 calibration + 7 test
    test_ids = {p.name.split("-")[0] for p in (out / "work" / "test").glob("*.png")}
    assert len(test_ids) == 7 and test_ids <= cal   # test covers come from the new source


@pytest.mark.slow
def test_same_seed_trains_on_the_same_covers_whatever_the_test_source(tmp_path):
    fake_boss(tmp_path / "boss")
    fake_boss(tmp_path / "raise", n=10)
    kw = dict(count=24, size=96, use_ml=False, workers=2, n_boot=5, log=lambda m: None)
    a = run_experiment(tmp_path / "boss", tmp_path / "a", name="a", **kw)
    b = run_experiment(tmp_path / "boss", tmp_path / "b", name="b", test_covers=tmp_path / "raise", **kw)
    c = run_experiment(tmp_path / "boss", tmp_path / "c", name="c", test_covers=tmp_path / "raise",
                       calib_covers=tmp_path / "raise", **kw)
    assert a["train_covers_sha256"] == b["train_covers_sha256"] == c["train_covers_sha256"]
