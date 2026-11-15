"""`netsteg experiment` end to end on a tiny stand-in for BOSSbase (grayscale .pgm covers)."""
import json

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
