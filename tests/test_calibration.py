"""Tests for score calibration (T-028): Platt and isotonic, file format, pipeline wiring."""
import csv
import json

import numpy as np
import pytest

from netsteg.cli import main
from netsteg.evaluation import metrics
from netsteg.evaluation.harness import evaluate_run
from netsteg.scoring import calibration as cal


def _noisy(n=2000, seed=0):
    """Scores that rank well but are badly calibrated: true P(stego | s) = s ** 3."""
    rng = np.random.default_rng(seed)
    s = rng.random(n)
    y = (rng.random(n) < s ** 3).astype(int)
    return s, y


@pytest.mark.parametrize("method", cal.METHODS)
def test_calibration_improves_brier_and_ece_on_held_out_data(method):
    s_fit, y_fit = _noisy(seed=1)
    s_new, y_new = _noisy(seed=2)
    model = cal.fit(s_fit, y_fit, method)
    p = cal.apply(model, s_new)
    assert ((p >= 0) & (p <= 1)).all()
    assert metrics.brier_score(y_new, p) < metrics.brier_score(y_new, s_new)
    assert metrics.expected_calibration_error(y_new, p) < metrics.expected_calibration_error(y_new, s_new)


@pytest.mark.parametrize("method", cal.METHODS)
def test_calibration_never_reorders_scores(method):
    s, y = _noisy(seed=3)
    model = cal.fit(s, y, method)
    grid = np.linspace(0, 1, 201)
    assert (np.diff(cal.apply(model, grid)) >= -1e-12).all()


def test_platt_stays_finite_on_perfectly_separated_data():
    s = [0.1, 0.15, 0.2, 0.8, 0.85, 0.9]
    model = cal.fit(s, [0, 0, 0, 1, 1, 1], "platt")
    assert np.isfinite([model["a"], model["b"]]).all() and model["a"] > 0
    p = cal.apply(model, s)
    assert p[0] < 0.5 < p[-1] and 0 < p[0] and p[-1] < 1
    assert model["notes"]                                   # small-sample warning recorded


def test_isotonic_clips_outside_the_fitted_range():
    model = cal.fit([0.2, 0.3, 0.6, 0.7], [0, 0, 1, 1], "isotonic")
    assert cal.apply(model, [0.0, 1.0]).tolist() == [0.0, 1.0]


def test_fit_rejects_bad_input():
    with pytest.raises(ValueError):
        cal.fit([0.1, 0.2], [1, 1])                         # one class only
    with pytest.raises(ValueError):
        cal.fit([0.1, 0.2], [0, 1], "temperature")


def test_model_round_trips_as_plain_json(tmp_path):
    s, y = _noisy(n=300, seed=4)
    for method in cal.METHODS:
        model = cal.fit(s, y, method)
        path = cal.save(model, tmp_path / method / "calibration.json")
        again = cal.load(path)
        assert again == json.loads(path.read_text())
        assert np.allclose(cal.apply(again, s), cal.apply(model, s))


def test_load_refuses_files_that_are_not_calibration_models(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"method": "platt", "a": 1, "b": 0}))
    with pytest.raises(ValueError):
        cal.load(p)


def test_calibrate_records_adds_probability_and_keeps_the_ranking():
    recs = [{"artifact_id": "A", "rank": 1, "suspicion": 0.9, "tier": "high"},
            {"artifact_id": "B", "rank": 2, "suspicion": 0.2, "tier": "low"}]
    model = cal.fit([0.1, 0.3, 0.7, 0.9], [0, 0, 1, 1], "platt")
    out = cal.calibrate_records(recs, model)
    assert [(r["rank"], r["suspicion"], r["tier"]) for r in out] == [(1, 0.9, "high"), (2, 0.2, "low")]
    assert out[0]["probability"] > out[1]["probability"]
    assert cal.calibrate_records([], model) == []


# ---- fitting from a run, and the CLI ------------------------------------------

def _labelled_run(tmp_path, n=200, seed=5):
    """A fake triage run over a manifest with train and test splits."""
    rng = np.random.default_rng(seed)
    manifest, triage = [], []
    for i in range(n):
        s = float(rng.random())
        label = int(rng.random() < s ** 3)
        sha = f"{i:064x}"
        manifest.append({"image_id": f"img_{i}", "cover_id": f"c_{i}", "source": "test",
                         "method": "lsb_replacement" if label else "cover",
                         "payload_bpp": 0.2 if label else 0.0, "seed": 1,
                         "split": "train" if i % 2 else "test", "label": label, "sha256": sha})
        triage.append({"artifact_id": f"A-{i:06d}", "rank": i + 1, "suspicion": round(s, 4),
                       "tier": "low", "fired_layers": [], "sha256": sha,
                       "provenance": {"pcap_sha256": "b" * 64, "stream_id": i, "protocol": "http"}})
    run = tmp_path / "run"
    run.mkdir()
    (run / "triage.jsonl").write_text("\n".join(json.dumps(r) for r in triage) + "\n")
    mpath = tmp_path / "manifest.csv"
    with mpath.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(manifest[0]))
        w.writeheader()
        w.writerows(manifest)
    return run, mpath, triage


def test_fit_from_run_uses_only_the_requested_split(tmp_path):
    run, mpath, _ = _labelled_run(tmp_path)
    assert cal.fit_from_run(run, mpath)["fitted_on"]["n"] == 100            # train half only
    assert cal.fit_from_run(run, mpath, split=None)["fitted_on"]["n"] == 200
    with pytest.raises(ValueError):
        cal.fit_from_run(run, mpath, split="validation")


def test_cli_calibrate_then_evaluate_reports_calibration_quality(tmp_path, capsys):
    run, mpath, triage = _labelled_run(tmp_path, n=600)
    out = tmp_path / "models" / "calibration.json"
    assert main(["calibrate", str(run), "--manifest", str(mpath), "--out", str(out),
                 "--method", "isotonic"]) == 0
    assert "fitted on 300 image(s) from split 'train'" in capsys.readouterr().out

    # Apply to the held-out half and evaluate it.
    model = cal.load(out)
    held_out = cal.calibrate_records([t for i, t in enumerate(triage) if i % 2 == 0], model)
    test_run = tmp_path / "test_run"
    test_run.mkdir()
    (test_run / "triage.jsonl").write_text("\n".join(json.dumps(r) for r in held_out) + "\n")
    r = evaluate_run(test_run, mpath, n_boot=20)
    k = r["calibration"]
    assert k["brier_calibrated"] < k["brier_raw_suspicion"]
    assert k["ece_calibrated"] < k["ece_raw_suspicion"]

    assert main(["calibrate", str(tmp_path / "nope"), "--manifest", str(mpath)]) == 2


def test_triage_pipeline_applies_a_calibration_file(tmp_path):
    from test_http_extract import REQ, capture, png, resp
    from netsteg.pipeline import run_triage

    model = cal.fit([0.1, 0.3, 0.7, 0.9], [0, 0, 1, 1], "platt")
    path = cal.save(model, tmp_path / "calibration.json")
    out = tmp_path / "run"
    summary = run_triage(capture(tmp_path, REQ, resp(png())), out, calibration=path)
    records = [json.loads(line) for line in (out / "triage.jsonl").read_text().splitlines()]
    assert summary["calibrated"] is True
    assert all(0.0 <= r["probability"] <= 1.0 for r in records)
    assert len(records) == 1
    assert (out / "report.html").exists()                    # the report still accepts the records
