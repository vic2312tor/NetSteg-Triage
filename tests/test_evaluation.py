"""Tests for the evaluation harness (T-023): metrics, ground-truth join, CLI."""
import csv
import json

import numpy as np
import pytest
from sklearn.metrics import roc_auc_score

from netsteg.cli import main
from netsteg.evaluation import metrics
from netsteg.evaluation.harness import evaluate, evaluate_run, join_ground_truth, read_manifest


def test_roc_auc_matches_sklearn_including_ties():
    rng = np.random.default_rng(1)
    y = rng.integers(0, 2, 300)
    s = np.round(rng.random(300) * 0.6 + y * 0.3, 1)        # coarse scores force ties
    assert metrics.roc_auc(y, s) == pytest.approx(roc_auc_score(y, s))


def test_roc_curve_endpoints_and_perfect_separation():
    fpr, tpr, thr = metrics.roc_curve([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9])
    assert (fpr[0], tpr[0], fpr[-1], tpr[-1]) == (0.0, 0.0, 1.0, 1.0)
    assert thr[0] == float("inf")
    assert metrics.roc_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]) == 1.0


def test_dr_at_fpr_respects_the_false_positive_budget():
    # 200 covers: 1% FPR allows two false positives. Covers score 0.00..0.199;
    # the top two covers sit at 0.198 and 0.199.
    covers = [i / 1000 for i in range(200)]
    stego = [0.5] * 6 + [0.1985] * 2 + [0.05] * 2          # 6 clear, 2 reachable with 1 FP, 2 buried
    y = [0] * 200 + [1] * 10
    op = metrics.operating_point(y, covers + stego, 0.01)
    assert op["fpr"] <= 0.01
    assert op["tpr"] == pytest.approx(0.8)
    assert metrics.dr_at_fpr(y, covers + stego, 0.0) == pytest.approx(0.6)


def test_dr_is_zero_when_a_cover_outranks_every_stego():
    assert metrics.dr_at_fpr([0, 0, 1, 1], [0.99, 0.1, 0.5, 0.6], 0.01) == 0.0


def test_bootstrap_ci_brackets_the_estimate_and_is_reproducible():
    rng = np.random.default_rng(2)
    y = np.r_[np.zeros(150, int), np.ones(150, int)]
    s = np.r_[rng.normal(0, 1, 150), rng.normal(1, 1, 150)]
    lo, hi = metrics.bootstrap_ci(y, s, metrics.roc_auc, n_boot=300, seed=7)
    assert lo < metrics.roc_auc(y, s) < hi
    assert (lo, hi) == metrics.bootstrap_ci(y, s, metrics.roc_auc, n_boot=300, seed=7)


def test_mcnemar_exact_p_value():
    y = [1] * 10
    a = [1] * 10                       # A right on all ten
    b = [1] * 2 + [0] * 8              # B wrong on eight of them
    r = metrics.mcnemar(y, a, b)
    assert (r["a_only_correct"], r["b_only_correct"]) == (8, 0)
    assert r["p_value"] == pytest.approx(2 / 2 ** 8)
    assert metrics.mcnemar(y, a, a)["p_value"] == 1.0


def test_recall_in_top_and_prevalence_resampling():
    y = [1, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    s = [0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1, 0.0]
    assert metrics.recall_in_top(y, s, 0.10) == 0.5
    w = metrics.recall_at_prevalence(y, s, ratio=100, n_trials=50, seed=3)
    assert w["stego_sampled"] == 1 and w["effective_ratio"] == "1:8"
    assert 0.0 < w["mean_recall"] < 1.0


def test_metrics_reject_bad_input():
    with pytest.raises(ValueError):
        metrics.roc_curve([1, 1], [0.2, 0.3])              # one class only
    with pytest.raises(ValueError):
        metrics.roc_curve([0, 2], [0.2, 0.3])              # label outside 0/1


# ---- harness -----------------------------------------------------------------

def _fixture(tmp_path, n=20):
    """A fake triage run: stego images score high on 'ml', covers low."""
    manifest, triage, detections = [], [], []
    for i in range(n):
        label = i % 2
        sha = f"{i:064x}"
        manifest.append({"image_id": f"img_{i}", "cover_id": f"img_{i // 2}", "source": "test",
                         "method": "lsb_replacement" if label else "cover",
                         "payload_bpp": 0.2 if label else 0.0, "seed": 1, "split": "test",
                         "label": label, "sha256": sha})
        suspicion = 0.9 - i * 0.001 if label else 0.1 + i * 0.001
        aid = f"A-{i:06d}"
        triage.append({"artifact_id": aid, "rank": 0, "suspicion": suspicion, "tier": "low",
                       "fired_layers": [], "sha256": sha,
                       "provenance": {"pcap_sha256": "b" * 64, "stream_id": i, "protocol": "http"}})
        detections.append({"artifact_id": aid, "layer": "ml", "score": suspicion})
        detections.append({"artifact_id": aid, "layer": "chi_square", "score": 0.5})   # uninformative
    triage.append({"artifact_id": "A-stray", "rank": 0, "suspicion": 0.5, "tier": "low",
                   "fired_layers": [], "sha256": "f" * 64, "provenance": {}})          # not in manifest

    run = tmp_path / "run"
    run.mkdir()
    (run / "triage.jsonl").write_text("\n".join(json.dumps(r) for r in triage) + "\n")
    (run / "detections.jsonl").write_text("\n".join(json.dumps(r) for r in detections) + "\n")
    mpath = tmp_path / "manifest.csv"
    with mpath.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(manifest[0]))
        w.writeheader()
        w.writerows(manifest)
    return run, mpath, triage, detections


def test_join_matches_by_sha256_and_counts_strays(tmp_path):
    run, mpath, triage, detections = _fixture(tmp_path)
    rows, unmatched = join_ground_truth(triage, read_manifest(mpath), detections)
    assert len(rows) == 20 and unmatched == 1
    assert {"fused", "ml", "chi_square", "label", "method", "payload_bpp"} <= set(rows[0])


def test_evaluate_run_writes_results_and_compares_layers(tmp_path):
    run, mpath, _, _ = _fixture(tmp_path)
    r = evaluate_run(run, mpath, n_boot=50)
    saved = json.loads((run / "evaluation.json").read_text())      # strict JSON: no Infinity
    assert saved["n_scored"] == 20 and saved["n_unmatched"] == 1
    assert saved["fused"]["roc_auc"] == 1.0 and saved["fused"]["dr_at_1pct_fpr"] == 1.0
    assert saved["layers"]["ml"]["roc_auc"] == 1.0
    assert saved["layers"]["chi_square"]["roc_auc"] == 0.5
    assert saved["layers"]["chi_square"]["dr_at_1pct_fpr"] == 0.0
    assert saved["layers"]["chi_square"]["threshold_at_1pct_fpr"] is None
    assert saved["layers"]["chi_square"]["mcnemar_vs_fused"]["fused_only_correct"] == 10
    assert saved["fused_detection_by_condition"] == [
        {"method": "lsb_replacement", "payload_bpp": 0.2, "n": 10, "detection_rate": 1.0}]
    assert saved["fused_false_positive_rate"] == 0.0
    with open(r["roc_csv"]) as f:
        assert next(csv.reader(f)) == ["fpr", "tpr", "threshold"]


def test_evaluate_without_detections_still_scores_the_fused_rank(tmp_path):
    run, mpath, _, _ = _fixture(tmp_path)
    (run / "detections.jsonl").unlink()
    r = evaluate_run(run, mpath, n_boot=20)
    assert r["layers"] == {} and r["notes"]
    assert r["fused"]["roc_auc"] == 1.0


def test_evaluate_needs_both_classes():
    rows = [{"artifact_id": "a", "label": 1, "method": "x", "payload_bpp": 0.1, "fused": 0.9}]
    with pytest.raises(ValueError):
        evaluate(rows)


def test_cli_evaluate(tmp_path, capsys):
    run, mpath, _, _ = _fixture(tmp_path)
    out = tmp_path / "eval"
    assert main(["evaluate", str(run), "--manifest", str(mpath), "--out", str(out), "--bootstrap", "20"]) == 0
    assert (out / "evaluation.json").exists() and (out / "roc.csv").exists()
    assert "Fused ROC-AUC" in capsys.readouterr().out
    assert main(["evaluate", str(tmp_path / "nope"), "--manifest", str(mpath)]) == 2
