"""results/ holds more than netsteg experiment runs: other tools' summary.json must be skipped, not crash.

A foreign summary (here the shape of the LSBM-specialist run: no "fusion", "layers" or "n")
used to reach the assistant and the Evaluation page, which index those keys directly.
"""
import json
import logging
import threading
import urllib.request

from netsteg.assistant import Assistant
from netsteg.experiment import EXPERIMENT_TYPE, find_results, is_experiment_summary
from netsteg.scan_server import ScanSession, make_handler

FOREIGN = {"experiment": "lsbm-specialist", "date": "2099-01-01", "model_a": {}, "model_b": {},
           "table_2x2": [[1, 2], [3, 4]], "false_alarm_audit": [], "seed": 1}
LEGACY = {"name": "legacy", "date": "2026-11-15", "n": {"images": 10}, "split": {"test": 1, "train": 1, "calib": 1},
          "fusion": {"before": {"clean_flagged": 0.2, "clean_high": 0.1, "dr_at_fpr": 0.3, "ci": {"dr_at_fpr": [0.2, 0.4]}},
                     "after": {"clean_flagged": 0.111, "clean_high": 0.022, "dr_at_fpr": 0.333,
                               "ci": {"dr_at_fpr": [0.3, 0.4]}}},
          "layers": {"spa": {"auc": 0.8, "dr_at_fpr": 0.3}}, "mismatch": False,
          "by_technique": [{"method": "lsb_replacement", "bpp": 0.2, "flagged": 0.9, "label": "LSB replacement"}],
          "prevalence": [{"prevalence": "1:100", "found_in_top_10pct": 0.7, "ci": [0.5, 0.9]}]}


def plant(root, name, data):
    d = root / "results" / name
    d.mkdir(parents=True)
    (d / "summary.json").write_text(data if isinstance(data, str) else json.dumps(data))


def test_find_results_keeps_experiments_and_logs_the_rest(tmp_path, caplog):
    plant(tmp_path, "lsbm-specialist", FOREIGN)
    plant(tmp_path, "carving", {"type": "netsteg-carving-eval", "date": "2099-01-01", "results": []})
    plant(tmp_path, "broken", "{not json")
    plant(tmp_path, "list", "[1, 2, 3]")
    plant(tmp_path, "legacy", LEGACY)
    plant(tmp_path, "typed", {**LEGACY, "name": "typed", "type": EXPERIMENT_TYPE, "date": "2026-11-16"})
    with caplog.at_level(logging.WARNING, logger="netsteg.experiment"):
        found = find_results(tmp_path)
    assert [r["name"] for r in found] == ["typed", "legacy"]
    skipped = " ".join(r.getMessage() for r in caplog.records)
    for name in ("lsbm-specialist", "carving", "broken", "list"):
        assert f"{name}/summary.json" in skipped, skipped


def test_is_experiment_summary_rejects_wrong_shapes():
    assert is_experiment_summary(LEGACY)
    assert not is_experiment_summary(FOREIGN)
    assert not is_experiment_summary({**LEGACY, "fusion": {"after": None}})
    assert not is_experiment_summary({**LEGACY, "type": "something-else"})
    assert not is_experiment_summary(["not", "a", "dict"])


def test_assistant_and_evaluation_page_survive_a_foreign_summary(tmp_path, results_root):
    plant(results_root, "lsbm-specialist", FOREIGN)
    s = ScanSession(results_root / "s")
    assert "0.8%" in Assistant(s).ask("how accurate is it?")["answer"]       # built-in figures, no crash
    from http.server import ThreadingHTTPServer
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{httpd.server_address[1]}/evaluation").read().decode()
        assert all(f"RQ{i}" in page for i in range(1, 6))
    finally:
        httpd.shutdown()
        httpd.server_close()
