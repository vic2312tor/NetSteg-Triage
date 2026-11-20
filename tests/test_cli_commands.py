"""The `netsteg` command end to end on a small five-protocol capture: every subcommand
parses, and the analysis commands chain (intake → verify → extract → triage → thresholds
→ evaluate → report) with the exit codes scripts rely on."""
import json
from pathlib import Path

import pytest

from netsteg import cli

SUBCOMMANDS = ["intake", "verify", "extract", "extract-http", "extract-smtp", "extract-ftp", "extract-smb",
               "carve", "triage", "thresholds", "calibrate", "unranked", "report", "benchmark", "evaluate",
               "demo", "experiment", "carving-eval", "scan", "users", "audit"]


@pytest.mark.parametrize("name", SUBCOMMANDS)
def test_every_subcommand_has_help(name, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main([name, "--help"])
    assert e.value.code == 0
    assert "usage: netsteg " + name in capsys.readouterr().out


def test_no_command_prints_help_and_succeeds(capsys):
    assert cli.main([]) == 0
    assert "triage" in capsys.readouterr().out


def test_missing_input_is_an_error_not_a_traceback(tmp_path, capsys):
    assert cli.main(["triage", str(tmp_path / "nope.pcap"), "--out", str(tmp_path / "o")]) == 2
    assert "ERROR" in capsys.readouterr().err


def test_custody_extraction_triage_and_evaluation_chain(small_capture, tmp_path, capsys):
    pcap, truth = small_capture

    assert cli.main(["intake", str(pcap), "--store", str(tmp_path / "ev"), "--examiner", "tester"]) == 0
    record = next((tmp_path / "ev").rglob("intake.json"))
    assert cli.main(["verify", str(record)]) == 0

    assert cli.main(["extract", str(pcap), "--out", str(tmp_path / "x"), "--manifest", str(truth)]) == 0
    out = capsys.readouterr().out
    assert "PNGs recovered: 10" in out and "Manifest match: 10/10" in out

    run = tmp_path / "run"
    assert cli.main(["triage", str(pcap), "--out", str(run)]) == 0
    assert "Triaged 10 image(s)" in capsys.readouterr().out
    triage = [json.loads(x) for x in (run / "triage.jsonl").read_text().splitlines() if x.strip()]
    assert sorted(t["rank"] for t in triage) == list(range(1, 11))

    thr = tmp_path / "thr.json"
    assert cli.main(["thresholds", str(run), "--manifest", str(truth), "--out", str(thr)]) == 0
    assert json.loads(thr.read_text())["type"] == "netsteg-operating-points"

    assert cli.main(["evaluate", str(run), "--manifest", str(truth), "--out", str(tmp_path / "eval")]) == 0
    assert "Scored 10 image(s): 4 stego, 6 cover" in capsys.readouterr().out

    assert cli.main(["report", str(run / "triage.jsonl"), "--out", str(tmp_path / "rep")]) == 0
    assert (tmp_path / "rep" / "triage.html").exists() and (tmp_path / "rep" / "triage.csv").exists()

    assert cli.main(["unranked", str(pcap), "--out", str(tmp_path / "u")]) == 0


def test_verify_exit_code_3_when_the_evidence_changed(small_capture, tmp_path):
    pcap, _ = small_capture
    copy = tmp_path / "c.pcap"
    copy.write_bytes(pcap.read_bytes())
    assert cli.main(["intake", str(copy), "--store", str(tmp_path / "ev")]) == 0
    record = next((tmp_path / "ev").rglob("intake.json"))
    working = Path(json.loads(record.read_text())["working_copy"])
    working.chmod(0o644)
    working.write_bytes(working.read_bytes() + b"x")
    assert cli.main(["verify", str(record)]) == 3
