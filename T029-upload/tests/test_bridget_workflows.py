"""Integration regressions using actual synthetic HTTP packet captures."""
import hashlib
import json

from netsteg.cli import main
from netsteg.workflows import benchmark
from netsteg.reporter import TriageReporter
from test_http_extract import capture, png, REQ, resp


def test_pcap_to_unranked_json(tmp_path):
    body = png()
    pcap = capture(tmp_path, REQ, resp(body))
    out = tmp_path / "run"
    assert main(["triage", str(pcap), "--out", str(out)]) == 0
    records = json.loads((out / "unranked.json").read_text())
    assert len(records) == 1
    assert records[0]["sha256"] == hashlib.sha256(body).hexdigest()
    assert records[0]["pcap_sha256"] == hashlib.sha256(pcap.read_bytes()).hexdigest()
    assert "suspicion" not in records[0]


def test_benchmark_measures_capture(tmp_path):
    pcap = capture(tmp_path, REQ, resp(png()))
    out = tmp_path / "bench.json"
    assert benchmark(pcap, out, repeats=2) == 0
    result = json.loads(out.read_text())
    assert result["artifact_counts"] == [1, 1]
    assert len(result["seconds"]) == 2
    assert result["seconds_per_100_MB"] > 0


def test_missing_input_returns_error(tmp_path):
    assert main(["triage", str(tmp_path / "missing.pcap"), "--out", str(tmp_path / "out")]) == 2


def test_html_escapes_untrusted_metadata(tmp_path):
    rec = {"artifact_id": "<script>alert(1)</script>", "rank": 1,
           "suspicion": 0.5, "tier": "medium", "fired_layers": [],
           "sha256": "a" * 64,
           "provenance": {"pcap_sha256": "b" * 64, "stream_id": 1, "protocol": "http"}}
    out = tmp_path / "report.html"
    TriageReporter([rec]).to_html(out, title="<script>bad</script>")
    text = out.read_text(encoding="utf-8")
    assert "<script>bad</script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text


def test_jinja_empty_report_and_metadata(tmp_path):
    out = tmp_path / "empty.html"
    TriageReporter().to_html(out, title="A & B", pcap_name='<capture> {{ 7 * 7 }}')
    text = out.read_text(encoding="utf-8")
    assert "No records available." in text
    assert "A &amp; B" in text
    assert "&lt;capture&gt; {{ 7 * 7 }}" in text


def test_report_cli_exports_html_and_csv(tmp_path):
    rec = {"artifact_id": "sample", "rank": 1, "suspicion": 0.5,
           "tier": "medium", "fired_layers": ["structural"], "sha256": "a" * 64,
           "provenance": {"pcap_sha256": "b" * 64, "stream_id": 1,
                          "protocol": "<img src=x onerror=alert(1)>"}}
    source = tmp_path / "records.json"
    source.write_text(json.dumps([rec]), encoding="utf-8")
    out = tmp_path / "reports"
    assert main(["report", str(source), "--out", str(out)]) == 0
    html = (out / "triage.html").read_text(encoding="utf-8")
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "<img src=x" not in html
    import csv
    with (out / "triage.csv").open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["artifact_id"] == "sample"
    assert rows[0]["pcap_sha256"] == "b" * 64
