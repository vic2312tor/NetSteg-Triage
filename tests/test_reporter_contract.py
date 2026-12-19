"""
TriageReporter: Contract 4 compliance and the HTML/CSV outputs.
"""

from pathlib import Path
import pytest
from netsteg.reporter import ContractValidationError, TriageReporter


@pytest.fixture
def valid_records():
    return [
        {
            "artifact_id": "A-000137",
            "rank": 1,
            "suspicion": 0.97,
            "tier": "high",
            "fired_layers": ["structural", "chi_square"],
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "provenance": {
                "pcap_sha256": "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
                "stream_id": 42,
                "protocol": "http",
                "src": "10.0.0.2:80",
                "dst": "10.0.0.3:51522",
            },
        },
        {
            "artifact_id": "A-000138",
            "rank": 2,
            "suspicion": 0.45,
            "tier": "medium",
            "fired_layers": ["spa"],
            "sha256": "d41d8cd98f00b204e9800998ecf8427e00000000000000000000000000000000",
            "provenance": {
                "pcap_sha256": "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
                "stream_id": 43,
                "protocol": "http",
                "src": "10.0.0.2:80",
                "dst": "10.0.0.3:51523",
            },
        },
    ]


def test_reporter_validation_success(valid_records):
    reporter = TriageReporter(valid_records, validate=True)
    assert len(reporter.records) == 2


def test_reporter_validation_failure():
    invalid_record = {
        "artifact_id": "A-000999",
        # missing 'rank', 'suspicion', 'tier', etc.
    }
    with pytest.raises(ContractValidationError):
        TriageReporter([invalid_record], validate=True)


@pytest.mark.parametrize("field,bad", [("rank", True), ("suspicion", False)])
def test_reporter_rejects_booleans_for_numeric_fields(valid_records, field, bad):
    rec = {**valid_records[0], field: bad}
    with pytest.raises(ContractValidationError):
        TriageReporter([rec], validate=True)


def test_export_csv_and_html(valid_records, tmp_path: Path):
    reporter = TriageReporter(valid_records)

    csv_path = tmp_path / "triage.csv"
    html_path = tmp_path / "triage.html"

    reporter.to_csv(csv_path)
    reporter.to_html(html_path, title="Unit Test Triage Run")

    assert csv_path.exists()
    assert html_path.exists()

    csv_content = csv_path.read_text(encoding="utf-8")
    assert "A-000137" in csv_content
    assert "structural;chi_square" in csv_content

    html_content = html_path.read_text(encoding="utf-8")
    assert "Unit Test Triage Run" in html_content
    assert "badge-high" in html_content

def test_interactive_report_carries_details_and_hidden_answer_key(tmp_path):
    rec = {"artifact_id": "A-000001", "rank": 1, "suspicion": 0.9, "tier": "high",
           "fired_layers": ["rs"], "sha256": "a" * 64,
           "provenance": {"pcap_sha256": "b" * 64, "stream_id": 1, "protocol": "http",
                          "src": "203.0.113.10:80", "dst": "10.20.0.5:5000"}}
    details = {"A-000001": {"image": "artifacts/A-000001.png", "filename": "</script><b>x",
                            "layers": [{"layer": "rs", "score": 0.8, "threshold": 0.59, "fired": True,
                                        "flags": [], "explanation": "RS estimate"}]}}
    out = TriageReporter([rec]).to_html(tmp_path / "r.html", details=details,
                                        answer_key={"A-000001": "lsb_replacement - correct"})
    html = out.read_text(encoding="utf-8")
    assert 'id="report-data"' in html and "artifacts/A-000001.png" in html
    assert "Show answer key" in html and "lsb_replacement - correct" in html
    assert "</script><b>x" not in html          # data inside <script> is escaped
    assert "203.0.113.10:80" in html
