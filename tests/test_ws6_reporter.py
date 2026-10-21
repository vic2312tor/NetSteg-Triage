"""
WS6 Test Suite: Verifies Contract 4 compliance and TriageReporter outputs.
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