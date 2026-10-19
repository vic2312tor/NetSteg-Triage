"""
WS6: End-to-End Triage Reporting Demonstration
Simulates pipeline output adhering to Contract 4 and generates sample reports.
"""

from pathlib import Path
from netsteg.reporter import TriageReporter


def run_demo():
    print("[*] Starting NetSteg-Triage WS6 End-to-End Demonstration...")

    demo_triage_records = [
        {
            "artifact_id": "A-000101",
            "rank": 1,
            "suspicion": 0.9850,
            "tier": "high",
            "fired_layers": ["structural", "chi_square"],
            "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "provenance": {
                "pcap_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
                "stream_id": 12,
                "protocol": "http",
                "src": "192.168.1.105:80",
                "dst": "192.168.1.200:49312",
            },
        },
        {
            "artifact_id": "A-000102",
            "rank": 2,
            "suspicion": 0.7620,
            "tier": "medium",
            "fired_layers": ["rs", "spa"],
            "sha256": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
            "provenance": {
                "pcap_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
                "stream_id": 14,
                "protocol": "http",
                "src": "192.168.1.105:80",
                "dst": "192.168.1.200:49314",
            },
        },
        {
            "artifact_id": "A-000103",
            "rank": 3,
            "suspicion": 0.1200,
            "tier": "low",
            "fired_layers": [],
            "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
            "provenance": {
                "pcap_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
                "stream_id": 19,
                "protocol": "smb",
                "src": "10.0.0.5:445",
                "dst": "10.0.0.42:51200",
            },
        },
    ]

    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    csv_out = reports_dir / "demo_triage_summary.csv"
    html_out = reports_dir / "demo_triage_dashboard.html"

    reporter = TriageReporter(demo_triage_records, validate=True)
    reporter.to_csv(csv_out)
    reporter.to_html(
        html_out,
        title="NetSteg Demo Investigation",
        pcap_name="sample_exfiltration.pcap",
    )

    print(f"[+] Validation: All {len(demo_triage_records)} records conform to Contract 4.")
    print(f"[+] CSV Report Generated:  {csv_out.resolve()}")
    print(f"[+] HTML Report Generated: {html_out.resolve()}")
    print("[*] Demonstration completed successfully.")


if __name__ == "__main__":
    run_demo()