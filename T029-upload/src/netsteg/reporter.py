"""
WS6: NetSteg Triage Reporting Module
Validates triage records against Contract 4 and generates CSV and HTML reports.
"""

from __future__ import annotations

import csv
import json
from jinja2 import Environment, StrictUndefined
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union


class ContractValidationError(ValueError):
    """Raised when a record fails to satisfy Contract 4 specifications."""
    pass


class TriageReporter:
    """
    Handles ingestion, Contract 4 validation, and report export (CSV/HTML)
    for NetSteg triage records.
    """

    ALLOWED_TIERS: Set[str] = {"high", "medium", "low"}
    REQUIRED_RECORD_KEYS: Set[str] = {
        "artifact_id",
        "rank",
        "suspicion",
        "tier",
        "fired_layers",
        "sha256",
        "provenance",
    }
    REQUIRED_PROVENANCE_KEYS: Set[str] = {
        "pcap_sha256",
        "stream_id",
        "protocol",
    }

    CSV_HEADERS: List[str] = [
        "rank",
        "artifact_id",
        "tier",
        "suspicion",
        "fired_layers",
        "sha256",
        "protocol",
        "src",
        "dst",
        "stream_id",
        "pcap_sha256",
    ]

    def __init__(self, records: Optional[List[Dict[str, Any]]] = None, validate: bool = True):
        self.records: List[Dict[str, Any]] = []
        if records:
            if validate:
                for idx, r in enumerate(records):
                    self.validate_record(r, index=idx)
            self.records = records
            self._sort_records()

    def _sort_records(self) -> None:
        """Sort records ascending by rank, defaulting to end if rank is missing."""
        self.records.sort(key=lambda r: r.get("rank", 999999))

    @classmethod
    def validate_record(cls, record: Dict[str, Any], index: Optional[int] = None) -> None:
        """
        Validates a single record against Contract 4 (docs/interfaces.md).
        Raises ContractValidationError if any field is missing or invalid.
        """
        prefix = f"Record at index {index}: " if index is not None else "Record: "

        if not isinstance(record, dict):
            raise ContractValidationError(f"{prefix}must be a JSON object / dict.")

        missing_keys = cls.REQUIRED_RECORD_KEYS - set(record.keys())
        if missing_keys:
            raise ContractValidationError(f"{prefix}missing required Contract 4 keys: {missing_keys}")

        # artifact_id
        if not isinstance(record["artifact_id"], str) or not record["artifact_id"].strip():
            raise ContractValidationError(f"{prefix}'artifact_id' must be a non-empty string.")

        # rank
        if not isinstance(record["rank"], int):
            raise ContractValidationError(f"{prefix}'rank' must be an integer.")

        # suspicion
        suspicion = record["suspicion"]
        if not isinstance(suspicion, (int, float)) or not (0.0 <= float(suspicion) <= 1.0):
            raise ContractValidationError(f"{prefix}'suspicion' must be a float in range [0.0, 1.0].")

        # tier
        tier = str(record["tier"]).lower()
        if tier not in cls.ALLOWED_TIERS:
            raise ContractValidationError(f"{prefix}'tier' must be one of {cls.ALLOWED_TIERS}, got '{record['tier']}'.")

        # fired_layers
        if not isinstance(record["fired_layers"], list):
            raise ContractValidationError(f"{prefix}'fired_layers' must be a list of strings.")
        for layer in record["fired_layers"]:
            if not isinstance(layer, str):
                raise ContractValidationError(f"{prefix}fired_layers elements must be strings.")

        # sha256
        if not isinstance(record["sha256"], str) or not record["sha256"].strip():
            raise ContractValidationError(f"{prefix}'sha256' must be a non-empty string.")

        # provenance
        prov = record["provenance"]
        if not isinstance(prov, dict):
            raise ContractValidationError(f"{prefix}'provenance' must be a dictionary.")

        missing_prov = cls.REQUIRED_PROVENANCE_KEYS - set(prov.keys())
        if missing_prov:
            raise ContractValidationError(f"{prefix}provenance missing keys: {missing_prov}")

    def load_json(self, file_path: Union[str, Path], validate: bool = True) -> List[Dict[str, Any]]:
        """
        Loads records from a standard JSON array or line-delimited JSON (NDJSON) file.
        """
        p = Path(file_path)
        if not p.is_file():
            raise FileNotFoundError(f"Triage file not found: {p}")

        raw_content = p.read_text(encoding="utf-8").strip()
        if not raw_content:
            self.records = []
            return self.records

        parsed_records: List[Dict[str, Any]] = []

        if raw_content.startswith("["):
            data = json.loads(raw_content)
            if not isinstance(data, list):
                raise ContractValidationError("Top-level JSON payload must be an array.")
            parsed_records = data
        else:
            for line_no, line in enumerate(raw_content.splitlines(), start=1):
                clean_line = line.strip()
                if not clean_line:
                    continue
                try:
                    parsed_records.append(json.loads(clean_line))
                except json.JSONDecodeError as err:
                    raise ContractValidationError(f"Invalid NDJSON syntax on line {line_no}: {err}") from err

        if validate:
            for idx, r in enumerate(parsed_records):
                self.validate_record(r, index=idx)

        self.records = parsed_records
        self._sort_records()
        return self.records

    def to_csv(self, output_path: Union[str, Path]) -> Path:
        """
        Exports triage records to CSV matching the interface contracts.
        """
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)

        with out.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=self.CSV_HEADERS, extrasaction="ignore")
            writer.writeheader()

            for rec in self.records:
                prov = rec.get("provenance") or {}
                row = {
                    "rank": rec.get("rank", ""),
                    "artifact_id": rec.get("artifact_id", ""),
                    "tier": str(rec.get("tier", "")).lower(),
                    "suspicion": f"{float(rec.get('suspicion', 0.0)):.4f}",
                    "fired_layers": ";".join(rec.get("fired_layers", [])),
                    "sha256": rec.get("sha256", ""),
                    "protocol": prov.get("protocol", ""),
                    "src": prov.get("src", ""),
                    "dst": prov.get("dst", ""),
                    "stream_id": prov.get("stream_id", ""),
                    "pcap_sha256": prov.get("pcap_sha256", ""),
                }
                writer.writerow(row)

        return out

    def to_html(
        self,
        output_path: Union[str, Path],
        title: str = "NetSteg Triage Dashboard",
        pcap_name: Optional[str] = None
    ) -> Path:
        """
        Generates a standalone, dark-themed HTML report with summary analytics.
        """
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)

        total = len(self.records)
        high = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "high")
        medium = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "medium")
        low = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "low")

        subtitle_text = f"PCAP: {pcap_name} | " if pcap_name else ""
        subtitle_text += "M.S. Cybersecurity Capstone - Group 6 (Fall 2026)"
        # Autoescape every value from capture metadata and report records.
        env = Environment(autoescape=True, undefined=StrictUndefined)
        template = env.from_string(_HTML_TEMPLATE)
        html = template.render(title=title, subtitle_text=subtitle_text,
                               total=total, high=high, medium=medium, low=low,
                               records=self.records)
        out.write_text(html, encoding="utf-8")
        return out


_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{{ title }}</title>
  <style>
    :root {
      --bg: #0b0f19;
      --card-bg: #151d30;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --border: #243049;
      --high: #ef4444;
      --med: #f59e0b;
      --low: #10b981;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 2.5rem 3rem;
    }
    header {
      margin-bottom: 2rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.25rem;
    }
    h1 { margin: 0 0 0.5rem 0; font-size: 1.85rem; font-weight: 700; }
    .subtitle { color: var(--text-muted); font-size: 0.9rem; }
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 1.25rem;
      margin-bottom: 2.5rem;
    }
    .stat-card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.25rem;
      text-align: center;
    }
    .stat-card .num { font-size: 2.25rem; font-weight: 800; margin-bottom: 0.25rem; }
    .stat-card.total .num { color: #38bdf8; }
    .stat-card.high .num { color: var(--high); }
    .stat-card.med .num { color: var(--med); }
    .stat-card.low .num { color: var(--low); }
    .stat-card .lbl { color: var(--text-muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .table-container {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow-x: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
    }
    th, td {
      padding: 0.85rem 1.1rem;
      border-bottom: 1px solid var(--border);
      font-size: 0.875rem;
    }
    th {
      background: #101726;
      color: var(--text-muted);
      text-transform: uppercase;
      font-size: 0.75rem;
      letter-spacing: 0.05em;
    }
    tr:last-child td { border-bottom: none; }
    tr:hover { background: rgba(255, 255, 255, 0.015); }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #38bdf8; }
    .hash { color: var(--text-muted); }
    .text-muted { color: var(--text-muted); }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.6rem;
      border-radius: 9999px;
      font-size: 0.75rem;
      font-weight: 700;
    }
    .badge-high { background: rgba(239, 68, 68, 0.15); color: var(--high); border: 1px solid var(--high); }
    .badge-med { background: rgba(245, 158, 11, 0.15); color: var(--med); border: 1px solid var(--med); }
    .badge-low { background: rgba(16, 185, 129, 0.15); color: var(--low); border: 1px solid var(--low); }
    .layer-badge { background: #1e293b; color: #cbd5e1; margin-right: 0.25rem; font-weight: 500; }
    .progress-bar-bg {
      background: #243049;
      border-radius: 4px;
      height: 6px;
      width: 80px;
      display: inline-block;
      vertical-align: middle;
      margin-right: 8px;
      overflow: hidden;
    }
    .progress-bar-fill { height: 100%; }
    .progress-bar-fill.badge-high { background: var(--high); }
    .progress-bar-fill.badge-med { background: var(--med); }
    .progress-bar-fill.badge-low { background: var(--low); }
  </style>
</head>
<body>
  <header>
    <h1>{{ title }}</h1>
    <div class="subtitle">{{ subtitle_text }}</div>
  </header>

  <div class="stats-grid">
    <div class="stat-card total">
      <div class="num">{{ total }}</div>
      <div class="lbl">Total Artifacts</div>
    </div>
    <div class="stat-card high">
      <div class="num">{{ high }}</div>
      <div class="lbl">High Suspicion</div>
    </div>
    <div class="stat-card med">
      <div class="num">{{ medium }}</div>
      <div class="lbl">Medium Suspicion</div>
    </div>
    <div class="stat-card low">
      <div class="num">{{ low }}</div>
      <div class="lbl">Clean / Low</div>
    </div>
  </div>

  <div class="table-container">
    <table>
      <thead>
        <tr>
          <th>Rank</th>
          <th>Artifact ID</th>
          <th>Tier</th>
          <th>Suspicion Score</th>
          <th>Fired Layers</th>
          <th>SHA-256</th>
          <th>Proto</th>
          <th>Source</th>
          <th>Destination</th>
          <th>Stream ID</th>
        </tr>
      </thead>
      <tbody>
        {% for r in records %}
{% set tier = r.get('tier', 'low')|lower %}
{% set tier_class = 'badge-high' if tier == 'high' else ('badge-med' if tier == 'medium' else 'badge-low') %}
{% set prov = r.get('provenance') or {} %}
{% set suspicion = r.get('suspicion', 0.0)|float %}
<tr>
              <td><strong>#{{ r.get('rank', '-') }}</strong></td>
              <td><code>{{ r.get('artifact_id', '') }}</code></td>
              <td><span class="badge {{ tier_class }}">{{ tier.upper() }}</span></td>
              <td>
                <div class="progress-bar-bg">
                  <div class="progress-bar-fill {{ tier_class }}" style="width: {{ '%.1f'|format([suspicion * 100, 100]|min) }}%;"></div>
                </div>
                <small>{{ '%.4f'|format(suspicion) }}</small>
              </td>
              <td>{% for layer in r.get('fired_layers', []) %}<span class="badge layer-badge">{{ layer }}</span>{% else %}<span class="text-muted">None</span>{% endfor %}</td>
              <td><code class="hash">{{ r.get('sha256', '')[:12] }}...</code></td>
              <td>{{ prov.get('protocol', 'N/A') }}</td>
              <td><small>{{ prov.get('src', '-') }}</small></td>
              <td><small>{{ prov.get('dst', '-') }}</small></td>
              <td>{{ prov.get('stream_id', '-') }}</td>
            </tr>{% else %}<tr><td colspan="10" style="text-align:center;">No records available.</td></tr>{% endfor %}
      </tbody>
    </table>
  </div>
</body>
</html>
"""


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="NetSteg Triage Report Generator")
    parser.add_argument("--input", "-i", required=True, help="Path to input triage JSON or NDJSON file")
    parser.add_argument("--csv", "-c", help="Path to save output CSV report")
    parser.add_argument("--html", "-m", help="Path to save output HTML report")
    parser.add_argument("--title", "-t", default="NetSteg Triage Dashboard", help="Report title")
    args = parser.parse_args()

    reporter = TriageReporter()
    reporter.load_json(args.input)

    if args.csv:
        c_path = reporter.to_csv(args.csv)
        print(f"[+] Wrote CSV triage report to: {c_path}")

    if args.html:
        h_path = reporter.to_html(args.html, title=args.title)
        print(f"[+] Wrote HTML triage dashboard to: {h_path}")
