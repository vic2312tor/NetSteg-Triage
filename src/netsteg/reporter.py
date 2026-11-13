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
        pcap_name: Optional[str] = None,
        details: Optional[Dict[str, Dict[str, Any]]] = None,
        answer_key: Optional[Dict[str, str]] = None,
        upload: bool = False,
    ) -> Path:
        """
        Generates a standalone, interactive HTML report (no network, no server).

        ``details`` (optional) maps artifact_id to extra evidence shown when an
        analyst clicks a row: ``image`` (path relative to the report), ``filename``,
        ``first_seen``, ``size_bytes``, ``width``/``height``, ``discovered_by``,
        ``status``, ``validation`` and ``layers`` (each layer's score, threshold,
        flags and explanation). ``answer_key`` (optional, demos only) maps
        artifact_id to the ground truth and adds a hidden "answer key" column.
        ``upload`` adds a drop zone that posts files to ``/api/scan``; only
        ``netsteg scan`` (the local server) sets it.
        """
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)

        total = len(self.records)
        high = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "high")
        medium = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "medium")
        low = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "low")
        protocols = sorted({str((r.get("provenance") or {}).get("protocol") or "")
                            for r in self.records} - {""})

        subtitle_text = (f"{pcap_name} | " if upload else f"PCAP: {pcap_name} | ") if pcap_name else ""
        subtitle_text += "M.S. Cybersecurity Capstone - Group 6 (Fall 2026)"
        # Autoescape every value from capture metadata and report records; data for the
        # script goes through |tojson, which escapes <, > and & inside <script>.
        env = Environment(autoescape=True, undefined=StrictUndefined)
        template = env.from_string(_HTML_TEMPLATE)
        html = template.render(title=title, subtitle_text=subtitle_text,
                               total=total, high=high, medium=medium, low=low,
                               records=self.records, protocols=protocols,
                               details=details or {}, answer_key=answer_key or {},
                               upload=upload, storage_key="netsteg:" + (pcap_name or title))
        out.write_text(html, encoding="utf-8")
        return out


_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ title }}</title>
  <style>
    :root {
      --bg: #0b0f19; --card-bg: #151d30; --panel: #111827; --text: #f8fafc; --text-muted: #94a3b8;
      --border: #243049; --accent: #38bdf8; --high: #ef4444; --med: #f59e0b; --low: #10b981;
    }
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
           background: var(--bg); color: var(--text); margin: 0; padding: 2.5rem 3rem; }
    header { margin-bottom: 2rem; border-bottom: 1px solid var(--border); padding-bottom: 1.25rem; }
    h1 { margin: 0 0 0.5rem 0; font-size: 1.85rem; font-weight: 700; }
    .subtitle { color: var(--text-muted); font-size: 0.9rem; }
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1.25rem; margin-bottom: 1.5rem; }
    .stat-card { background: var(--card-bg); border: 1px solid var(--border); border-radius: 8px; padding: 1.25rem;
                 text-align: center; cursor: pointer; transition: border-color .15s, transform .15s; font: inherit; color: inherit; }
    .stat-card:hover { border-color: #3b4a6b; transform: translateY(-1px); }
    .stat-card.active { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent) inset; }
    .stat-card .num { font-size: 2.25rem; font-weight: 800; margin-bottom: 0.25rem; }
    .stat-card.total .num { color: var(--accent); }
    .stat-card.high .num { color: var(--high); }
    .stat-card.med .num { color: var(--med); }
    .stat-card.low .num { color: var(--low); }
    .stat-card .lbl { color: var(--text-muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .toolbar { display: flex; flex-wrap: wrap; gap: .75rem; align-items: center; margin-bottom: 1rem; }
    .toolbar input, .toolbar select, .btn { background: var(--card-bg); color: var(--text); border: 1px solid var(--border);
      border-radius: 6px; padding: .55rem .8rem; font: inherit; font-size: .875rem; }
    .toolbar input { flex: 1 1 260px; min-width: 200px; }
    .btn { cursor: pointer; }
    .btn:hover { border-color: #3b4a6b; }
    .btn.on { border-color: var(--accent); color: var(--accent); }
    .count { color: var(--text-muted); font-size: .85rem; margin-left: auto; }
    .hint { color: var(--text-muted); font-size: .8rem; margin: -.25rem 0 1rem; }
    .table-container { background: var(--card-bg); border: 1px solid var(--border); border-radius: 8px; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    th, td { padding: 0.8rem 1rem; border-bottom: 1px solid var(--border); font-size: 0.875rem; white-space: nowrap; }
    th { background: #101726; color: var(--text-muted); text-transform: uppercase; font-size: 0.72rem; letter-spacing: 0.05em; }
    th.sortable { cursor: pointer; user-select: none; }
    th.sortable:hover { color: var(--text); }
    th .arrow { opacity: .8; margin-left: .25rem; }
    tbody tr { cursor: pointer; }
    tbody tr:hover { background: rgba(56, 189, 248, 0.06); }
    tbody tr.selected { background: rgba(56, 189, 248, 0.12); }
    tbody tr.dismissed { opacity: .45; }
    tr:last-child td { border-bottom: none; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--accent); }
    .hash { color: var(--text-muted); }
    .text-muted { color: var(--text-muted); }
    .badge { display: inline-block; padding: 0.22rem 0.6rem; border-radius: 9999px; font-size: 0.72rem; font-weight: 700; }
    .badge-high { background: rgba(239, 68, 68, 0.15); color: var(--high); border: 1px solid var(--high); }
    .badge-med { background: rgba(245, 158, 11, 0.15); color: var(--med); border: 1px solid var(--med); }
    .badge-low { background: rgba(16, 185, 129, 0.15); color: var(--low); border: 1px solid var(--low); }
    .layer-badge { background: #1e293b; color: #cbd5e1; margin-right: 0.25rem; font-weight: 500; }
    .decision { font-size: .72rem; font-weight: 700; }
    .decision.escalated { color: var(--high); }
    .decision.dismissed { color: var(--text-muted); }
    .truth { display: none; }
    body.show-truth .truth { display: table-cell; color: #fde68a; font-size: .8rem; }
    .truth .hit { color: var(--low); } .truth .bad { color: var(--high); }
    .progress-bar-bg { background: #243049; border-radius: 4px; height: 6px; width: 80px; display: inline-block;
                       vertical-align: middle; margin-right: 8px; overflow: hidden; }
    .progress-bar-fill { height: 100%; }
    .progress-bar-fill.badge-high { background: var(--high); }
    .progress-bar-fill.badge-med { background: var(--med); }
    .progress-bar-fill.badge-low { background: var(--low); }
    .empty { text-align: center; color: var(--text-muted); padding: 2rem; }

    /* detail drawer */
    .scrim { position: fixed; inset: 0; background: rgba(0,0,0,.45); opacity: 0; pointer-events: none; transition: opacity .2s; }
    .scrim.open { opacity: 1; pointer-events: auto; }
    aside { position: fixed; top: 0; right: 0; height: 100vh; width: min(560px, 100vw); background: var(--panel);
            border-left: 1px solid var(--border); transform: translateX(100%); transition: transform .22s ease;
            overflow-y: auto; padding: 1.5rem 1.75rem 3rem; z-index: 10; }
    aside.open { transform: none; }
    .d-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; }
    .d-head h2 { margin: 0; font-size: 1.25rem; word-break: break-all; }
    .d-sub { color: var(--text-muted); font-size: .85rem; margin-top: .3rem; }
    .close { background: none; border: 1px solid var(--border); color: var(--text); border-radius: 6px; width: 34px; height: 34px;
             cursor: pointer; font-size: 1.1rem; flex: none; }
    .d-score { display: flex; align-items: center; gap: .75rem; margin: 1rem 0; }
    .d-score .big { font-size: 1.9rem; font-weight: 800; }
    .imgbox { background: repeating-conic-gradient(#1b2436 0% 25%, #141b2b 0% 50%) 50% / 16px 16px; border: 1px solid var(--border);
              border-radius: 8px; display: flex; justify-content: center; align-items: center; min-height: 140px; margin-bottom: .5rem; }
    .imgbox img { max-width: 100%; max-height: 300px; display: block; image-rendering: auto; }
    .imgbox .noimg { color: var(--text-muted); font-size: .85rem; padding: 2rem; }
    .d-section { margin-top: 1.4rem; }
    .d-section h3 { font-size: .72rem; text-transform: uppercase; letter-spacing: .06em; color: var(--text-muted); margin: 0 0 .6rem; }
    .layer { border: 1px solid var(--border); border-radius: 8px; padding: .7rem .85rem; margin-bottom: .55rem; background: var(--card-bg); }
    .layer.fired { border-color: rgba(239,68,68,.55); }
    .layer-top { display: flex; justify-content: space-between; align-items: center; gap: .5rem; font-size: .875rem; }
    .layer-name { font-weight: 700; }
    .meter { position: relative; height: 6px; background: #243049; border-radius: 3px; margin: .5rem 0 .4rem; }
    .meter .fill { position: absolute; left: 0; top: 0; bottom: 0; border-radius: 3px; background: var(--accent); }
    .layer.fired .meter .fill { background: var(--high); }
    .meter .mark { position: absolute; top: -4px; bottom: -4px; width: 2px; background: #e2e8f0; }
    .layer-expl { color: #cbd5e1; font-size: .82rem; line-height: 1.45; white-space: normal; }
    .layer-flags { margin-top: .35rem; }
    dl { display: grid; grid-template-columns: 130px 1fr; gap: .45rem .75rem; margin: 0; font-size: .85rem; }
    dt { color: var(--text-muted); } dd { margin: 0; word-break: break-all; }
    .row-actions { display: flex; gap: .5rem; flex-wrap: wrap; }
    .row-actions .btn.esc.on { border-color: var(--high); color: var(--high); }
    textarea { width: 100%; min-height: 70px; margin-top: .6rem; background: var(--card-bg); color: var(--text);
               border: 1px solid var(--border); border-radius: 6px; padding: .6rem; font: inherit; font-size: .85rem; resize: vertical; }
    .truthbox { margin-top: 1rem; padding: .6rem .8rem; border: 1px dashed var(--border); border-radius: 8px; font-size: .85rem; display: none; }
    body.show-truth .truthbox.has { display: block; }
    .drop { border: 2px dashed #3b4a6b; border-radius: 10px; padding: 1.6rem; text-align: center; margin-bottom: 1.5rem;
            background: rgba(56,189,248,.04); transition: border-color .15s, background .15s; }
    .drop.over { border-color: var(--accent); background: rgba(56,189,248,.1); }
    .drop strong { font-size: 1.05rem; }
    .drop .sub { color: var(--text-muted); font-size: .85rem; margin: .35rem 0 .9rem; }
    .drop .actions { display: flex; gap: .6rem; justify-content: center; flex-wrap: wrap; }
    .drop .btn.primary { border-color: var(--accent); color: var(--accent); }
    .types { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: .6rem; max-width: 820px; margin: 0 auto 1rem; }
    .type { text-align: left; background: var(--card-bg); border: 1px solid var(--border); border-radius: 8px; padding: .7rem .85rem;
            color: var(--text); font: inherit; cursor: pointer; }
    .type b { display: block; font-size: .95rem; margin-bottom: .2rem; }
    .type span { display: block; color: var(--text-muted); font-size: .78rem; line-height: 1.35; }
    .type.on { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent) inset; }
    .type.on b { color: var(--accent); }
    .type:disabled { opacity: .45; cursor: not-allowed; }
    .scan-badge { font-size: .62rem; padding: .12rem .45rem; margin-left: .4rem; vertical-align: middle; }
    .scan-quick { background: #1e293b; color: #cbd5e1; }
    .scan-standard { background: rgba(56,189,248,.12); color: var(--accent); }
    .scan-deep { background: rgba(167,139,250,.15); color: #c4b5fd; }
    .layer.notrun { opacity: .55; border-style: dashed; }
    .partial { margin: .2rem 0 .8rem; padding: .55rem .75rem; border-radius: 8px; font-size: .82rem;
               background: rgba(245,158,11,.1); border: 1px solid rgba(245,158,11,.4); color: #fcd34d; }
    @media (max-width: 720px) { .types { grid-template-columns: 1fr; } }
    #upStatus { margin-top: .8rem; font-size: .85rem; color: var(--text-muted); white-space: pre-line; }
    #upStatus .err { color: var(--high); }
    header.top { display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; flex-wrap: wrap; }
    #who { display: flex; align-items: center; gap: .6rem; font-size: .9rem; }
    #who[hidden], #setupLink[hidden] { display: none; }
    .primary-link { border-color: var(--accent); color: var(--accent); text-decoration: none; }
    #dBy { font-size: .8rem; margin-top: .5rem; min-height: 1em; }
    @media (max-width: 720px) { body { padding: 1.25rem 1rem; } dl { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <header class="top">
    <div>
      <h1>{{ title }}</h1>
      <div class="subtitle">{{ subtitle_text }}</div>
    </div>
{% if upload %}
    <a id="setupLink" class="btn primary-link" href="/setup" hidden>Set up sign-in</a>
    <form id="who" method="post" action="/logout" hidden>
      <span class="text-muted">Signed in as</span> <strong id="whoName"></strong>
      <button class="btn" type="submit">Sign out</button>
    </form>
{% endif %}
  </header>

{% if upload %}
  <section class="drop" id="drop">
    <strong>Drop PNG images or a capture (.pcap / .pcapng) here</strong>
    <div class="sub">Scanned on this computer by every layer, then ranked with everything already scanned. Nothing leaves this machine.</div>
    <div class="types" role="radiogroup" aria-label="Scan type">
      <button type="button" class="type" data-type="quick" role="radio">
        <b>Quick</b><span>Structural checks only: data after the image end, hidden chunks, broken files. Instant.</span>
      </button>
      <button type="button" class="type" data-type="standard" role="radio">
        <b>Standard</b><span>+ chi-square, RS and SPA: finds pixel (LSB) hiding. About a second per image.</span>
      </button>
      <button type="button" class="type" data-type="deep" role="radio">
        <b>Deep</b><span>+ the trained ML model: every layer. Slowest, most thorough.</span>
      </button>
    </div>
    <div class="actions">
      <button class="btn primary" type="button" id="pick">Choose files…</button>
      <button class="btn" type="button" id="clearAll">Clear all</button>
      <input type="file" id="files" multiple accept=".png,.pcap,.pcapng,.cap,image/png" hidden>
    </div>
    <div id="upStatus"></div>
  </section>
{% endif %}
  <div class="stats-grid">
    <button class="stat-card total active" data-tier="">
      <div class="num">{{ total }}</div>
      <div class="lbl">Total Artifacts</div>
    </button>
    <button class="stat-card high" data-tier="high">
      <div class="num">{{ high }}</div>
      <div class="lbl">High Suspicion</div>
    </button>
    <button class="stat-card med" data-tier="medium">
      <div class="num">{{ medium }}</div>
      <div class="lbl">Medium Suspicion</div>
    </button>
    <button class="stat-card low" data-tier="low">
      <div class="num">{{ low }}</div>
      <div class="lbl">Clean / Low</div>
    </button>
  </div>

  <div class="toolbar">
    <input id="q" type="search" placeholder="Search file, address, hash, layer…" aria-label="Search">
    <select id="proto" aria-label="Protocol">
      <option value="">All protocols</option>
      {% for p in protocols %}<option value="{{ p }}">{{ p }}</option>{% endfor %}
    </select>
    <select id="decision" aria-label="Decision">
      <option value="">Any decision</option>
      <option value="open">Not reviewed</option>
      <option value="escalated">Escalated</option>
      <option value="dismissed">Dismissed</option>
    </select>
    {% if answer_key %}<button class="btn" id="truthBtn" type="button">Show answer key</button>{% endif %}
    <button class="btn" id="exportBtn" type="button">Export decisions (CSV)</button>
    <span class="count" id="count"></span>
  </div>
  <div class="hint">Click a row for the image and the evidence behind its score. Keys: ↑ ↓ to move, E escalate, D dismiss, Esc to close.</div>

  <div class="table-container">
    <table>
      <thead>
        <tr>
          <th class="sortable" data-sort="rank">Rank<span class="arrow"></span></th>
          <th>Artifact ID</th>
          <th>File</th>
          <th class="truth">Answer key</th>
          <th>Tier</th>
          <th class="sortable" data-sort="score">Suspicion Score<span class="arrow"></span></th>
          <th>Fired Layers</th>
          <th class="sortable" data-sort="proto">Proto<span class="arrow"></span></th>
          <th>Source</th>
          <th>Destination</th>
          <th>Decision</th>
        </tr>
      </thead>
      <tbody id="rows">
        {% for r in records %}
{% set tier = r.get('tier', 'low')|lower %}
{% set tier_class = 'badge-high' if tier == 'high' else ('badge-med' if tier == 'medium' else 'badge-low') %}
{% set prov = r.get('provenance') or {} %}
{% set suspicion = r.get('suspicion', 0.0)|float %}
{% set aid = r.get('artifact_id', '') %}
{% set d = details.get(aid, {}) %}
{% set fname = d.get('filename') or prov.get('filename') or '' %}
<tr data-id="{{ aid }}" data-rank="{{ r.get('rank', 0) }}" data-score="{{ suspicion }}" data-tier="{{ tier }}"
    data-proto="{{ prov.get('protocol', '') }}">
              <td><strong>#{{ r.get('rank', '-') }}</strong></td>
              <td><code>{{ aid }}</code></td>
              <td>{{ fname or '-' }}{% if d.get('scan_type') %}<span class="badge scan-badge scan-{{ d.get('scan_type') }}">{{ d.get('scan_type')|upper }}</span>{% endif %}</td>
              <td class="truth">{{ answer_key.get(aid, '') }}</td>
              <td><span class="badge {{ tier_class }}">{{ tier.upper() }}</span></td>
              <td>
                <div class="progress-bar-bg">
                  <div class="progress-bar-fill {{ tier_class }}" style="width: {{ '%.1f'|format([suspicion * 100, 100]|min) }}%;"></div>
                </div>
                <small>{{ '%.4f'|format(suspicion) }}</small>
              </td>
              <td>{% for layer in r.get('fired_layers', []) %}<span class="badge layer-badge">{{ layer }}</span>{% else %}<span class="text-muted">None</span>{% endfor %}</td>
              <td>{{ prov.get('protocol', 'N/A') }}</td>
              <td><small>{{ prov.get('src', '-') }}</small></td>
              <td><small>{{ prov.get('dst', '-') }}</small></td>
              <td class="dcell"><span class="text-muted">–</span></td>
            </tr>{% else %}<tr><td colspan="11" style="text-align:center;">{% if upload %}Nothing scanned yet: drop images above.{% else %}No records available.{% endif %}</td></tr>{% endfor %}
      </tbody>
    </table>
    <div class="empty" id="noMatch" hidden>No artifacts match these filters.</div>
  </div>

  <div class="scrim" id="scrim"></div>
  <aside id="drawer" aria-hidden="true" aria-label="Artifact details">
    <div class="d-head">
      <div>
        <h2 id="dTitle"></h2>
        <div class="d-sub" id="dSub"></div>
      </div>
      <button class="close" id="dClose" type="button" aria-label="Close">×</button>
    </div>
    <div class="d-score"><span class="big" id="dScore"></span><span id="dTier"></span><span id="dRank" class="text-muted"></span></div>
    <div class="imgbox" id="dImg"></div>
    <div class="truthbox" id="dTruth"></div>

    <div class="d-section">
      <h3>Analyst decision</h3>
      <div class="row-actions">
        <button class="btn esc" id="bEsc" type="button">Escalate (E)</button>
        <button class="btn" id="bDis" type="button">Dismiss (D)</button>
        <button class="btn" id="bClr" type="button">Clear</button>
      </div>
      <textarea id="dNote" placeholder="{% if upload %}Notes (saved with your name){% else %}Notes (saved in this browser){% endif %}"></textarea>
      <div id="dBy" class="text-muted"></div>
    </div>

    <div class="d-section">
      <h3>Why this score — every layer</h3>
      <div id="dLayers"></div>
      <div class="text-muted" style="font-size:.78rem">Bar: the layer's score. White mark: where that layer fires (set from clean images). A layer that fires is outlined red.</div>
    </div>

    <div class="d-section">
      <h3>Evidence and provenance</h3>
      <dl id="dProv"></dl>
    </div>
  </aside>

  <script id="report-data" type="application/json">{{ {"records": records, "details": details, "truth": answer_key}|tojson }}</script>
  <script>
  (function () {
    var DATA = JSON.parse(document.getElementById('report-data').textContent);
    var STORE = {{ storage_key|tojson }};
    var byId = {};
    DATA.records.forEach(function (r) { byId[r.artifact_id] = r; });
    var rows = Array.prototype.slice.call(document.querySelectorAll('#rows tr[data-id]'));
    var state = { tier: '', proto: '', decision: '', q: '', sort: 'rank', dir: 1, open: null };

    function load() { try { return JSON.parse(localStorage.getItem(STORE) || '{}'); } catch (e) { return {}; } }
    var SERVER = !!document.getElementById('drop');      // netsteg scan: decisions live on the server
    var decisions = SERVER ? {} : load();
    function save() { if (SERVER) return; try { localStorage.setItem(STORE, JSON.stringify(decisions)); } catch (e) {} }
    var noteTimer = null;
    function push(id, noteOnly) {
      if (!SERVER) return;
      var cur = decisions[id] || {};
      fetch('/api/decision', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: id, decision: cur.decision || '', note: cur.note || '', note_only: !!noteOnly }) })
        .then(function (r) { if (r.status === 401) { location.href = '/login'; return null; } return r.json(); })
        .then(function (rec) { if (rec && rec.at) { decisions[id] = rec; if (state.open === id) showBy(id); } })
        .catch(function () {});
    }
    function showBy(id) {
      var c = decisions[id] || {}, box = document.getElementById('dBy');
      box.textContent = c.by ? ((c.decision ? c.decision.charAt(0).toUpperCase() + c.decision.slice(1) : 'Last edited') +
        ' by ' + c.by + ' · ' + (c.at || '').replace('T', ' ').replace('+00:00', ' UTC')) : '';
    }

    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
    function tierClass(t) { return t === 'high' ? 'badge-high' : t === 'medium' ? 'badge-med' : 'badge-low'; }
    function fmt(x, n) { return (typeof x === 'number') ? x.toFixed(n == null ? 3 : n) : '–'; }

    function haystack(tr) {
      var r = byId[tr.dataset.id] || {}, d = DATA.details[tr.dataset.id] || {};
      return [tr.textContent, r.sha256, d.filename, (decisions[tr.dataset.id] || {}).note].join(' ').toLowerCase();
    }
    rows.forEach(function (tr) { tr._hay = haystack(tr); });

    function paintDecision(tr) {
      var dec = (decisions[tr.dataset.id] || {}).decision || '';
      var cell = tr.querySelector('.dcell');
      cell.textContent = '';
      if (dec) cell.appendChild(el('span', 'decision ' + dec, dec.toUpperCase()));
      else cell.appendChild(el('span', 'text-muted', '–'));
      tr.classList.toggle('dismissed', dec === 'dismissed');
    }

    function apply() {
      var shown = 0, q = state.q.toLowerCase();
      rows.forEach(function (tr) {
        var dec = (decisions[tr.dataset.id] || {}).decision || 'open';
        var ok = (!state.tier || tr.dataset.tier === state.tier) && (!state.proto || tr.dataset.proto === state.proto)
          && (!state.decision || dec === state.decision) && (!q || tr._hay.indexOf(q) >= 0);
        tr.hidden = !ok; if (ok) shown++;
      });
      document.getElementById('count').textContent = shown + ' of ' + rows.length + ' shown';
      document.getElementById('noMatch').hidden = shown > 0 || rows.length === 0;
    }

    function sortRows() {
      var k = state.sort, dir = state.dir;
      rows.sort(function (a, b) {
        var x, y;
        if (k === 'proto') { x = a.dataset.proto; y = b.dataset.proto; return dir * (x < y ? -1 : x > y ? 1 : (+a.dataset.rank - +b.dataset.rank)); }
        x = +a.dataset[k]; y = +b.dataset[k]; return dir * (x - y);
      });
      var body = document.getElementById('rows');
      rows.forEach(function (tr) { body.appendChild(tr); });
      document.querySelectorAll('th.sortable').forEach(function (th) {
        th.querySelector('.arrow').textContent = th.dataset.sort === k ? (dir > 0 ? '▲' : '▼') : '';
      });
    }

    function layerBox(L) {
      var box = el('div', 'layer' + (L.fired ? ' fired' : ''));
      var top = el('div', 'layer-top');
      top.appendChild(el('span', 'layer-name', L.layer));
      var right = L.layer === 'structural'
        ? (L.score >= 1 ? 'anomaly found' : 'no anomaly')
        : 'score ' + fmt(L.score) + (L.threshold != null ? ' · fires above ' + fmt(L.threshold) : '');
      top.appendChild(el('span', L.fired ? 'badge badge-high' : 'text-muted', L.fired ? 'FIRED · ' + right : right));
      box.appendChild(top);
      if (L.layer !== 'structural' && typeof L.score === 'number') {
        var m = el('div', 'meter'), f = el('div', 'fill');
        f.style.width = Math.max(0, Math.min(100, L.score * 100)) + '%'; m.appendChild(f);
        if (L.threshold != null) { var mk = el('div', 'mark'); mk.style.left = Math.min(100, L.threshold * 100) + '%'; m.appendChild(mk); }
        box.appendChild(m);
      }
      if (L.explanation) box.appendChild(el('div', 'layer-expl', L.explanation));
      if (L.flags && L.flags.length) {
        var fl = el('div', 'layer-flags');
        L.flags.forEach(function (x) { fl.appendChild(el('span', 'badge layer-badge', x)); });
        box.appendChild(fl);
      }
      if (L.error) box.appendChild(el('div', 'layer-expl', 'Error: ' + L.error));
      return box;
    }

    function addRow(dl, k, v) { if (v == null || v === '' || (Array.isArray(v) && !v.length)) return; dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', null, Array.isArray(v) ? v.join(', ') : String(v))); }

    function openDetail(id) {
      var r = byId[id]; if (!r) return;
      var d = DATA.details[id] || {}, p = r.provenance || {};
      state.open = id;
      rows.forEach(function (tr) { tr.classList.toggle('selected', tr.dataset.id === id); });
      document.getElementById('dTitle').textContent = d.filename || p.filename || id;
      document.getElementById('dSub').textContent = id + ' · ' + (p.protocol || '?') + ' · ' + (p.src || '?') + ' → ' + (p.dst || '?');
      document.getElementById('dScore').textContent = fmt(r.suspicion, 2);
      var tb = document.getElementById('dTier'); tb.textContent = ''; tb.appendChild(el('span', 'badge ' + tierClass(r.tier), (r.tier || '').toUpperCase()));
      document.getElementById('dRank').textContent = 'rank #' + r.rank + ' of ' + DATA.records.length;

      var ib = document.getElementById('dImg'); ib.textContent = '';
      if (d.image) {
        var img = document.createElement('img'); img.alt = 'Carved image ' + id; img.src = d.image;
        img.onerror = function () { ib.textContent = ''; ib.appendChild(el('div', 'noimg', 'Image file not found next to the report (' + d.image + ').')); };
        ib.appendChild(img);
      } else ib.appendChild(el('div', 'noimg', 'No image path recorded for this artifact.'));

      var tbx = document.getElementById('dTruth'), t = (DATA.truth || {})[id];
      tbx.classList.toggle('has', !!t); tbx.textContent = t ? 'Answer key: ' + t : '';

      var Ls = document.getElementById('dLayers'); Ls.textContent = '';
      var layers = d.layers || [];
      var NOTE = { quick: 'Quick scan: only structural checks ran. A low score means no structural anomaly, not that the pixels are clean. Re-drop the file with Standard or Deep to test for LSB hiding.',
                   standard: 'Standard scan: the ML layer did not run. Re-drop the file with Deep to add it.' };
      if (NOTE[d.scan_type]) Ls.appendChild(el('div', 'partial', NOTE[d.scan_type]));
      if (!layers.length && !d.scan_type) Ls.appendChild(el('div', 'text-muted', 'Per-layer detail not included in this report.'));
      layers.forEach(function (L) { Ls.appendChild(layerBox(L)); });
      if (d.scan_type) {
        var ran = {}; layers.forEach(function (L) { ran[L.layer] = 1; });
        ['chi_square', 'rs', 'spa', 'ml'].forEach(function (n) {
          if (!ran[n]) { var b = el('div', 'layer notrun'); var t = el('div', 'layer-top'); t.appendChild(el('span', 'layer-name', n));
            t.appendChild(el('span', 'text-muted', 'not run in a ' + d.scan_type + ' scan')); b.appendChild(t); Ls.appendChild(b); }
        });
      }

      var dl = document.getElementById('dProv'); dl.textContent = '';
      addRow(dl, 'SHA-256', r.sha256);
      addRow(dl, 'Protocol', p.protocol); addRow(dl, 'Source', p.src); addRow(dl, 'Destination', p.dst);
      addRow(dl, 'File / URI', d.filename || p.filename); addRow(dl, 'First seen (UTC)', d.first_seen);
      addRow(dl, 'Stream', p.stream_id); addRow(dl, 'Found by', d.discovered_by); addRow(dl, 'Also found by', d.also_found_by);
      addRow(dl, 'Size', d.size_bytes != null ? d.size_bytes.toLocaleString() + ' bytes' : null);
      addRow(dl, 'Dimensions', d.width ? d.width + ' × ' + d.height : null);
      addRow(dl, 'Recovery status', d.status);
      addRow(dl, 'Scan type', d.scan_type ? d.scan_type.charAt(0).toUpperCase() + d.scan_type.slice(1) : null);
      addRow(dl, 'Scanned by', d.scanned_by);
      var v = d.validation || {};
      addRow(dl, 'Bytes after IEND', v.trailing_bytes); addRow(dl, 'CRC errors', v.crc_errors); addRow(dl, 'PNG chunks', v.chunk_types);
      addRow(dl, 'Capture SHA-256', p.pcap_sha256);
      if (r.probability != null) addRow(dl, 'Calibrated probability', fmt(r.probability, 2));

      var cur = decisions[id] || {};
      document.getElementById('bEsc').classList.toggle('on', cur.decision === 'escalated');
      document.getElementById('bDis').classList.toggle('on', cur.decision === 'dismissed');
      document.getElementById('dNote').value = cur.note || '';
      showBy(id);

      document.getElementById('drawer').classList.add('open');
      document.getElementById('drawer').setAttribute('aria-hidden', 'false');
      document.getElementById('scrim').classList.add('open');
    }
    function closeDetail() {
      state.open = null;
      rows.forEach(function (tr) { tr.classList.remove('selected'); });
      document.getElementById('drawer').classList.remove('open');
      document.getElementById('drawer').setAttribute('aria-hidden', 'true');
      document.getElementById('scrim').classList.remove('open');
    }
    function setDecision(dec) {
      var id = state.open; if (!id) return;
      var cur = decisions[id] || {};
      cur.decision = (dec && cur.decision !== dec) ? dec : '';
      cur.note = document.getElementById('dNote').value;
      decisions[id] = cur; save(); push(id, false);
      var tr = rows.filter(function (x) { return x.dataset.id === id; })[0];
      if (tr) { paintDecision(tr); tr._hay = haystack(tr); }
      openDetail(id); apply();
    }
    function step(delta) {
      var vis = rows.filter(function (tr) { return !tr.hidden; });
      if (!vis.length) return;
      var i = vis.findIndex(function (tr) { return tr.dataset.id === state.open; });
      var n = vis[Math.max(0, Math.min(vis.length - 1, i < 0 ? 0 : i + delta))];
      openDetail(n.dataset.id); n.scrollIntoView({ block: 'nearest' });
    }

    rows.forEach(function (tr) { paintDecision(tr); tr.addEventListener('click', function () { openDetail(tr.dataset.id); }); });
    document.querySelectorAll('.stat-card').forEach(function (b) {
      b.addEventListener('click', function () {
        state.tier = b.dataset.tier;
        document.querySelectorAll('.stat-card').forEach(function (x) { x.classList.toggle('active', x === b); });
        apply();
      });
    });
    document.getElementById('q').addEventListener('input', function (e) { state.q = e.target.value; apply(); });
    document.getElementById('proto').addEventListener('change', function (e) { state.proto = e.target.value; apply(); });
    document.getElementById('decision').addEventListener('change', function (e) { state.decision = e.target.value; apply(); });
    document.querySelectorAll('th.sortable').forEach(function (th) {
      th.addEventListener('click', function () {
        state.dir = state.sort === th.dataset.sort ? -state.dir : (th.dataset.sort === 'score' ? -1 : 1);
        state.sort = th.dataset.sort; sortRows();
      });
    });
    var tbtn = document.getElementById('truthBtn');
    if (tbtn) tbtn.addEventListener('click', function () {
      var on = document.body.classList.toggle('show-truth'); tbtn.classList.toggle('on', on);
      tbtn.textContent = on ? 'Hide answer key' : 'Show answer key';
    });
    document.getElementById('dClose').addEventListener('click', closeDetail);
    document.getElementById('scrim').addEventListener('click', closeDetail);
    document.getElementById('bEsc').addEventListener('click', function () { setDecision('escalated'); });
    document.getElementById('bDis').addEventListener('click', function () { setDecision('dismissed'); });
    document.getElementById('bClr').addEventListener('click', function () { setDecision(''); });
    document.getElementById('dNote').addEventListener('input', function (e) {
      if (!state.open) return; var id = state.open, cur = decisions[id] || {}; cur.note = e.target.value; decisions[id] = cur; save();
      clearTimeout(noteTimer); noteTimer = setTimeout(function () { push(id, true); }, 600);
    });
    document.addEventListener('keydown', function (e) {
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') {
        if (e.key === 'Escape') { e.target.blur(); if (e.target.tagName === 'TEXTAREA') closeDetail(); }
        return;
      }
      if (e.key === 'Escape') closeDetail();
      else if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); step(1); }
      else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); step(-1); }
      else if ((e.key === 'e' || e.key === 'E') && state.open) setDecision('escalated');
      else if ((e.key === 'd' || e.key === 'D') && state.open) setDecision('dismissed');
    });
    document.getElementById('exportBtn').addEventListener('click', function () {
      function c(x) { x = x == null ? '' : String(x); return /[",\n]/.test(x) ? '"' + x.replace(/"/g, '""') + '"' : x; }
      var lines = ['rank,artifact_id,sha256,tier,suspicion,protocol,src,dst,decision,note,decided_by,decided_at'];
      DATA.records.forEach(function (r) {
        var p = r.provenance || {}, dc = decisions[r.artifact_id] || {};
        lines.push([r.rank, r.artifact_id, r.sha256, r.tier, r.suspicion, p.protocol, p.src, p.dst, dc.decision || '', dc.note || '', dc.by || '', dc.at || ''].map(c).join(','));
      });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([lines.join('\n') + '\n'], { type: 'text/csv' }));
      a.download = 'triage_decisions.csv'; document.body.appendChild(a); a.click(); a.remove();
    });

    sortRows(); apply();

    if (SERVER) {
      fetch('/api/state').then(function (r) { if (r.status === 401) { location.href = '/login'; return null; } return r.json(); })
        .then(function (st) {
          if (!st) return;
          decisions = st.decisions || {};
          rows.forEach(function (tr) { paintDecision(tr); tr._hay = haystack(tr); });
          if (st.user) { document.getElementById('whoName').textContent = st.user; document.getElementById('who').hidden = false; }
          else if (!st.login && st.can_setup) document.getElementById('setupLink').hidden = false;
          if (st.scan_types && window.__netstegTypes) window.__netstegTypes(st.scan_types);
          if (state.open) openDetail(state.open);
          apply();
        }).catch(function () {});
    }

    var drop = document.getElementById('drop');
    if (drop) {
      var input = document.getElementById('files'), status = document.getElementById('upStatus');
      var typeBtns = Array.prototype.slice.call(document.querySelectorAll('.type'));
      var scanType = 'standard';
      try { scanType = localStorage.getItem('netsteg-scan-type') || 'standard'; } catch (e) {}
      function pickType(t) {
        var btn = typeBtns.filter(function (b) { return b.dataset.type === t; })[0];
        if (!btn || btn.disabled) t = 'standard';
        scanType = t;
        typeBtns.forEach(function (b) { var on = b.dataset.type === t; b.classList.toggle('on', on); b.setAttribute('aria-checked', on ? 'true' : 'false'); });
        try { localStorage.setItem('netsteg-scan-type', t); } catch (e) {}
      }
      typeBtns.forEach(function (b) { b.addEventListener('click', function () { pickType(b.dataset.type); }); });
      pickType(scanType);
      window.__netstegTypes = function (avail) {
        typeBtns.forEach(function (b) {
          var ok = avail.indexOf(b.dataset.type) >= 0; b.disabled = !ok;
          b.title = ok ? '' : 'Needs a trained model: run `netsteg demo` once, then restart netsteg scan.';
        });
        pickType(scanType);
      };
      function say(msg, err) { var d = el('div', err ? 'err' : null, msg); status.appendChild(d); }
      function send(files) {
        files = Array.prototype.slice.call(files); if (!files.length) return;
        status.textContent = ''; say(scanType.charAt(0).toUpperCase() + scanType.slice(1) + ' scan of ' + files.length + ' file(s)…');
        var ok = 0, chain = Promise.resolve();
        files.forEach(function (f) {
          chain = chain.then(function () {
            return fetch('/api/scan', { method: 'POST', headers: { 'X-Filename': encodeURIComponent(f.name), 'X-Scan-Type': scanType }, body: f })
              .then(function (r) { if (r.status === 401) { location.href = '/login'; throw 'signed out'; } return r.json().then(function (j) { return { r: r, j: j }; }); })
              .then(function (x) {
                if (x.r.ok) { ok++; say('✓ ' + f.name + ': ' + x.j.message); }
                else say('✗ ' + f.name + ': ' + (x.j.error || x.r.status), true);
              })
              .catch(function (e) { say('✗ ' + f.name + ': ' + e, true); });
          });
        });
        chain.then(function () {
          if (!ok) return;
          try { sessionStorage.setItem('netsteg-upload-log', status.innerHTML); } catch (e) {}
          location.reload();
        });
      }
      try {
        var prev = sessionStorage.getItem('netsteg-upload-log');
        if (prev) { status.innerHTML = prev; sessionStorage.removeItem('netsteg-upload-log'); }
      } catch (e) {}
      document.getElementById('pick').addEventListener('click', function () { input.click(); });
      input.addEventListener('change', function () { send(input.files); input.value = ''; });
      ['dragenter', 'dragover'].forEach(function (t) { drop.addEventListener(t, function (e) { e.preventDefault(); drop.classList.add('over'); }); });
      ['dragleave', 'drop'].forEach(function (t) { drop.addEventListener(t, function (e) { e.preventDefault(); drop.classList.remove('over'); }); });
      drop.addEventListener('drop', function (e) { send(e.dataTransfer.files); });
      document.addEventListener('dragover', function (e) { e.preventDefault(); });
      document.addEventListener('drop', function (e) { e.preventDefault(); });
      document.getElementById('clearAll').addEventListener('click', function () {
        if (!rows.length) return;
        fetch('/api/reset', { method: 'POST' }).then(function () { location.reload(); });
      });
    }
  })();
  </script>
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
