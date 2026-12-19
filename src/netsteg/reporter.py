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

from netsteg.theme import (APP_MENU, ASSISTANT_WIDGET, MENU_CSS, MENU_JS, NONCE_ATTR, THEME_CSS, THEME_HEAD, THEME_SWITCH,
                           USER_MENU, nonced)
from netsteg.theme import logo as theme_logo
from netsteg.extraction.provenance import OVERLAP_CAUTION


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
        "filename",
        "overlap_conflicts",
        "identical_to",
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
        if isinstance(record["rank"], bool) or not isinstance(record["rank"], int):
            raise ContractValidationError(f"{prefix}'rank' must be an integer.")

        # suspicion
        suspicion = record["suspicion"]
        if isinstance(suspicion, bool) or not isinstance(suspicion, (int, float)) or not (0.0 <= float(suspicion) <= 1.0):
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

        Every cell is evidence-derived or could be (``netsteg report`` takes any Contract 4
        JSON), so each goes through :func:`netsteg.safe_text.csv_cell`: control and bidi
        characters are neutralised and a cell starting with = + - @ TAB or CR (even after leading
        spaces) gets a leading
        apostrophe, so a spreadsheet shows it as text instead of running it as a formula.
        """
        from netsteg.safe_text import csv_cell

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
                    "filename": prov.get("filename") or "",
                    # overlapping TCP segments that disagreed (blank: not from a TCP stream)
                    "overlap_conflicts": "" if prov.get("stream_conflicts") is None else prov["stream_conflicts"],
                    # an earlier artifact with the same SHA-256, whose analysis this copy reuses
                    "identical_to": prov.get("identical_to") or "",
                }
                writer.writerow({k: csv_cell(v) for k, v in row.items()})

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
        from netsteg.safe_text import clean, deep_clean, display_details, display_record, jinja_finalize

        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        # Display copies: evidence strings (file names, URIs, chunk types in explanations, ...)
        # lose control and bidi characters and are capped; self.records keeps the raw values.
        records = [display_record(deep_clean(r)) for r in self.records]
        details = display_details(details)
        pcap_name = clean(pcap_name) if pcap_name else pcap_name

        total = len(self.records)
        high = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "high")
        medium = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "medium")
        low = sum(1 for r in self.records if str(r.get("tier", "")).lower() == "low")
        protocols = sorted({str((r.get("provenance") or {}).get("protocol") or "")
                            for r in records} - {""})
        # Files whose TCP stream carried overlapping segments that disagreed (scores are unchanged).
        overlaps = [{"artifact_id": r.get("artifact_id"), "n": (r.get("provenance") or {}).get("stream_conflicts"),
                     "policy": (r.get("provenance") or {}).get("overlap_policy") or "first"}
                    for r in records if ((r.get("provenance") or {}).get("stream_conflicts") or 0) > 0]

        subtitle_text = (f"{pcap_name} | " if upload else f"PCAP: {pcap_name} | ") if pcap_name else ""
        subtitle_text += "M.S. Cybersecurity Capstone - Group 6 (Fall 2026)"
        # Autoescape every value from capture metadata and report records; data for the
        # script goes through |tojson, which escapes <, > and & inside <script>.
        env = Environment(autoescape=True, undefined=StrictUndefined, finalize=jinja_finalize)
        template = env.from_string(nonced(_HTML_TEMPLATE))
        menus = {"app_menu": "", "user_menu": "", "menu_js": ""}
        if upload:      # served by `netsteg scan`: same header menus as the other pages; the user is filled in by script
            from markupsafe import Markup
            menu_env = Environment(autoescape=True)
            ctx = {"logo": Markup(theme_logo(28)), "active": "dash", "repo": "https://github.com/vic2312tor/NetSteg-Triage",
                   "user": "•", "user_mfa": False, "can_setup": False}
            menus = {k: Markup(menu_env.from_string(t).render(**ctx)) for k, t in
                     (("app_menu", APP_MENU), ("user_menu", USER_MENU))}
            menus["menu_js"] = Markup(MENU_JS + ASSISTANT_WIDGET)
        html = template.render(title=title, subtitle_text=subtitle_text,
                               total=total, high=high, medium=medium, low=low,
                               records=records, protocols=protocols, overlaps=overlaps,
                               overlap_caution=OVERLAP_CAUTION,
                               details=details or {}, answer_key=answer_key or {},
                               upload=upload, storage_key="netsteg:" + (pcap_name or title),
                               theme_css=THEME_CSS, theme_head=THEME_HEAD if upload else THEME_HEAD.split("<link")[0],
                               theme_switch=THEME_SWITCH, logo=theme_logo(28), menu_css=MENU_CSS if upload else "", **menus)
        if not upload:      # opened straight from disk: no server, so no nonce to fill in
            html = html.replace(NONCE_ATTR, "")
        out.write_text(html, encoding="utf-8")
        return out


_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ title }}</title>
  {{ theme_head|safe }}
  <style>
    {{ theme_css|safe }}
    {{ menu_css|safe }}
* { box-sizing: border-box; }
    html { font-size: 15px; }
    body { margin: 0; background: var(--bg); color: var(--text); line-height: 1.45;
           font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
           -webkit-font-smoothing: antialiased; }
    a { color: var(--accent); }
    code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    code { color: var(--accent); font-size: .85rem; }
    .text-muted { color: var(--text-muted); }

    /* app bar */
    .appbar { position: sticky; top: 0; z-index: 5; height: 56px; display: flex; align-items: center; gap: 1.5rem;
              padding: 0 max(1.25rem, calc((100vw - 1400px) / 2)); background: var(--topbar);
              backdrop-filter: blur(8px); border-bottom: 1px solid var(--border); }
    .brand { display: flex; align-items: center; gap: .6rem; font-weight: 700; letter-spacing: .01em; white-space: nowrap; }
    .brand svg { width: 26px; height: 26px; }
    .brand small { color: var(--text-muted); font-weight: 500; }
    .tabs { display: flex; gap: .25rem; height: 100%; }
    .tab { background: none; border: 0; color: var(--text-muted); font: inherit; font-size: .9rem; padding: 0 .9rem; cursor: pointer;
           border-bottom: 2px solid transparent; height: 100%; }
    .tab:hover { color: var(--text); }
    .tab.on { color: var(--text); border-bottom-color: var(--accent); }
    .spacer { flex: 1; }
    #who { display: flex; align-items: center; gap: .65rem; font-size: .88rem; margin: 0; }
    #who[hidden], #setupLink[hidden] { display: none; }
    .avatar { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; font-weight: 700; font-size: .85rem;
              background: linear-gradient(135deg, var(--accent-2), #6366f1); color: white; text-transform: uppercase; }

    /* layout */
    .wrap { max-width: 1400px; margin: 0 auto; padding: 1.75rem 1.25rem 4rem; }
    .pagehead { display: flex; justify-content: space-between; align-items: flex-end; gap: 1rem; margin-bottom: 1.25rem; flex-wrap: wrap; }
    h1 { margin: 0; font-size: 1.55rem; font-weight: 700; letter-spacing: -.01em; }
    .subtitle { color: var(--text-muted); font-size: .85rem; margin-top: .3rem; }
    .chips { display: flex; gap: .4rem; flex-wrap: wrap; }
    .chip { font-size: .75rem; padding: .25rem .6rem; border-radius: 999px; background: var(--surface); border: 1px solid var(--border);
            color: var(--text-muted); white-space: nowrap; }
    .chip .dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: var(--low); margin-right: .35rem; vertical-align: middle; }
    .chip.off .dot { background: var(--text-muted); }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow); }

    /* buttons and inputs */
    .btn { display: inline-flex; align-items: center; gap: .4rem; background: var(--surface-2); color: var(--text);
           border: 1px solid var(--border-2); border-radius: 8px; padding: .5rem .85rem; font: inherit; font-size: .85rem;
           cursor: pointer; text-decoration: none; white-space: nowrap; }
    .btn:hover { border-color: var(--border-3); background: var(--hover); }
    .btn.primary { background: var(--accent-2); border-color: var(--accent-2); color: var(--on-accent); font-weight: 600; }
    .btn.primary:hover { background: var(--accent); }
    .btn.ghost { background: transparent; }
    .btn.on { border-color: var(--accent); color: var(--accent); }
    .btn svg { width: 15px; height: 15px; }
    .primary-link { border-color: var(--accent); color: var(--accent); }

    /* upload panel */
    .upload { display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr); gap: 0; margin-bottom: 1.25rem; overflow: hidden; }
    .drop { padding: 1.4rem; display: flex; gap: 1.1rem; align-items: center; border-right: 1px solid var(--border);
            background: repeating-linear-gradient(135deg, transparent 0 14px, rgb(var(--accent-rgb) / .025) 14px 28px); transition: background .15s; }
    .drop.over { background: rgb(var(--accent-rgb) / .09); box-shadow: 0 0 0 2px var(--accent) inset; }
    .drop-icon { flex: none; width: 54px; height: 54px; border-radius: 12px; display: grid; place-items: center;
                 background: rgb(var(--accent-rgb) / .1); border: 1px dashed rgb(var(--accent-rgb) / .5); color: var(--accent); }
    .drop-icon svg { width: 26px; height: 26px; }
    .drop h2 { margin: 0 0 .2rem; font-size: 1.02rem; }
    .drop .sub { color: var(--text-muted); font-size: .82rem; margin: 0 0 .8rem; }
    .drop .actions { display: flex; gap: .5rem; flex-wrap: wrap; }
    .types-wrap { padding: 1rem 1.2rem; }
    .types-label { font-size: .7rem; text-transform: uppercase; letter-spacing: .07em; color: var(--text-muted); margin-bottom: .5rem; }
    .types { display: grid; gap: .4rem; }
    .type { display: grid; grid-template-columns: 18px 1fr auto; gap: .65rem; align-items: center; text-align: left;
            background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: .55rem .75rem;
            color: var(--text); font: inherit; cursor: pointer; }
    .type:hover { border-color: var(--border-2); }
    .type .radio { width: 16px; height: 16px; border-radius: 50%; border: 2px solid var(--border-2); }
    .type.on { border-color: var(--accent); background: rgb(var(--accent-rgb) / .07); }
    .type.on .radio { border-color: var(--accent); box-shadow: 0 0 0 3px var(--surface-2) inset; background: var(--accent); }
    .type b { font-size: .9rem; } .type span.d { display: block; color: var(--text-muted); font-size: .76rem; }
    .type .time { font-size: .72rem; color: var(--text-muted); }
    .type:disabled { opacity: .45; cursor: not-allowed; }
    .sweep { grid-column: 1 / -1; border-top: 1px solid var(--border); padding: .8rem 1.2rem; background: var(--surface); }
    .sweep-row { display: flex; gap: .7rem; align-items: center; flex-wrap: wrap; }
    .sweep-title { display: flex; gap: .6rem; align-items: center; margin-right: auto; min-width: 260px; }
    .sweep-title svg { width: 22px; height: 22px; color: var(--accent); flex: none; }
    .sweep-title b { display: block; font-size: .9rem; } .sweep-title .d { display: block; color: var(--text-muted); font-size: .76rem; }
    #sweepPath { flex: 1 1 260px; max-width: 420px; background: var(--surface-2); color: var(--text); border: 1px solid var(--border-2);
                 border-radius: 8px; padding: .5rem .75rem; font: inherit; font-size: .83rem; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    #sweepPath:focus { outline: none; border-color: var(--accent); }
    .chk { display: flex; align-items: center; gap: .4rem; font-size: .8rem; color: var(--text-muted); white-space: nowrap; }
    .sweep-progress { margin-top: .75rem; }
    .sweep-bar { height: 6px; border-radius: 3px; background: var(--border); overflow: hidden; position: relative; }
    .sweep-bar i { position: absolute; left: 0; top: 0; bottom: 0; width: 30%; background: var(--accent); border-radius: 3px;
                   animation: indet 1.3s ease-in-out infinite; }
    .sweep-bar.done i { animation: none; width: 100%; background: var(--low); }
    @keyframes indet { 0% { left: -30%; } 100% { left: 100%; } }
    .sweep-stats { display: flex; justify-content: space-between; align-items: center; gap: 1rem; font-size: .82rem; margin-top: .45rem; }
    .sweep-stats b.h { color: var(--high-text); }
    .sweep-cur { font-size: .72rem; color: var(--text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-top: .2rem; }
    #upStatus:empty { display: none; }
    #upStatus { grid-column: 1 / -1; border-top: 1px solid var(--border); padding: .6rem 1.2rem; max-height: 180px; overflow: auto;
                font-size: .82rem; background: var(--surface-2); }
    .job { display: grid; grid-template-columns: 18px minmax(0, 1fr) auto; gap: .6rem; align-items: center; padding: .25rem 0; }
    .job .name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .job .msg { color: var(--text-muted); white-space: nowrap; }
    .job.err .msg { color: var(--high); white-space: normal; text-align: right; }
    .job.ok .ic { color: var(--low); } .job.err .ic { color: var(--high); }
    .spin { width: 13px; height: 13px; border-radius: 50%; border: 2px solid var(--border-2); border-top-color: var(--accent);
            animation: spin .8s linear infinite; display: inline-block; }
    @keyframes spin { to { transform: rotate(360deg); } }

    /* KPI cards */
    .stats-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: .85rem; margin-bottom: 1.25rem; }
    .stat-card { position: relative; text-align: left; padding: .95rem 1.1rem; cursor: pointer; font: inherit; color: inherit;
                 background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden;
                 transition: border-color .15s, transform .15s; }
    .stat-card::before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 3px; background: var(--c, var(--accent)); }
    .stat-card:hover { border-color: var(--border-2); transform: translateY(-1px); }
    .stat-card.active { border-color: var(--c, var(--accent)); box-shadow: 0 0 0 1px var(--c, var(--accent)) inset; }
    .stat-card.total { --c: var(--accent); } .stat-card.high { --c: var(--high); } .stat-card.med { --c: var(--med); } .stat-card.low { --c: var(--low); }
    .stat-card .lbl { color: var(--text-muted); font-size: .72rem; text-transform: uppercase; letter-spacing: .07em; }
    .stat-card .num { font-size: 1.9rem; font-weight: 750; margin-top: .15rem; color: var(--c); font-variant-numeric: tabular-nums; }
    .stat-card .bar { height: 4px; border-radius: 2px; background: var(--border); margin-top: .55rem; overflow: hidden; }
    .stat-card .bar i { display: block; height: 100%; background: var(--c); }

    /* toolbar + table */
    .toolbar { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; padding: .75rem; border-bottom: 1px solid var(--border); }
    .search { flex: 1 1 280px; position: relative; }
    .search svg { position: absolute; left: .7rem; top: 50%; width: 15px; height: 15px; transform: translateY(-50%); color: var(--text-muted); }
    .toolbar input, .toolbar select { background: var(--surface-2); color: var(--text); border: 1px solid var(--border-2);
           border-radius: 8px; padding: .5rem .75rem; font: inherit; font-size: .85rem; }
    .toolbar input { width: 100%; padding-left: 2.1rem; }
    .toolbar input:focus, .toolbar select:focus { outline: none; border-color: var(--accent); }
    .count { color: var(--text-muted); font-size: .8rem; margin-left: auto; padding: 0 .25rem; }
    .hint { color: var(--text-muted); font-size: .75rem; padding: .5rem .9rem; border-top: 1px solid var(--border); }
    .hint kbd { font-family: inherit; font-size: .7rem; border: 1px solid var(--border-2); border-bottom-width: 2px; border-radius: 4px; padding: 0 .3rem; }
    .table-container { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    th, td { padding: .7rem .9rem; border-bottom: 1px solid var(--border); font-size: .85rem; white-space: nowrap; }
    th { background: var(--surface-2); color: var(--text-muted); text-transform: uppercase; font-size: .68rem; letter-spacing: .07em; font-weight: 600;
         position: sticky; top: 0; }
    th.sortable { cursor: pointer; user-select: none; }
    th.sortable:hover { color: var(--text); }
    th .arrow { margin-left: .25rem; }
    tbody tr { cursor: pointer; transition: background .1s; }
    tbody tr:hover { background: rgb(var(--accent-rgb) / .05); }
    tbody tr.selected { background: rgb(var(--accent-rgb) / .1); box-shadow: 2px 0 0 var(--accent) inset; }
    tbody tr.dismissed { opacity: .45; }
    tbody tr:last-child td { border-bottom: none; }
    td.rank { color: var(--text-muted); font-variant-numeric: tabular-nums; }
    td.file { max-width: 320px; overflow: hidden; text-overflow: ellipsis; font-weight: 500; }
    td.addr { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .78rem; color: var(--text-2); }
    .badge { display: inline-block; padding: .18rem .55rem; border-radius: 999px; font-size: .7rem; font-weight: 700; letter-spacing: .02em; }
    .badge-high { background: rgb(var(--high-rgb) / .14); color: var(--high-text); border: 1px solid rgb(var(--high-rgb) / .55); }
    .badge-med { background: rgb(var(--med-rgb) / .14); color: var(--med-text); border: 1px solid rgb(var(--med-rgb) / .55); }
    .badge-low { background: rgb(var(--low-rgb) / .12); color: var(--low-text); border: 1px solid rgb(var(--low-rgb) / .45); }
    .layer-badge { background: var(--chip); color: var(--text-2); margin-right: .25rem; font-weight: 500; border: 1px solid var(--border-2); }
    .proto { font-size: .72rem; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; color: var(--text-2);
             background: var(--surface-2); border: 1px solid var(--border-2); border-radius: 5px; padding: .12rem .4rem; }
    .decision { font-size: .7rem; font-weight: 700; letter-spacing: .03em; }
    .decision.escalated { color: var(--high-text); } .decision.dismissed { color: var(--text-muted); }
    .truth { display: none; }
    body.show-truth .truth { display: table-cell; color: var(--warn-text); font-size: .8rem; }
    .score { display: flex; align-items: center; gap: .55rem; font-variant-numeric: tabular-nums; }
    .progress-bar-bg { background: var(--border); border-radius: 3px; height: 6px; width: 72px; overflow: hidden; }
    .progress-bar-fill { height: 100%; }
    .progress-bar-fill.badge-high { background: var(--high); } .progress-bar-fill.badge-med { background: var(--med); }
    .progress-bar-fill.badge-low { background: var(--low); }
    .scan-badge { font-size: .6rem; padding: .1rem .4rem; margin-left: .45rem; vertical-align: middle; }
    .scan-quick { background: var(--chip); color: var(--text-2); } .scan-standard { background: rgb(var(--accent-rgb) / .12); color: var(--accent); }
    .scan-deep { background: rgba(167,139,250,.15); color: #c4b5fd; }
    .empty { text-align: center; color: var(--text-muted); padding: 2rem; }
    .emptystate { padding: 3.5rem 1rem; text-align: center; }
    .emptystate .ic { width: 64px; height: 64px; margin: 0 auto 1rem; border-radius: 16px; display: grid; place-items: center;
                      background: var(--surface-2); border: 1px solid var(--border-2); color: var(--accent); }
    .emptystate .ic svg { width: 30px; height: 30px; }
    .emptystate h3 { margin: 0 0 .35rem; font-size: 1.05rem; }
    .emptystate p { margin: 0 auto; max-width: 460px; color: var(--text-muted); font-size: .88rem; }
    .steps { display: flex; justify-content: center; gap: 1.5rem; margin-top: 1.25rem; flex-wrap: wrap; font-size: .82rem; color: var(--text-muted); }
    .steps b { display: inline-grid; place-items: center; width: 20px; height: 20px; border-radius: 50%; background: var(--surface-2);
               border: 1px solid var(--border-2); color: var(--text); font-size: .72rem; margin-right: .35rem; }

    /* audit view */
    .audit-head { display: flex; justify-content: space-between; align-items: center; padding: .9rem 1rem; border-bottom: 1px solid var(--border); gap: 1rem; flex-wrap: wrap; }
    .audit-head h2 { margin: 0; font-size: 1rem; }
    .act { font-size: .7rem; font-weight: 700; padding: .15rem .5rem; border-radius: 5px; background: var(--chip); color: var(--text-2); text-transform: uppercase; letter-spacing: .04em; }
    .act.scan { background: rgb(var(--accent-rgb) / .12); color: var(--accent); } .act.decision { background: rgba(167,139,250,.15); color: #c4b5fd; }
    .act.sign_in_failed, .act.reset, .act.denied, .act.mfa_failed, .act.account_check_failed { background: rgb(var(--high-rgb) / .14); color: var(--high-text); }
    .act.sign_in, .act.account_created { background: rgb(var(--low-rgb) / .12); color: var(--low-text); }
    td.wrap-cell { white-space: normal; color: var(--text-2); font-size: .8rem; }

    /* detail drawer */
    .scrim { position: fixed; inset: 0; background: rgba(2,6,14,.55); opacity: 0; pointer-events: none; transition: opacity .2s; z-index: 9; }
    .scrim.open { opacity: 1; pointer-events: auto; }
    aside { position: fixed; top: 0; right: 0; height: 100vh; width: min(580px, 100vw); background: var(--panel);
            border-left: 1px solid var(--border); transform: translateX(100%); transition: transform .22s ease;
            overflow-y: auto; padding: 1.4rem 1.6rem 3rem; z-index: 10; box-shadow: -20px 0 40px rgba(0,0,0,.35); }
    aside.open { transform: none; }
    .d-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; }
    .d-head h2 { margin: 0; font-size: 1.15rem; word-break: break-all; }
    .d-sub { color: var(--text-muted); font-size: .82rem; margin-top: .3rem; }
    .close { background: var(--surface-2); border: 1px solid var(--border-2); color: var(--text); border-radius: 8px; width: 32px; height: 32px;
             cursor: pointer; font-size: 1.05rem; flex: none; }
    .d-score { display: flex; align-items: center; gap: .7rem; margin: .9rem 0; }
    .d-score .big { font-size: 1.9rem; font-weight: 800; font-variant-numeric: tabular-nums; }
    .imgbox { background: repeating-conic-gradient(var(--check-1) 0% 25%, var(--check-2) 0% 50%) 50% / 16px 16px; border: 1px solid var(--border);
              border-radius: var(--radius); display: flex; justify-content: center; align-items: center; min-height: 140px; margin-bottom: .5rem; }
    .imgbox img { max-width: 100%; max-height: 300px; display: block; }
    .imgbox .noimg { color: var(--text-muted); font-size: .85rem; padding: 2rem; }
    .d-section { margin-top: 1.35rem; }
    .d-section h3 { font-size: .7rem; text-transform: uppercase; letter-spacing: .07em; color: var(--text-muted); margin: 0 0 .6rem; }
    .layer { border: 1px solid var(--border); border-radius: 8px; padding: .65rem .8rem; margin-bottom: .5rem; background: var(--surface); }
    .layer.fired { border-color: rgb(var(--high-rgb) / .55); background: linear-gradient(90deg, rgb(var(--high-rgb) / .06), transparent 60%); }
    .layer.notrun { opacity: .55; border-style: dashed; background: transparent; }
    .layer-top { display: flex; justify-content: space-between; align-items: center; gap: .5rem; font-size: .85rem; }
    .layer-name { font-weight: 700; }
    .meter { position: relative; height: 6px; background: var(--border); border-radius: 3px; margin: .5rem 0 .4rem; }
    .meter .fill { position: absolute; left: 0; top: 0; bottom: 0; border-radius: 3px; background: var(--accent); }
    .layer.fired .meter .fill { background: var(--high); }
    .meter .mark { position: absolute; top: -4px; bottom: -4px; width: 2px; background: var(--text); }
    .layer-expl { color: var(--text-2); font-size: .8rem; line-height: 1.45; white-space: normal; }
    .layer-flags { margin-top: .35rem; }
    .partial { margin: .2rem 0 .7rem; padding: .55rem .75rem; border-radius: 8px; font-size: .8rem;
               background: rgb(var(--med-rgb) / .08); border: 1px solid rgb(var(--med-rgb) / .4); color: var(--warn-text); }
    dl { display: grid; grid-template-columns: 140px 1fr; gap: .45rem .75rem; margin: 0; font-size: .83rem; }
    dt { color: var(--text-muted); } dd { margin: 0; word-break: break-all; }
    .row-actions { display: flex; gap: .5rem; flex-wrap: wrap; }
    .row-actions .btn.esc.on { border-color: var(--high); color: var(--high-text); background: rgb(var(--high-rgb) / .08); }
    textarea { width: 100%; min-height: 70px; margin-top: .6rem; background: var(--surface-2); color: var(--text);
               border: 1px solid var(--border-2); border-radius: 8px; padding: .6rem; font: inherit; font-size: .85rem; resize: vertical; }
    textarea:focus { outline: none; border-color: var(--accent); }
    #dBy { font-size: .78rem; margin-top: .45rem; min-height: 1em; }
    .truthbox { margin-top: 1rem; padding: .6rem .8rem; border: 1px dashed var(--border-2); border-radius: 8px; font-size: .85rem; display: none; color: var(--warn-text); }
    body.show-truth .truthbox.has { display: block; }
    [hidden] { display: none !important; }
    @media (max-width: 900px) { .upload { grid-template-columns: 1fr; } .drop { border-right: 0; border-bottom: 1px solid var(--border); }
                                .stats-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } .tabs { display: none; } }
    @media (max-width: 560px) { dl { grid-template-columns: 1fr; } .brand small { display: none; } }
  </style>
</head>
<body>
  <div class="appbar">
{% if upload %}    {{ app_menu }}
{% else %}    <div class="brand">
      {{ logo|safe }}
      NetSteg <small>Triage</small>
    </div>
{% endif %}
{% if upload %}
    <nav class="tabs" aria-label="Views">
      <a class="tab" href="/" style="display:flex;align-items:center;text-decoration:none">New scan</a>
      <button class="tab on" type="button" data-view="results">Results</button>
      <button class="tab" type="button" data-view="audit">Audit log</button>
    </nav>
{% endif %}
    <div class="spacer"></div>
    {{ theme_switch|safe }}
{% if upload %}    <a class="tab" href="/support" style="display:flex;align-items:center;text-decoration:none;height:auto">Support</a>{% endif %}
{% if upload %}
    <a id="setupLink" class="btn primary-link" href="/setup" hidden>Set up sign-in</a>
    <div id="who" hidden>{{ user_menu }}</div>
{% endif %}
  </div>

  <main class="wrap">
  <div class="pagehead">
    <div>
      <h1>{{ title }}</h1>
      <div class="subtitle">{{ subtitle_text }}</div>
    </div>
  </div>

  <div id="resultsView">
{% if upload %}
  <section class="upload card">
    <div class="drop" id="drop">
      <div class="drop-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg></div>
      <div>
        <h2>Drop PNG images or a capture here</h2>
        <p class="sub">.png, .pcap or .pcapng · scanned on this computer, nothing is uploaded anywhere</p>
        <div class="actions">
          <button class="btn primary" type="button" id="pick">Choose files…</button>
          <button class="btn" type="button" id="clearAll">Clear all</button>
          <input type="file" id="files" multiple accept=".png,.jpg,.jpeg,.bmp,.gif,.tif,.tiff,.webp,.pcap,.pcapng,.cap,image/*" hidden>
        </div>
      </div>
    </div>
    <div class="types-wrap">
      <div class="types-label">Scan type</div>
      <div class="types" role="radiogroup" aria-label="Scan type">
        <button type="button" class="type" data-type="quick" role="radio"><span class="radio"></span>
          <span><b>Quick</b><span class="d">Structural checks: data after IEND, hidden chunks, damaged files</span></span><span class="time">instant</span></button>
        <button type="button" class="type" data-type="standard" role="radio"><span class="radio"></span>
          <span><b>Standard</b><span class="d">+ chi-square, RS and SPA for pixel (LSB) hiding</span></span><span class="time">~1 s / image</span></button>
        <button type="button" class="type" data-type="deep" role="radio"><span class="radio"></span>
          <span><b>Deep</b><span class="d">+ the trained ML model: every layer</span></span><span class="time">slowest</span></button>
      </div>
    </div>
    <div class="sweep" id="sweepBox">
      <div class="sweep-row">
        <div class="sweep-title"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>
          <div><b>Sweep this computer</b><span class="d">Scan every PNG under a folder with the selected scan type</span></div></div>
        <input id="sweepPath" type="text" spellcheck="false" aria-label="Folder to sweep" placeholder="Folder, e.g. ~/Downloads">
        <label class="chk"><input type="checkbox" id="sweepSys"> Include system &amp; app folders</label>
        <button class="btn primary" type="button" id="sweepGo">Start sweep</button>
      </div>
      <div class="sweep-progress" id="sweepProg" hidden>
        <div class="sweep-bar"><i id="sweepBar"></i></div>
        <div class="sweep-stats"><span id="sweepText"></span><button class="btn ghost" type="button" id="sweepCancel">Cancel</button></div>
        <div class="sweep-cur mono" id="sweepCur"></div>
        <details class="sweep-skipped" id="sweepSkipped" hidden><summary></summary><ul class="mono"></ul></details>
      </div>
    </div>
    <div id="upStatus"></div>
  </section>
{% endif %}
  <div class="stats-grid">
    <button class="stat-card total active" data-tier="">
      <div class="lbl">Total artifacts</div>
      <div class="num">{{ total }}</div>
      <div class="bar"><i style="width: 100%"></i></div>
    </button>
    <button class="stat-card high" data-tier="high">
      <div class="lbl">High suspicion</div>
      <div class="num">{{ high }}</div>
      <div class="bar"><i style="width: {{ (100 * high / total) if total else 0 }}%"></i></div>
    </button>
    <button class="stat-card med" data-tier="medium">
      <div class="lbl">Medium suspicion</div>
      <div class="num">{{ medium }}</div>
      <div class="bar"><i style="width: {{ (100 * medium / total) if total else 0 }}%"></i></div>
    </button>
    <button class="stat-card low" data-tier="low">
      <div class="lbl">Clean / low</div>
      <div class="num">{{ low }}</div>
      <div class="bar"><i style="width: {{ (100 * low / total) if total else 0 }}%"></i></div>
    </button>
  </div>

  {% if overlaps %}<div class="partial" id="overlapCaution" role="note"><b>Caution:</b> for {{ overlaps|length }} file{{ 's' if overlaps|length != 1 else '' }}
    ({% for o in overlaps %}{{ o.artifact_id }}: {{ o.n }} conflicting overlap{{ 's' if o.n != 1 else '' }}, {{ o.policy }} copy kept{{ '; ' if not loop.last else '' }}{% endfor %}),
    {{ overlap_caution }}. Scores and tiers are computed on the bytes recovered.</div>{% endif %}

  <section class="card">
  <div class="toolbar">
    <div class="search">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
      <input id="q" type="search" placeholder="Search file, address, hash, layer…" aria-label="Search">
    </div>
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
    <button class="btn" id="exportBtn" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v12M7 11l5 5 5-5M5 20h14"/></svg>Export CSV</button>
    <span class="count" id="count"></span>
  </div>

  <div class="emptystate" id="emptyState" hidden>
    <div class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M21 16l-5-5-8 9"/></svg></div>
    <h3>{% if upload %}No evidence scanned yet{% else %}No records available.{% endif %}</h3>
    <p>{% if upload %}Drop images or a network capture above. Each file is checked, scored and ranked with everything already scanned.{% else %}This report has no artifacts.{% endif %}</p>
    {% if upload %}<div class="steps"><span><b>1</b>Choose a scan type</span><span><b>2</b>Drop files</span><span><b>3</b>Review the ranked results</span></div>{% endif %}
  </div>

  <div class="table-container" id="tableWrap">
    <table>
      <thead>
        <tr>
          <th class="sortable" data-sort="rank">#<span class="arrow"></span></th>
          <th>Artifact</th>
          <th>File</th>
          <th class="truth">Answer key</th>
          <th>Tier</th>
          <th class="sortable" data-sort="score">Score<span class="arrow"></span></th>
          <th>Fired layers</th>
          <th class="sortable" data-sort="proto">Protocol<span class="arrow"></span></th>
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
              <td class="rank">{{ r.get('rank', '-') }}</td>
              <td><code>{{ aid }}</code></td>
              <td class="file" title="{{ fname }}">{{ fname or '-' }}{% if d.get('scan_type') %}<span class="badge scan-badge scan-{{ d.get('scan_type') }}">{{ d.get('scan_type')|upper }}</span>{% endif %}</td>
              <td class="truth">{{ answer_key.get(aid, '') }}</td>
              <td><span class="badge {{ tier_class }}">{{ tier.upper() }}</span></td>
              <td><div class="score">
                <div class="progress-bar-bg"><div class="progress-bar-fill {{ tier_class }}" style="width: {{ '%.1f'|format([suspicion * 100, 100]|min) }}%;"></div></div>
                <span>{{ '%.2f'|format(suspicion) }}</span></div>
              </td>
              <td>{% for layer in r.get('fired_layers', []) %}<span class="badge layer-badge">{{ layer }}</span>{% else %}<span class="text-muted">–</span>{% endfor %}</td>
              <td><span class="proto">{{ prov.get('protocol', 'N/A') }}</span></td>
              <td class="addr">{{ prov.get('src', '-') }}</td>
              <td class="addr">{{ prov.get('dst', '-') }}</td>
              <td class="dcell"><span class="text-muted">–</span></td>
            </tr>{% endfor %}
      </tbody>
    </table>
    <div class="empty" id="noMatch" hidden>No artifacts match these filters.</div>
  </div>
  <div class="hint">Click a row for the image and the evidence behind its score · <kbd>↑</kbd> <kbd>↓</kbd> move · <kbd>E</kbd> escalate · <kbd>D</kbd> dismiss · <kbd>Esc</kbd> close</div>
  </section>
  </div>

{% if upload %}
  <section class="card" id="auditView" hidden>
    <div class="audit-head">
      <div><h2>Audit log</h2><div class="subtitle">Every sign-in, scan, decision and reset, with who did it and when (UTC). Stored in audit.jsonl.</div></div>
      <button class="btn" type="button" id="auditRefresh">Refresh</button>
    </div>
    <div class="table-container">
      <table><thead><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Details</th></tr></thead><tbody id="auditRows"></tbody></table>
      <div class="empty" id="auditEmpty" hidden>No entries yet.</div>
    </div>
  </section>
{% endif %}
  </main>

  <div class="scrim" id="scrim"></div>
  <aside id="drawer" aria-hidden="true" aria-label="Artifact details">
    <div class="d-head">
      <div>
        <h2 id="dTitle"></h2>
        <div class="d-sub" id="dSub"></div>
      </div>
      <button class="close" id="dClose" type="button" aria-label="Close">×</button>
    </div>
    <div class="d-score"><span class="big" id="dScore"></span><span id="dTier"></span><span id="dRank" class="text-muted"></span>
      {% if upload %}<a class="btn" id="dFull" href="#" style="margin-left:auto">Full report →</a>{% endif %}</div>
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
      document.getElementById('emptyState').hidden = rows.length > 0;
      document.getElementById('tableWrap').hidden = rows.length === 0;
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
      top.appendChild(el('span', L.fired ? 'badge badge-high' : (L.held ? 'badge badge-med' : 'text-muted'),
        L.fired ? 'FIRED · ' + right : (L.held ? 'HELD · ' + right : right)));
      box.appendChild(top);
      if (L.layer !== 'structural' && typeof L.score === 'number') {
        var m = el('div', 'meter'), f = el('div', 'fill');
        f.style.width = Math.max(0, Math.min(100, L.score * 100)) + '%'; m.appendChild(f);
        if (L.threshold != null) { var mk = el('div', 'mark'); mk.style.left = Math.min(100, L.threshold * 100) + '%'; m.appendChild(mk); }
        box.appendChild(m);
      }
      if (L.explanation) box.appendChild(el('div', 'layer-expl', L.explanation));
      if (L.held) box.appendChild(el('div', 'layer-expl', 'Held: above its fire point, but this layer only counts when RS or SPA also fires.'));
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
      var full = document.getElementById('dFull'); if (full) full.href = '/file/' + r.sha256;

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
      if (d.alpha_note) Ls.appendChild(el('div', 'partial', d.alpha_note));
      if (d.overlap_caution) Ls.appendChild(el('div', 'partial', 'Caution: ' + d.overlap_caution + ' (' + d.stream_conflicts + ' conflicting overlap(s), ' + (d.overlap_policy || 'first') + ' copy kept). The score is for the bytes recovered.'));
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
      addRow(dl, 'File / URI', d.filename || p.filename); addRow(dl, 'Location on disk', d.source_path);
      addRow(dl, d.source_path ? 'Last modified (UTC)' : 'First seen (UTC)', d.first_seen);
      addRow(dl, 'Stream', p.stream_id); addRow(dl, 'Found by', d.discovered_by); addRow(dl, 'Also found by', d.also_found_by);
      if (d.identical_to) addRow(dl, 'Identical to', d.identical_to + ' (same SHA-256; that analysis is reused)');
      if (d.alternate_note) addRow(dl, 'Alternate of', d.alternate_note);
      if (d.stream_conflicts != null) addRow(dl, 'Overlap conflicts', d.stream_conflicts + ' (' + (d.overlap_policy || 'first') + ' copy kept)');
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
      function csvCell(x) { x = x == null ? '' : String(x); if (/^\s*[=+\-@\t\r]/.test(x)) x = "'" + x; return /[",\n\r]/.test(x) ? '"' + x.replace(/"/g, '""') + '"' : x; }
      var lines = ['rank,artifact_id,sha256,tier,suspicion,protocol,src,dst,decision,note,decided_by,decided_at,overlap_conflicts'];
      DATA.records.forEach(function (r) {
        var p = r.provenance || {}, dc = decisions[r.artifact_id] || {};
        lines.push([r.rank, r.artifact_id, r.sha256, r.tier, r.suspicion, p.protocol, p.src, p.dst, dc.decision || '', dc.note || '', dc.by || '', dc.at || '', p.stream_conflicts].map(csvCell).join(','));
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
          if (st.user) {
            var who = document.getElementById('who');
            who.querySelectorAll('.avatar').forEach(function (a) { a.textContent = st.user.charAt(0); });
            who.querySelectorAll('.uname, .uhead b').forEach(function (a) { a.textContent = st.user; });
            who.querySelector('.uhead small').textContent = st.mfa ? 'Two-factor sign-in on' : 'Password only';
            var m = who.querySelector('a[href="/account#mfa"]');
            if (m && st.mfa) m.querySelector('span').innerHTML = '<b>Two-factor sign-in</b><em class="pill ok">On</em>';
            who.hidden = false;
          }
          if (st.login && st.admin === false) {     // clearing the case and sweeping folders are for administrators
            ['clearAll', 'sweepBox'].forEach(function (id) { var e = document.getElementById(id); if (e) e.hidden = true; });
          }
          if (window.__netstegSweep) window.__netstegSweep(st);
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
      function job(name) {
        var row = el('div', 'job'), ic = el('span', 'ic'); ic.appendChild(el('span', 'spin'));
        row.appendChild(ic); row.appendChild(el('span', 'name', name)); var m = el('span', 'msg', 'queued'); row.appendChild(m);
        status.appendChild(row);
        return { set: function (txt, kind) { m.textContent = txt; if (kind) { row.classList.add(kind); ic.textContent = kind === 'ok' ? '✓' : '✗'; } } };
      }
      function send(files) {
        files = Array.prototype.slice.call(files); if (!files.length) return;
        status.textContent = '';
        var jobs = files.map(function (f) { return job(f.name); });
        var ok = 0, chain = Promise.resolve();
        files.forEach(function (f, i) {
          chain = chain.then(function () {
            jobs[i].set(scanType + ' scan…');
            return fetch('/api/scan', { method: 'POST', headers: { 'X-Filename': encodeURIComponent(f.name), 'X-Scan-Type': scanType }, body: f })
              .then(function (r) { if (r.status === 401) { location.href = '/login'; throw 'signed out'; } return r.json().then(function (j) { return { r: r, j: j }; }); })
              .then(function (x) { if (x.r.ok) { ok++; jobs[i].set(x.j.message, 'ok'); } else jobs[i].set(x.j.error || String(x.r.status), 'err'); })
              .catch(function (e) { jobs[i].set(String(e), 'err'); });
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
        fetch('/api/reset', { method: 'POST' }).then(function (r) { return r.json(); })
          .then(function (j) { if (j.error) { status.textContent = ''; job('Clear all').set(j.error, 'err'); } else location.reload(); });
      });

      // -- sweep this computer
      var sp = document.getElementById('sweepPath'), sweepTimer = null, sawRunning = false;
      function fmt(n) { return (n || 0).toLocaleString(); }
      function showSweep(st) {
        var box = document.getElementById('sweepProg');
        if (!st || (!st.running && !st.finished)) { box.hidden = true; return; }
        box.hidden = false;
        var c = st.counts || {}, high = st.running ? c.high : st.high;
        document.getElementById('sweepBar').parentNode.classList.toggle('done', !st.running);
        var t = document.getElementById('sweepText'); t.textContent = '';
        t.appendChild(document.createTextNode((st.running ? 'Sweeping ' : (st.cancelled ? 'Cancelled: ' : 'Done: ')) + st.root + ' (' + st.scan_type + ') · ' +
          fmt(st.pngs_found) + ' PNGs found · ' + fmt(st.scanned) + ' scanned · ' + fmt(st.skipped_small) + ' too small · ' + (st.skipped_generated ? fmt(st.skipped_generated) + ' NetSteg demo/experiment folders skipped · ' : '') +
          (st.skipped_special ? fmt(st.skipped_special) + ' not read (special files, links out of the folder) · ' : '')));
        var hb = el('b', 'h', fmt(high) + ' high'); t.appendChild(hb);
        var sk = document.getElementById('sweepSkipped'), list = st.skipped || [];
        sk.hidden = !list.length;
        if (list.length) {
          sk.querySelector('summary').textContent = 'Skipped, not read: ' + fmt(st.skipped_special) +
            (st.skipped_special > list.length ? ' (first ' + fmt(list.length) + ' listed)' : '');
          var ul = sk.querySelector('ul'); ul.textContent = '';
          list.forEach(function (x) { ul.appendChild(el('li', null, x.path + ' (' + x.reason + ')')); });
        }
        document.getElementById('sweepCur').textContent = st.running ? st.current : (st.finished ? 'Finished ' + st.finished.replace('T', ' ') + ' UTC' : '');
        document.getElementById('sweepCancel').hidden = !st.running;
        document.getElementById('sweepGo').disabled = !!st.running;
      }
      function poll() {
        fetch('/api/sweep').then(function (r) { return r.json(); }).then(function (st) {
          showSweep(st);
          if (st.running) { sawRunning = true; sweepTimer = setTimeout(poll, 1000); }
          else if (sawRunning) { sawRunning = false; location.reload(); }
        }).catch(function () {});
      }
      document.getElementById('sweepGo').addEventListener('click', function () {
        fetch('/api/sweep', { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ path: sp.value || '~', scan_type: scanType, include_system: document.getElementById('sweepSys').checked }) })
          .then(function (r) { return r.json(); }).then(function (j) {
            if (j.error) { status.textContent = ''; job('Sweep').set(j.error, 'err'); return; }
            try { localStorage.setItem('netsteg-sweep-path', sp.value); } catch (e) {}
            showSweep(j); poll();
          });
      });
      document.getElementById('sweepCancel').addEventListener('click', function () { fetch('/api/sweep/cancel', { method: 'POST' }); });
      window.__netstegSweep = function (st) {
        try { sp.value = localStorage.getItem('netsteg-sweep-path') || st.home || '~'; } catch (e) { sp.value = st.home || '~'; }
        showSweep(st.sweep);
        if (st.sweep && st.sweep.running) poll();
      };

      // -- tabs and audit log
      var tabs = Array.prototype.slice.call(document.querySelectorAll('button.tab'));
      function loadAudit() {
        fetch('/api/audit').then(function (r) { return r.json(); }).then(function (j) {
          var body = document.getElementById('auditRows'); body.textContent = '';
          (j.entries || []).forEach(function (e) {
            var tr = el('tr'); tr.style.cursor = 'default';
            tr.appendChild(el('td', 'addr', (e.time || '').replace('T', ' ').replace('+00:00', '')));
            tr.appendChild(el('td', null, e.user || '–'));
            var td = el('td'); td.appendChild(el('span', 'act ' + e.action, (e.action || '').replace(/_/g, ' '))); tr.appendChild(td);
            var skip = { time: 1, user: 1, action: 1, mac: 1, kid: 1 }, parts = [];
            Object.keys(e).forEach(function (k) { if (!skip[k]) parts.push(k + ': ' + (typeof e[k] === 'string' && e[k].length === 64 ? e[k].slice(0, 16) + '…' : e[k])); });
            tr.appendChild(el('td', 'wrap-cell', parts.join(' · ')));
            body.appendChild(tr);
          });
          document.getElementById('auditEmpty').hidden = (j.entries || []).length > 0;
        });
      }
      tabs.forEach(function (t) {
        t.addEventListener('click', function () {
          tabs.forEach(function (x) { x.classList.toggle('on', x === t); });
          var audit = t.dataset.view === 'audit';
          document.getElementById('resultsView').hidden = audit;
          document.getElementById('auditView').hidden = !audit;
          if (audit) loadAudit();
        });
      });
      document.getElementById('auditRefresh').addEventListener('click', loadAudit);
    }
  })();
  </script>
{% if upload %}{{ menu_js }}{% endif %}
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
