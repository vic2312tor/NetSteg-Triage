"""Untrusted text from evidence: file names, PNG text chunks, subjects, SMB paths, HTTP headers.

Whoever made the capture chooses every one of these strings. Reproduced on main:

1. report.csv had no file name column, but every other text cell went out as is: a record
   whose artifact ID or address starts with "=" became a live spreadsheet formula
   (``netsteg report`` takes any Contract 4 JSON). The report's in-browser "Export CSV"
   did the same.
2. A name with ANSI escapes cleared and recoloured the terminal (structural CLI); a name with
   a right-to-left override (U+202E) showed "holiday_photoexe.jpg" in the portal and the HTML
   report although the file is "...gpj.exe".
3. Paths: no evidence string reached a path (confirmed here, kept as a regression test).
4. AI mode: evidence went to the model behind a plain "EVIDENCE" label, and the answer kept
   control and bidi characters. Scores never depended on it (confirmed here).
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
from urllib.parse import quote

import pytest

from _budget import png, run_in_budget, write_pcap
from _portal import portal, raw_request
from test_ftp_smb_extract import FID, create_req, create_resp, nbss, write_req

FORMULA = '=HYPERLINK("http://x","click").png'
ANSI = "\x1b[2J\x1b[31mred_alert\x1b[0m.png"
RLO = "holiday_photo\u202egpj.exe"            # displays as "holiday_photoexe.jpg"
RLO_SHOWN = "holiday_photo[U+202E]gpj.exe"
SERVER = ("10.9.7.10", 445)
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
NODE = shutil.which("node")


def smb_upload(port: int, name: str, image: bytes):
    """One SMB2 session that writes ``image`` to a file called ``name``."""
    client = ("10.9.7.20", port)
    return (client, SERVER, nbss(create_req(4, name)) + nbss(write_req(5, FID, 0, image)), nbss(create_resp(4, FID, 0)))


def capture(path: Path, names: list[str]) -> Path:
    # a different image per file (sizes differ), so nothing is de-duplicated away
    write_pcap(path, [smb_upload(41000 + i, n, png(5 + i, 4)) for i, n in enumerate(names)])
    return path


def triage_in_budget(pcap: Path, out: Path) -> dict:
    return run_in_budget(f"""
import contextlib, io
from pathlib import Path
from netsteg import cli
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    cli.main(["triage", {str(pcap)!r}, "--out", {str(out)!r}])
out = Path({str(out)!r})
result = {{"stdout": buf.getvalue(), "csv": (out / "report.csv").read_text(encoding="utf-8"),
           "html": (out / "report.html").read_text(encoding="utf-8"),
           "triage": [json.loads(x) for x in (out / "triage.jsonl").read_text().splitlines() if x.strip()]}}
""", timeout=30)


# --------------------------------------------------------------------------- 1. CSV formula injection

def test_formula_file_name_is_plain_text_in_report_csv(tmp_path):
    res = triage_in_budget(capture(tmp_path / "c.pcap", [FORMULA, ANSI, RLO]), tmp_path / "out")
    rows = list(csv.DictReader(io.StringIO(res["csv"])))
    assert len(rows) == 3 and "filename" in rows[0]
    for row in rows:
        for col, cell in row.items():
            assert not cell.startswith(FORMULA_START), f"{col}={cell!r} would run as a formula"
    names = {r["filename"] for r in rows}
    assert "'" + FORMULA in names and RLO_SHOWN in names and "red_alert.png" in names
    # the raw value is kept in triage.jsonl, for the record
    assert {t["provenance"]["filename"] for t in res["triage"]} == {FORMULA, ANSI, RLO}


@pytest.mark.parametrize("bad", ["=1+2", "+cmd|' /C calc'!A0", "-2+3", "@SUM(A1)", "\t=1", "\r=1"])
def test_every_csv_cell_is_guarded(tmp_path, bad):
    from netsteg.reporter import TriageReporter
    rec = {"artifact_id": bad, "rank": 1, "suspicion": 0.5, "tier": "medium", "fired_layers": [bad],
           "sha256": bad, "provenance": {"pcap_sha256": bad, "stream_id": bad, "protocol": bad,
                                         "src": bad, "dst": bad, "filename": bad}}
    TriageReporter([rec]).to_csv(tmp_path / "r.csv")
    [row] = list(csv.DictReader(io.StringIO((tmp_path / "r.csv").read_text(encoding="utf-8"))))
    for col, cell in row.items():
        if col in ("rank", "suspicion", "tier"):
            continue
        assert cell.startswith("'"), f"{col}={cell!r}"


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_report_export_csv_button_guards_cells(tmp_path):
    from netsteg.reporter import TriageReporter
    TriageReporter([]).to_html(tmp_path / "r.html")
    html = (tmp_path / "r.html").read_text(encoding="utf-8")
    start = html.index("function csvCell(")
    fn = html[start:html.index("\n", start)]
    js = fn + "\nconsole.log(JSON.stringify(" + json.dumps(["=1+2", "+x", "-1", "@x", "\tx", "\rx", "a,b", "ok"]) + ".map(csvCell)));"
    out = json.loads(subprocess.run([NODE, "-e", js], capture_output=True, text=True, timeout=10, check=True).stdout)
    assert out == ["'=1+2", "'+x", "'-1", "'@x", "'\tx", "\"'\rx\"", '"a,b"', "ok"]
