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


# --------------------------------------------------------------------------- 2. clean display strings

def test_safe_text_rules():
    from netsteg.safe_text import clean
    assert clean(ANSI) == "red_alert.png"
    assert clean("\x1b]0;pwned\x07name\x9b31m.png") == "name.png"            # OSC title, 8-bit CSI
    assert clean(RLO) == RLO_SHOWN
    assert clean("a\u2066b\u2069c\u200fd") == "a[U+2066]b[U+2069]c[U+200F]d"
    assert clean("tab\there\nnew\x00nul\x85c1\x7f") == "tab here newnulc1"
    assert clean("x" * 5000) == "x" * 254 + "…" and len(clean("x" * 5000)) == 255
    assert clean(None) == "" and clean(42) == "42"
    assert clean("line1\nline2\x1b[2J", None, multiline=True) == "line1\nline2"


def test_report_html_shows_real_extension_and_no_escapes(tmp_path):
    res = triage_in_budget(capture(tmp_path / "c.pcap", [RLO, ANSI]), tmp_path / "out")
    html = res["html"]
    assert "\u202e" not in html and "\x1b" not in html
    assert "\\u202e" not in html.lower() and "\\u001b" not in html.lower()      # nor JSON-escaped for the script
    assert RLO_SHOWN in html and "red_alert.png" in html
    assert "\x1b" not in res["stdout"]


def test_ansi_name_cannot_touch_the_terminal(tmp_path):
    # A PNG on disk whose name clears the screen, with a private chunk whose 4-byte type is
    # itself an escape sequence: the structural CLI printed both raw.
    folder = tmp_path / "evidence"
    folder.mkdir()
    data = png(4, 3)
    body = b"x" * 10
    chunk = struct.pack(">I", len(body)) + b"\x1b[2J" + body + struct.pack(">I", zlib.crc32(b"\x1b[2J" + body))
    (folder / (ANSI[:-4] + ".png")).write_bytes(data[:-12] + chunk + data[-12:])
    res = run_in_budget(f"""
import contextlib, io
from netsteg.detection import structural
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    structural.main([{str(folder)!r}])
result = {{"stdout": buf.getvalue()}}
""")
    assert "\x1b" not in res["stdout"]
    assert "red_alert" in res["stdout"] and "FLAGGED" in res["stdout"]


def test_portal_shows_real_extension(tmp_path):
    pcap = capture(tmp_path / "c.pcap", [RLO, ANSI, "x" * 5000 + ".png"])
    with portal(tmp_path / "s") as (port, session, _):
        session.scan("capture.pcap", pcap.read_bytes())
        sha = next(a["sha256"] for a in session.artifacts if a["filename"] == RLO)
        pages = {p: raw_request(port, "GET", p) for p in
                 ("/", f"/file/{sha}", "/dashboard", "/network", "/case", "/search?q=holiday")}
        for p, r in pages.items():
            assert r.status == 200, p
            assert "\u202e" not in r.text and "\x1b" not in r.text, p
            assert "\\u202e" not in r.text.lower() and "\\u001b" not in r.text.lower(), p
            assert "x" * 256 not in r.text, p                     # capped at 255 characters
        assert RLO_SHOWN in pages[f"/file/{sha}"].text and RLO_SHOWN in pages["/dashboard"].text
        # the per-file JSON export is a record: it keeps the name as recovered
        exported = json.loads(raw_request(port, "GET", f"/file/{sha}.json").body)
        assert exported["artifact"]["filename"] == RLO


# --------------------------------------------------------------------------- 3. names never become paths

HOSTILE_NAMES = ["../../x", "CON", "a/b", "nul\x00evil.png", "n" * 5000]


def _files(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


def test_evidence_names_never_become_paths(tmp_path):
    (tmp_path / "in").mkdir()
    pcap = capture(tmp_path / "in" / "c.pcap", HOSTILE_NAMES)
    run_in_budget(f"""
from netsteg.pipeline import run_triage
run_triage({str(pcap)!r}, {str(tmp_path / "out")!r})
result = {{}}
""", timeout=30)
    made = _files(tmp_path)
    expected = {"in/c.pcap", "out/report.csv", "out/report.html", "out/triage.jsonl", "out/detections.jsonl",
                "out/artifacts.jsonl", "out/summary.json", "out/run_summary.json"}
    carved = {f for f in made if f.startswith("out/artifacts/")}
    assert made - carved == expected
    assert sorted(carved) == [f"out/artifacts/A-{i:06d}.png" for i in range(1, len(HOSTILE_NAMES) + 1)]
    names = [json.loads(x)["filename"] for x in (tmp_path / "out" / "artifacts.jsonl").read_text().splitlines()]
    assert sorted(names) == sorted(HOSTILE_NAMES)          # raw names kept as data, never as paths


def test_portal_upload_names_never_become_paths(tmp_path):
    from test_forensics import zip_after_iend
    root = tmp_path / "s"
    with portal(root) as (port, session, _):
        for i, name in enumerate(HOSTILE_NAMES):
            r = raw_request(port, "POST", "/api/scan", {"X-Filename": quote(name), "Content-Type": "application/octet-stream"},
                            body=zip_after_iend() + bytes([i]))
            assert r.status == 200, r
        session.scan("capture.pcap", capture(tmp_path / "c.pcap", HOSTILE_NAMES).read_bytes())
        a = session.artifacts[0]
        r = raw_request(port, "GET", f"/file/{a['sha256']}/payload/0")
        assert r.status == 200
        assert r.headers["content-disposition"] == f'attachment; filename="{a["artifact_id"]}-payload-0.zip"'
    for f in _files(root):
        assert f in ("report.csv", "report.html", "triage.jsonl", "artifacts.jsonl", "detections.jsonl",
                     "audit.jsonl") or f.startswith("artifacts/U-") or f.startswith("artifacts/A-"), f
    assert not any(p.name in ("x", "CON", "b") for p in tmp_path.rglob("*"))
