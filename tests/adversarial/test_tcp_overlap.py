"""TCP overlap conflicts: a retransmission whose bytes differ from the first copy.

Ptacek & Newsham (1998): when two segments cover the same sequence numbers with different
bytes, the receiver may keep one copy and a monitor the other, so the file a monitor carves
need not be the file the receiver got. Reassembly keeps the first copy and counts the
conflicts; these tests check that the count and the policy reach the analyst (artifact
provenance, triage.jsonl, report.csv, report.html, the portal's file page) and that scores
and tiers do not change.
"""
from __future__ import annotations

import csv
import io
import json

import dpkt

from _budget import _frame, good_http_session, run_in_budget, write_pcap

CLIENT, SERVER = ("10.9.0.20", 40000), ("10.9.0.10", 80)
CAUTION = "parts of this stream arrived twice with different contents"


def _conflicting_capture(path, body: bytes, conflict: bool = True) -> str:
    """One HTTP download of ``body`` whose server stream (when ``conflict``) also carries a later
    copy of segment 2 with every byte flipped, then an ordinary download on another connection."""
    head = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(body)
    s2c, c2s = head + body, b"GET /x.png HTTP/1.1\r\nHost: lab\r\n\r\n"
    cisn, sisn, seg = 1000, 5000, 600
    frames = [_frame(CLIENT, SERVER, cisn - 1, flags=dpkt.tcp.TH_SYN),
              _frame(SERVER, CLIENT, sisn - 1, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK),
              _frame(CLIENT, SERVER, cisn, c2s)]
    frames += [_frame(SERVER, CLIENT, sisn + i, s2c[i:i + seg]) for i in range(0, len(s2c), seg)]
    if conflict:
        frames.append(_frame(SERVER, CLIENT, sisn + seg, bytes(b ^ 0xFF for b in s2c[seg:2 * seg])))
    good = path.with_suffix(".good.pcap")
    write_pcap(good, [good_http_session()])
    with open(good, "rb") as f:
        good_frames = [frame for _, frame in dpkt.pcap.Reader(f)]
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, f in enumerate(frames + good_frames):
        w.writepkt(f, ts=1790000000 + i * 0.001)
    path.write_bytes(buf.getvalue())
    return str(path)


TRIAGE = """
import csv, io
from pathlib import Path
from netsteg.pipeline import run_triage
run_triage(PCAP, OUT)
out = Path(OUT)
result = {"artifacts": [json.loads(x) for x in (out / "artifacts.jsonl").read_text().splitlines()],
          "triage": [json.loads(x) for x in (out / "triage.jsonl").read_text().splitlines()],
          "csv": (out / "report.csv").read_text(), "html": (out / "report.html").read_text(),
          "notes": json.loads((out / "run_summary.json").read_text())["notes"]}
"""


def _triage(pcap, out) -> dict:
    return run_in_budget(f"PCAP, OUT = {str(pcap)!r}, {str(out)!r}\n" + TRIAGE)


def test_conflicting_retransmission_reaches_provenance_report_and_csv(tmp_path, photo_png):
    body = photo_png(7, n=64)
    res = _triage(_conflicting_capture(tmp_path / "c.pcap", body), tmp_path / "out")

    # first copy wins: the carved file is the original, and the record says so
    art = {a["uri"]: a for a in res["artifacts"]}
    hit, ok = art["/x.png"], art["/ok.png"]
    assert hit["stream_conflicts"] == 1 and hit["overlap_policy"] == "first"
    assert ok["stream_conflicts"] == 0 and ok["overlap_policy"] == "first"

    tri = {t["artifact_id"]: t for t in res["triage"]}
    assert tri[hit["artifact_id"]]["provenance"]["stream_conflicts"] == 1
    assert tri[hit["artifact_id"]]["provenance"]["overlap_policy"] == "first"
    assert tri[ok["artifact_id"]]["provenance"]["stream_conflicts"] == 0

    rows = {r["artifact_id"]: r for r in csv.DictReader(io.StringIO(res["csv"]))}
    assert rows[hit["artifact_id"]]["overlap_conflicts"] == "1"
    assert rows[ok["artifact_id"]]["overlap_conflicts"] == "0"

    assert CAUTION in res["html"]
    assert any("overlap" in n and hit["artifact_id"] in n for n in res["notes"]), res["notes"]


def test_scores_and_tiers_do_not_change(tmp_path, photo_png):
    body = photo_png(7, n=64)
    a = _triage(_conflicting_capture(tmp_path / "a.pcap", body), tmp_path / "a")
    b = _triage(_conflicting_capture(tmp_path / "b.pcap", body, conflict=False), tmp_path / "b")
    key = lambda r: (r["sha256"], r["rank"], r["suspicion"], r["tier"], r["fired_layers"], r["held_layers"])
    assert sorted(map(key, a["triage"])) == sorted(map(key, b["triage"]))
    assert all(t["provenance"]["stream_conflicts"] == 0 for t in b["triage"])
    assert CAUTION not in b["html"]


def test_portal_file_page_shows_the_caution(tmp_path, photo_png, serve):
    import urllib.request

    from netsteg.scan_server import ScanSession, make_handler
    body = photo_png(7, n=64)
    pcap = _conflicting_capture(tmp_path / "c.pcap", body)
    s = ScanSession(tmp_path / "s")
    s.scan("capture.pcap", open(pcap, "rb").read())
    hit = next(a for a in s.artifacts if a.get("uri") == "/x.png")
    ok = next(a for a in s.artifacts if a.get("uri") == "/ok.png")
    assert hit["stream_conflicts"] == 1 and hit["overlap_policy"] == "first"
    base = serve(make_handler(s))
    page = urllib.request.urlopen(f"{base}/file/{hit['sha256']}").read().decode()
    assert CAUTION in page and "first copy kept" in page
    assert CAUTION not in urllib.request.urlopen(f"{base}/file/{ok['sha256']}").read().decode()
    rows = {r["artifact_id"]: r for r in csv.DictReader(io.StringIO((s.root / "report.csv").read_text()))}
    assert rows[hit["artifact_id"]]["overlap_conflicts"] == "1"
    assert json.loads(urllib.request.urlopen(f"{base}/file/{hit['sha256']}.json").read())["artifact"]["stream_conflicts"] == 1
