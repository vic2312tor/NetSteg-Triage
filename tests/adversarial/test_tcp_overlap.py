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
    assert not any(a.get("alternate_of") for a in s.artifacts)
    assert "the other version of these bytes is not a valid image" in page


def _decoy_then_stego_capture(path, decoy: bytes, stego: bytes) -> str:
    """An HTTP download of a clean ``decoy``; afterwards the whole body range is sent again with
    ``stego`` in it. A receiver that keeps the last copy gets the stego image; reassembly keeps
    the first (the decoy)."""
    c2s = b"GET /x.png HTTP/1.1\r\nHost: lab\r\n\r\n"
    cisn, sisn, seg = 1000, 5000, 600
    frames = [_frame(CLIENT, SERVER, cisn - 1, flags=dpkt.tcp.TH_SYN),
              _frame(SERVER, CLIENT, sisn - 1, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK),
              _frame(CLIENT, SERVER, cisn, c2s)]
    for body in (decoy, stego):
        s2c = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(body) + body
        frames += [_frame(SERVER, CLIENT, sisn + i, s2c[i:i + seg]) for i in range(0, len(s2c), seg)]
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, f in enumerate(frames):
        w.writepkt(f, ts=1790000000 + i * 0.001)
    path.write_bytes(buf.getvalue())
    return str(path)


def test_last_copy_reassembly_recovers_the_retransmitted_stego_image(tmp_path, photo_png):
    import hashlib

    from netsteg.dataset.embed import embed
    decoy = photo_png(7, n=128)                                        # Low tier on its own
    stego = embed(decoy, "lsb_replacement", 0.8, seed=3)
    res = _triage(_decoy_then_stego_capture(tmp_path / "d.pcap", decoy, stego), tmp_path / "out")

    by_sha = {a["sha256"]: a for a in res["artifacts"]}
    first, alt = by_sha[hashlib.sha256(decoy).hexdigest()], by_sha[hashlib.sha256(stego).hexdigest()]
    assert first["overlap_policy"] == "first" and first["stream_conflicts"] > 0
    assert alt["overlap_policy"] == "last" and alt["alternate_of"] == first["artifact_id"]
    assert f"alternate reassembly of {first['artifact_id']}" in alt["note"]
    assert alt["stream_id"] == first["stream_id"] and alt["status"] == "complete"

    tri = {t["artifact_id"]: t for t in res["triage"]}
    assert tri[alt["artifact_id"]]["tier"] in ("high", "medium")       # the stego copy is flagged
    assert tri[first["artifact_id"]]["tier"] == "low"                  # the decoy is not
    assert tri[alt["artifact_id"]]["provenance"]["alternate_of"] == first["artifact_id"]
    assert f"alternate reassembly of {first['artifact_id']}" in res["html"]


def test_no_alternate_when_the_conflicts_are_outside_the_image(tmp_path, photo_png):
    # The existing capture flips bytes 600-1199 of the response; with a 64 px photo (~12 KB)
    # that is inside the image, so an alternate exists. Here the flip is in the HTTP header only.
    body = photo_png(7, n=64)
    head = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(body)
    cisn, sisn = 1000, 5000
    frames = [_frame(CLIENT, SERVER, cisn - 1, flags=dpkt.tcp.TH_SYN),
              _frame(SERVER, CLIENT, sisn - 1, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK),
              _frame(CLIENT, SERVER, cisn, b"GET /x.png HTTP/1.1\r\nHost: lab\r\n\r\n")]
    frames += [_frame(SERVER, CLIENT, sisn + i, (head + body)[i:i + 600]) for i in range(0, len(head + body), 600)]
    frames.append(_frame(SERVER, CLIENT, sisn + 9, b"404"))                # "200" -> "404", header only
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, f in enumerate(frames):
        w.writepkt(f, ts=1790000000 + i * 0.001)
    (tmp_path / "h.pcap").write_bytes(buf.getvalue())
    res = _triage(tmp_path / "h.pcap", tmp_path / "out")
    assert len(res["artifacts"]) == 1
    assert res["artifacts"][0]["stream_conflicts"] == 1 and "alternate_of" not in res["artifacts"][0]


def test_flipped_bytes_make_no_extra_artifact_only_a_caution(tmp_path, photo_png):
    # The last copy of the flipped segment is not a valid image (CRC errors, does not decode):
    # no alternate artifact; the first copy's overlap caution says the other version is invalid.
    body = photo_png(7, n=64)
    res = _triage(_conflicting_capture(tmp_path / "c.pcap", body), tmp_path / "out")
    assert len(res["artifacts"]) == 2 and not any("alternate_of" in a for a in res["artifacts"])
    hit = next(a for a in res["artifacts"] if a.get("uri") == "/x.png")
    assert hit["other_copy_invalid"] is True
    invalid = "the other version of these bytes is not a valid image"
    assert any(hit["artifact_id"] in n and invalid in n for n in res["notes"]), res["notes"]
    assert invalid in res["html"]
    ok = next(a for a in res["artifacts"] if a.get("uri") == "/ok.png")
    assert "other_copy_invalid" not in ok
