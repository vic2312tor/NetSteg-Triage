"""Identical copies in one run are analysed once (SHA-256 de-duplication).

Each copy keeps its own artifact record and provenance; the copies reuse the first
copy's detections, so tiers and suspicion are exactly what a full analysis gives.
"""
import csv
import json

import numpy as np
import pytest

from netsteg import pipeline
from netsteg.dataset.embed import embed
from netsteg.demo.capture import Capture, http_get


def _photo(seed: int, n: int = 64) -> bytes:
    import io

    from PIL import Image
    rng = np.random.default_rng(seed)
    base = rng.integers(40, 200, (n, n, 3)).astype(np.uint8)
    b = io.BytesIO()
    Image.fromarray(base).save(b, "PNG")
    return b.getvalue()


def _capture(path, bodies):
    cap = Capture()
    for i, body in enumerate(bodies):
        http_get(cap, "10.20.0.114", "203.0.113.10", "cdn.example", f"/img/{i}.png", body)
    return cap.write(path)


@pytest.fixture
def counted(monkeypatch):
    calls = []
    real = pipeline.detect_one

    def counting(path, aid, *a, **k):
        calls.append(aid)
        return real(path, aid, *a, **k)
    monkeypatch.setattr(pipeline, "detect_one", counting)
    return calls


def test_fifty_copies_are_analysed_once(tmp_path, counted):
    icon = embed(_photo(1), "lsb_replacement", 0.8, seed=3)
    pcap = _capture(tmp_path / "copies.pcap", [icon] * 50)
    s = pipeline.run_triage(pcap, tmp_path / "run")

    assert s["artifacts"] == 50 and s["analysed"] == 1
    assert counted == ["A-000001"]
    arts = [json.loads(x) for x in (tmp_path / "run" / "artifacts.jsonl").read_text().splitlines()]
    assert len(arts) == 50 and len({a["artifact_id"] for a in arts}) == 50
    assert len({a["stream_id"] for a in arts}) == 50                       # each keeps its own provenance
    assert "identical_to" not in arts[0]
    assert all(a["identical_to"] == "A-000001" for a in arts[1:])
    triage = [json.loads(x) for x in (tmp_path / "run" / "triage.jsonl").read_text().splitlines()]
    assert len(triage) == 50
    assert {(t["tier"], t["suspicion"]) for t in triage} == {(triage[0]["tier"], triage[0]["suspicion"])}
    dets = [json.loads(x) for x in (tmp_path / "run" / "detections.jsonl").read_text().splitlines()]
    assert {d["artifact_id"] for d in dets} == {a["artifact_id"] for a in arts}
    rows = list(csv.DictReader(open(tmp_path / "run" / "report.csv", encoding="utf-8")))
    assert sum(r["identical_to"] == "A-000001" for r in rows) == 49
    html = (tmp_path / "run" / "report.html").read_text(encoding="utf-8")
    assert "Identical to" in html
    assert any("49 identical cop" in n for n in s["notes"])


def test_dedup_gives_the_same_tiers_as_analysing_every_copy(tmp_path, monkeypatch):
    clean, stego = _photo(2), embed(_photo(3), "lsb_replacement", 0.6, seed=5)
    pcap = _capture(tmp_path / "mix.pcap", [clean, stego, clean, stego, clean])
    pipeline.run_triage(pcap, tmp_path / "dedup")
    deduped = [json.loads(x) for x in (tmp_path / "dedup" / "triage.jsonl").read_text().splitlines()]
    # Reference: a run with every copy forced to be analysed (each copy's bytes made "distinct").
    real_sha = pipeline._analysis_key
    monkeypatch.setattr(pipeline, "_analysis_key", lambda a: a["artifact_id"])
    pipeline.run_triage(pcap, tmp_path / "full")
    monkeypatch.setattr(pipeline, "_analysis_key", real_sha)
    full = [json.loads(x) for x in (tmp_path / "full" / "triage.jsonl").read_text().splitlines()]
    key = lambda rows: sorted((t["artifact_id"], t["tier"], t["suspicion"], t["rank"]) for t in rows)  # noqa: E731
    assert key(deduped) == key(full)


def test_portal_lists_every_copy_with_its_own_provenance(tmp_path, monkeypatch):
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from netsteg.scan_server import ScanSession, make_handler

    calls = []
    real = pipeline.detect_one
    monkeypatch.setattr(pipeline, "detect_one", lambda p, aid, *a, **k: (calls.append(aid), real(p, aid, *a, **k))[1])
    icon = _photo(4)
    pcap = _capture(tmp_path / "copies.pcap", [icon] * 5 + [_photo(5)])
    s = ScanSession(tmp_path / "s")
    msg = s.scan("copies.pcap", pcap.read_bytes(), scan_type="quick")
    assert "4 identical cop" in msg
    assert len(calls) == 2                                               # one analysis per distinct image
    first = s.by_sha(__import__("hashlib").sha256(icon).hexdigest())
    copies = first["copies"]
    assert len(copies) == 4 and len({c["stream_id"] for c in copies}) == 4
    assert all(c["identical_to"] == first["artifact_id"] for c in copies)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{httpd.server_address[1]}/file/{first['sha256']}").read().decode()
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert page.count("identical to " + first["artifact_id"]) == 4
    assert all(c["uri"] in page for c in copies)
    # Re-uploading the same capture adds nothing: copies are counted within one scan only.
    s.scan("copies.pcap", pcap.read_bytes(), scan_type="quick")
    assert len(s.by_sha(first["sha256"])["copies"]) == 4 and len(s.artifacts) == 2


def test_files_one_byte_apart_are_analysed_separately(tmp_path, counted):
    # Dedup is by exact SHA-256: one byte appended after IEND makes a different file, which
    # must get its own analysis (and is flagged for the trailing data), not the clean copy's.
    clean = _photo(6, n=128)
    pcap = _capture(tmp_path / "near.pcap", [clean, clean + b"\x00"])
    s = pipeline.run_triage(pcap, tmp_path / "run")

    assert s["artifacts"] == 2 and s["analysed"] == 2
    assert counted == ["A-000001", "A-000002"]
    arts = [json.loads(x) for x in (tmp_path / "run" / "artifacts.jsonl").read_text().splitlines()]
    assert not any("identical_to" in a for a in arts)
    assert arts[1]["validation"]["trailing_bytes"] == 1
    tri = {t["artifact_id"]: t for t in (json.loads(x) for x in
                                         (tmp_path / "run" / "triage.jsonl").read_text().splitlines())}
    assert "structural" in tri["A-000002"]["fired_layers"] and tri["A-000002"]["tier"] in ("high", "medium")
    assert "structural" not in tri["A-000001"]["fired_layers"]
