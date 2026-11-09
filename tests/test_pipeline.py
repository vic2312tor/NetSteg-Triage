"""End-to-end test for the triage pipeline (T-022 / M3): PCAP in, ranked report out."""
import io

import dpkt

from netsteg.pipeline import detect_one, run_triage

# Reuse the synthetic-capture helpers from the HTTP extraction tests.
from tests.test_http_extract import CLIENT, SERVER, frame, png, resp


def _two_image_pcap(tmp_path):
    """A capture with two HTTP downloads: a clean PNG and one with data after IEND."""
    clean = png(w=8, h=8)
    stego = png(w=8, h=8, extra=b"SECRET-PAYLOAD-AFTER-IEND" * 8)   # structural L1 should flag this
    frames = [
        frame(CLIENT, SERVER, 999, flags=dpkt.tcp.TH_SYN),
        frame(SERVER, CLIENT, 4999, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK),
        frame(CLIENT, SERVER, 1000, b"GET /clean.png HTTP/1.1\r\nHost: lab\r\n\r\n"),
        frame(SERVER, CLIENT, 5000, resp(clean)),
        frame(CLIENT, SERVER, 1100, b"GET /stego.png HTTP/1.1\r\nHost: lab\r\n\r\n"),
        frame(SERVER, CLIENT, 5000 + len(resp(clean)), resp(stego)),
    ]
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, f in enumerate(frames):
        w.writepkt(f, ts=1760000000 + i * 0.001)
    p = tmp_path / "two.pcap"
    p.write_bytes(buf.getvalue())
    return p


def test_run_triage_end_to_end(tmp_path):
    pcap = _two_image_pcap(tmp_path)
    out = tmp_path / "run"
    summary = run_triage(pcap, out)

    # Both images carved and triaged; no model, so L3 is skipped but the run still works.
    assert summary["artifacts"] == 2
    assert summary["triaged"] == 2
    assert "ml" not in summary["layers_run"]
    assert any("Layer 3" in n for n in summary["notes"])

    # The analyst-facing outputs exist and are non-empty.
    for name in ("report.html", "report.csv", "triage.jsonl", "run_summary.json"):
        assert (out / name).exists() and (out / name).stat().st_size > 0

    # The image with bytes after IEND should outrank the clean one and fire structural.
    import json
    records = [json.loads(line) for line in (out / "triage.jsonl").read_text().splitlines()]
    top = records[0]
    assert top["rank"] == 1
    assert top["tier"] == "high"
    assert "structural" in top["fired_layers"]
    assert summary["by_tier"]["high"] >= 1


def test_detect_one_isolates_a_bad_image(tmp_path):
    """A path that is not a readable image yields an error note, not a crash."""
    bad = tmp_path / "not_an_image.png"
    bad.write_bytes(b"this is not a png")
    records, errors = detect_one(bad, "A-000001", ml=None)
    # structural still returns a record (it reports the file is not a valid PNG);
    # whatever fails is captured as an error string rather than raising.
    assert isinstance(records, list)
    assert all(isinstance(e, str) for e in errors)


def test_triage_runs_without_a_model(tmp_path):
    pcap = _two_image_pcap(tmp_path)
    summary = run_triage(pcap, tmp_path / "nomodel", model="models/does_not_exist.joblib")
    assert "ml" not in summary["layers_run"]
    assert any("not found" in n for n in summary["notes"])
