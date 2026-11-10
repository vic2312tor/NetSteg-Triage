"""End-to-end test for the triage pipeline (T-022 / M3): PCAP in, ranked report out.

Self-contained: it builds its own synthetic capture so it runs under a bare
``pytest`` invocation (CI) without importing from other test modules.
"""
import io
import json
import struct
import zlib

import dpkt

from netsteg.pipeline import detect_one, run_triage

CLIENT, SERVER = ("10.66.0.20", 40000), ("10.66.0.10", 80)


def png(w=8, h=8, extra=b""):
    """A minimal valid PNG (optionally with trailing bytes after IEND)."""
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes(range(w * 3)) for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"") + extra)


def _frame(src, dst, seq, data=b"", flags=dpkt.tcp.TH_ACK):
    tcp = dpkt.tcp.TCP(sport=src[1], dport=dst[1], seq=seq, flags=flags, data=data)
    ip = dpkt.ip.IP(src=bytes(map(int, src[0].split("."))), dst=bytes(map(int, dst[0].split("."))),
                    p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6,
                                        type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def _resp(body):
    return (b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n"
            + b"Content-Length: %d\r\n\r\n" % len(body) + body)


def _two_image_pcap(tmp_path):
    """A capture with two HTTP downloads: a clean PNG and one with data after IEND."""
    clean, stego = png(), png(extra=b"SECRET-PAYLOAD-AFTER-IEND" * 8)
    frames = [
        _frame(CLIENT, SERVER, 999, flags=dpkt.tcp.TH_SYN),
        _frame(SERVER, CLIENT, 4999, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK),
        _frame(CLIENT, SERVER, 1000, b"GET /clean.png HTTP/1.1\r\nHost: lab\r\n\r\n"),
        _frame(SERVER, CLIENT, 5000, _resp(clean)),
        _frame(CLIENT, SERVER, 1100, b"GET /stego.png HTTP/1.1\r\nHost: lab\r\n\r\n"),
        _frame(SERVER, CLIENT, 5000 + len(_resp(clean)), _resp(stego)),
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
    for name in ("report.html", "report.csv", "detections.jsonl", "triage.jsonl", "run_summary.json"):
        assert (out / name).exists() and (out / name).stat().st_size > 0

    # The image with bytes after IEND should outrank the clean one and fire structural.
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
    assert isinstance(records, list)
    assert all(isinstance(e, str) for e in errors)


def test_triage_runs_without_a_model(tmp_path):
    pcap = _two_image_pcap(tmp_path)
    summary = run_triage(pcap, tmp_path / "nomodel", model="models/does_not_exist.joblib")
    assert "ml" not in summary["layers_run"]
    assert any("not found" in n for n in summary["notes"])
