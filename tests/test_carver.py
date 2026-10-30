"""Signature carver and validation gate."""
import gzip
import io

import dpkt

from netsteg.extraction.artifacts import extract_pngs
from netsteg.extraction.carver import carve, validate_png, walk_chunks
from test_http_extract import REQ, capture, frame, png, resp


def test_valid_png_passes_gate():
    v = validate_png(png(8, 8))
    assert v.status == "complete" and v.decodes and v.ihdr_first and v.iend_present
    assert v.chunk_types == ["IHDR", "IDAT", "IEND"] and v.trailing_bytes == 0


def test_trailing_bytes_counted_not_removed():
    data = png(8, 8, extra=b"X" * 77)
    v = validate_png(data)
    assert v.status == "complete" and v.trailing_bytes == 77


def test_crc_damage_is_corrupt():
    data = bytearray(png(8, 8))
    data[45] ^= 0xFF          # inside IDAT data (IDAT header ends at byte 41)
    v = validate_png(bytes(data))
    assert v.status == "corrupt" and v.crc_errors >= 1


def test_cut_off_is_truncated():
    v = validate_png(png(20, 20)[:-30])
    assert v.status == "truncated" and not v.iend_present


def test_not_a_png():
    assert validate_png(b"GIF89a....").status == "corrupt"


def test_carver_finds_back_to_back_pngs_and_skips_noise():
    a, b = png(5, 5), png(9, 4)
    stream = b"junk" * 50 + a + b"\r\n--boundary--\r\n" + b
    found = [(off, data) for off, data, w in carve(stream)]
    assert [d for _, d in found] == [a, b]
    assert found[0][0] == 200


def test_huge_length_field_stops_walk():
    data = bytearray(png(5, 5))
    data[8:12] = b"\xff\xff\xff\xf0"    # IHDR length corrupted
    w = walk_chunks(bytes(data) + b"A" * 1000)
    assert w.status == "corrupt" and w.end == 8


def test_unknown_protocol_carved(tmp_path):
    """A PNG pushed over a raw TCP port no parser knows is still recovered."""
    img = png(16, 16)
    frames = [frame(("10.66.0.20", 50000), ("10.66.0.30", 9999), 1000, flags=dpkt.tcp.TH_SYN),
              frame(("10.66.0.20", 50000), ("10.66.0.30", 9999), 1001, b"HELLO\n" + img + b"BYE\n")]
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, f in enumerate(frames):
        w.writepkt(f, ts=1760000000 + i)
    p = tmp_path / "raw.pcap"
    p.write_bytes(buf.getvalue())
    [r] = extract_pngs(p, tmp_path / "o")
    assert r["discovered_by"] == "carver" and r["protocol"] == "tcp" and r["stream_offset"] == 6
    assert r["status"] == "complete" and r["validation"]["decodes"]


def test_carver_confirms_http_without_duplicating(tmp_path):
    img = png(30, 30)
    recs = extract_pngs(capture(tmp_path, REQ, resp(img)), tmp_path / "o")
    assert len(recs) == 1 and recs[0]["also_found_by"] == ["carver"]


def test_carver_cannot_see_inside_gzip_but_protocol_path_can(tmp_path):
    img = png(40, 40)
    body = gzip.compress(img)
    r = (b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Encoding: gzip\r\n"
         b"Content-Length: %d\r\n\r\n" % len(body) + body)
    p = capture(tmp_path, REQ, r)
    assert extract_pngs(p, tmp_path / "carve", protocols=("carve",)) == []
    [rec] = extract_pngs(p, tmp_path / "full")
    assert rec["discovered_by"] == "http" and rec["status"] == "complete"


def test_protocol_truncation_is_kept_by_gate(tmp_path):
    img = png(80, 60)
    p = capture(tmp_path, REQ, resp(img), mss=100, drop=3)
    [rec] = extract_pngs(p, tmp_path / "o", protocols=("http",))
    assert rec["status"] == "truncated" and rec["transfer_status"] == "truncated"
