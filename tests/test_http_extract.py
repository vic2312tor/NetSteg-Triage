"""Edge cases for TCP reassembly and HTTP extraction, using synthetic captures."""
import gzip
import hashlib
import io
import struct
import zlib

import dpkt

from netsteg.extraction.artifacts import extract_http_pngs, png_size
from netsteg.extraction.http import extract_http
from netsteg.extraction.tcp import reassemble

CLIENT, SERVER = ("10.66.0.20", 40000), ("10.66.0.10", 80)


def png(w=4, h=3, extra=b""):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes(range(w * 3)) for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"") + extra)


def frame(src, dst, seq, data=b"", flags=dpkt.tcp.TH_ACK):
    tcp = dpkt.tcp.TCP(sport=src[1], dport=dst[1], seq=seq, flags=flags, data=data)
    ip = dpkt.ip.IP(src=bytes(map(int, src[0].split("."))), dst=bytes(map(int, dst[0].split("."))),
                    p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def capture(tmp_path, request, response, mss=500, shuffle=None, drop=None, extra=(), syn=True, name="t.pcap"):
    """Write a pcap of one HTTP exchange, server bytes cut into mss-sized segments."""
    cisn, sisn = 1000, 5000
    frames = []
    if syn:
        frames += [frame(CLIENT, SERVER, cisn - 1, flags=dpkt.tcp.TH_SYN),
                   frame(SERVER, CLIENT, sisn - 1, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)]
    frames.append(frame(CLIENT, SERVER, cisn, request))
    segs = [(sisn + i, response[i:i + mss]) for i in range(0, len(response), mss)]
    if drop is not None:
        segs.pop(drop)
    if shuffle:
        segs = shuffle(segs)
    segs += list(extra)
    frames += [frame(SERVER, CLIENT, s, d) for s, d in segs]
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, f in enumerate(frames):
        w.writepkt(f, ts=1760000000 + i * 0.001)
    p = tmp_path / name
    p.write_bytes(buf.getvalue())
    return p


REQ = b"GET /images/a.png HTTP/1.1\r\nHost: lab\r\n\r\n"


def resp(body, headers=b"Content-Type: image/png\r\n"):
    return b"HTTP/1.1 200 OK\r\n" + headers + b"Content-Length: %d\r\n\r\n" % len(body) + body


def chunked(body, size=700, gz=False):
    data = gzip.compress(body) if gz else body
    out = b"".join(b"%x\r\n" % len(data[i:i + size]) + data[i:i + size] + b"\r\n" for i in range(0, len(data), size))
    hdr = b"Content-Type: image/png\r\nTransfer-Encoding: chunked\r\n" + (b"Content-Encoding: gzip\r\n" if gz else b"")
    return b"HTTP/1.1 200 OK\r\n" + hdr + b"\r\n" + out + b"0\r\n\r\n"


def only(tmp_path, pcap):
    objs = [o for s in reassemble(pcap) for o in extract_http(s)]
    assert len(objs) == 1
    return objs[0]


def test_content_length_exact(tmp_path):
    body = png(40, 30)
    o = only(tmp_path, capture(tmp_path, REQ, resp(body)))
    assert o.body == body and o.status == "complete" and o.uri == "/images/a.png" and o.host == "lab"


def test_chunked_and_gzip(tmp_path):
    body = png(60, 40)
    o = only(tmp_path, capture(tmp_path, REQ, chunked(body, gz=True)))
    assert o.body == body and o.status == "complete" and o.content_encoding == "gzip"


def test_out_of_order_segments(tmp_path):
    body = png(60, 40)
    o = only(tmp_path, capture(tmp_path, REQ, resp(body), mss=200, shuffle=lambda s: s[::-1]))
    assert o.body == body and o.status == "complete"


def test_retransmission_is_ignored(tmp_path):
    body = png(60, 40)
    r = resp(body)
    s = reassemble(capture(tmp_path, REQ, r, mss=300, extra=[(5000 + 300, r[300:600])]))[0]
    assert s.s2c.duplicates == 1 and s.s2c.conflicts == 0
    assert extract_http(s)[0].body == body


def test_conflicting_overlap_is_reported_first_kept(tmp_path):
    body = png(60, 40)
    r = resp(body)
    forged = bytes(b ^ 0xFF for b in r[300:600])
    s = reassemble(capture(tmp_path, REQ, r, mss=300, extra=[(5000 + 300, forged)]))[0]
    assert s.s2c.conflicts == 1
    assert extract_http(s)[0].body == body        # first-seen bytes kept


def test_missing_segment_gives_truncated(tmp_path):
    body = png(80, 60)
    r = resp(body)
    s = reassemble(capture(tmp_path, REQ, r, mss=100, drop=3))[0]
    assert s.s2c.gaps and not s.s2c.complete
    o = extract_http(s)[0]
    assert o.status == "truncated" and body.startswith(o.body)


def test_two_responses_on_one_connection(tmp_path):
    a, b = png(10, 10), png(20, 5)
    req = REQ + b"GET /images/b.png HTTP/1.1\r\nHost: lab\r\n\r\n"
    objs = extract_http(reassemble(capture(tmp_path, req, resp(a) + chunked(b, size=50)))[0])
    assert [o.body for o in objs] == [a, b]
    assert [o.uri for o in objs] == ["/images/a.png", "/images/b.png"]


def test_no_handshake_captured(tmp_path):
    body = png(30, 30)
    o = only(tmp_path, capture(tmp_path, REQ, resp(body), syn=False))
    assert o.body == body


def test_bytes_after_iend_preserved_and_mislabelled_png_found(tmp_path):
    body = png(20, 20, extra=b"HIDDEN-PAYLOAD" * 10)
    p = capture(tmp_path, REQ, resp(body, headers=b"Content-Type: application/octet-stream\r\n"))
    recs = extract_http_pngs(p, tmp_path / "out")
    assert len(recs) == 1
    r = recs[0]
    assert r["sha256"] == hashlib.sha256(body).hexdigest()
    assert (r["width"], r["height"]) == (20, 20) and r["status"] == "complete"
    assert r["src"] == "10.66.0.10:80" and r["dst"] == "10.66.0.20:40000"
    assert (tmp_path / "out" / "artifacts" / "A-000001.png").read_bytes() == body


def test_non_png_bodies_ignored(tmp_path):
    p = capture(tmp_path, REQ, resp(b"<html>hi</html>", headers=b"Content-Type: text/html\r\n"))
    assert extract_http_pngs(p, tmp_path / "o") == []


def test_png_size():
    assert png_size(png(7, 9)) == (7, 9)
