"""Decompression bombs in HTTP content coding.

About 1 MB of gzip or deflate expands to 1 GiB of zeros. ``gzip.decompress`` and
``zlib.decompress`` have no output limit, so extraction tried to hold the whole
expansion (twice, while joining): over the memory ceiling on Linux, gigabytes
anywhere else. A body may now expand to at most 100 times its compressed size
(1 MB minimum, 64 MB maximum); past that, decompression stops at the cap, the part
already decoded is kept (marked corrupt, "decompression stopped at N MB"), and the
stream carries the finding "decompression bomb (possible evasion)".

The bombs are built in the test, about 1 MB each, and never committed.
"""
import gzip
import hashlib
import json
import zlib

import pytest

from _budget import extract_in_budget, good_http_session, png, write_pcap

FINDING = "decompression bomb (possible evasion)"
CLIENT, SERVER = ("10.9.3.20", 40300), ("10.9.3.10", 80)
GIB = 1 << 30


def bomb(wbits: int, size: int = GIB) -> bytes:
    """``size`` zero bytes compressed (gzip: wbits 31, zlib: 15, raw deflate: -15), streamed."""
    co = zlib.compressobj(9, zlib.DEFLATED, wbits)
    block = bytes(1 << 20)
    return b"".join(co.compress(block) for _ in range(size >> 20)) + co.flush()


@pytest.fixture(scope="module")
def gzip_bomb():
    return bomb(31)


def response(body: bytes, coding: str) -> bytes:
    return (b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Encoding: " + coding.encode()
            + b"\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


def run(tmp_path, c2s, s2c):
    pcap = write_pcap(tmp_path / "bomb.pcap", [(CLIENT, SERVER, c2s, s2c), good_http_session()])
    return extract_in_budget(pcap, tmp_path / "out")


def assert_bomb_reported(res, coding):
    good = hashlib.sha256(png(6, 5)).hexdigest()
    assert any(r["sha256"] == good and r["discovered_by"] == "http" for r in res["records"]), \
        "the ordinary download after the bomb was lost"
    notes = [n["note"] for n in res["notes"] if n.get("protocol") == "http"]
    assert any(n.startswith(FINDING) and coding in n for n in notes), res["notes"]


GET = b"GET /b.png HTTP/1.1\r\nHost: lab\r\n\r\n"


def test_gzip_bomb_in_response(tmp_path, gzip_bomb):
    assert_bomb_reported(run(tmp_path, GET, response(gzip_bomb, "gzip")), "gzip")


def test_zlib_deflate_bomb_in_response(tmp_path):
    assert_bomb_reported(run(tmp_path, GET, response(bomb(15), "deflate")), "deflate")


def test_raw_deflate_bomb_in_response(tmp_path):
    # Not zlib-wrapped, so the first zlib.decompress fails and the raw-deflate retry expands it.
    assert_bomb_reported(run(tmp_path, GET, response(bomb(-15), "deflate")), "deflate")


def test_bomb_hidden_in_second_gzip_member(tmp_path, gzip_bomb):
    # gzip.decompress reads every member; a check that stops after the first would miss this.
    body = gzip.compress(b"innocent") + gzip_bomb
    assert_bomb_reported(run(tmp_path, GET, response(body, "gzip")), "gzip")


def test_bomb_followed_by_garbage_takes_the_partial_decode_path(tmp_path, gzip_bomb):
    # The trailing garbage makes gzip.decompress fail after expanding everything; the
    # "keep what decodes before the damage" fallback then expanded it all again.
    assert_bomb_reported(run(tmp_path, GET, response(gzip_bomb + b"\x00garbage", "gzip")), "gzip")


def test_gzip_bomb_in_chunked_upload(tmp_path, gzip_bomb):
    chunks = b"".join(b"%x\r\n" % len(gzip_bomb[i:i + 65536]) + gzip_bomb[i:i + 65536] + b"\r\n"
                      for i in range(0, len(gzip_bomb), 65536))
    c2s = (b"POST /up HTTP/1.1\r\nHost: lab\r\nContent-Type: image/png\r\nContent-Encoding: gzip\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n" + chunks + b"0\r\n\r\n")
    assert_bomb_reported(run(tmp_path, c2s, b""), "gzip")


def test_ordinary_compressible_text_is_not_a_bomb(tmp_path):
    # A large, repetitive JSON reply (about 30x smaller compressed) decodes normally, with no finding.
    text = json.dumps([{"id": i, "status": "ok", "tags": ["a", "b"]} for i in range(60000)]).encode()
    res = run(tmp_path, GET, response(gzip.compress(text), "gzip"))
    assert not any(FINDING in n["note"] for n in res["notes"]), res["notes"]


# --- Inflate up to the cap and keep what came out (prompt 6, bug A) ---------------------
#
# Before: a body over the limit was kept *compressed*, so an image placed at the start of a
# bomb (PNG, then a gigabyte of zeros) was never seen by anything; stacked codings
# ("gzip, gzip") and a gzip transfer coding were not decoded at all. Now every coding is
# reversed in order, each layer inflated up to the same cap, and a body that reaches the cap
# keeps what decoded so far with the note "decompression stopped at N MB".

HIDDEN = png(9, 7)
STOPPED = "decompression stopped at"


def stream_gzip(prefix: bytes, zeros: int = GIB, wbits: int = 31) -> bytes:
    co = zlib.compressobj(9, zlib.DEFLATED, wbits)
    block = bytes(1 << 20)
    return co.compress(prefix) + b"".join(co.compress(block) for _ in range(zeros >> 20)) + co.flush()


@pytest.fixture(scope="module")
def png_then_bomb():
    return stream_gzip(HIDDEN)


def http_records(res):
    return [r for r in res["records"] if r["discovered_by"] == "http"]


def assert_stopped_and_hidden_found(res, tmp_path):
    # The artifact is the decoded part: the PNG followed by zeros up to the cap (data after
    # IEND, which the structural layer flags), saved as received and marked corrupt.
    assert_bomb_reported(res, "gzip")
    stopped = [r for r in http_records(res) if STOPPED in (r["note"] or "")]
    assert stopped and all(r["status"] == "corrupt" for r in stopped), res["records"]
    heads = [p.read_bytes()[:len(HIDDEN)] for p in (tmp_path / "out" / "artifacts").glob("A-*.png")]
    assert HIDDEN in heads, "the PNG at the start of the bomb was not recovered"


def test_image_before_a_gzip_bomb_is_recovered(tmp_path, png_then_bomb):
    assert_stopped_and_hidden_found(run(tmp_path, GET, response(png_then_bomb, "gzip")), tmp_path)


def test_image_before_a_bomb_in_chunked_gzip_response(tmp_path, png_then_bomb):
    body = png_then_bomb
    chunks = b"".join(b"%x\r\n" % len(body[i:i + 65536]) + body[i:i + 65536] + b"\r\n"
                      for i in range(0, len(body), 65536))
    s2c = (b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Encoding: gzip\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n" + chunks + b"0\r\n\r\n")
    assert_stopped_and_hidden_found(run(tmp_path, GET, s2c), tmp_path)


def test_stacked_gzip_codings_are_all_reversed(tmp_path):
    # "gzip, gzip": applied in that order, so removed in reverse. Was "unsupported content coding".
    res = run(tmp_path, GET, response(gzip.compress(gzip.compress(HIDDEN)), "gzip, gzip"))
    assert hashlib.sha256(HIDDEN).hexdigest() in {r["sha256"] for r in http_records(res)}, res["records"]


def test_gzip_transfer_coding_is_reversed(tmp_path):
    # Transfer-Encoding: gzip, chunked is legal HTTP/1.1; the gzip layer was left on.
    body = gzip.compress(HIDDEN)
    s2c = (b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
           + b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n")
    res = run(tmp_path, GET, s2c)
    assert hashlib.sha256(HIDDEN).hexdigest() in {r["sha256"] for r in http_records(res)}, res["records"]


def test_bomb_inside_stacked_gzip_stops_at_the_cap(tmp_path, png_then_bomb):
    # The outer layer is small and honest-looking; the inner one is the bomb. Each layer is capped.
    res = run(tmp_path, GET, response(gzip.compress(png_then_bomb), "gzip, gzip"))
    assert_stopped_and_hidden_found(res, tmp_path)


def test_too_many_stacked_codings_are_refused(tmp_path):
    body = HIDDEN
    for _ in range(6):
        body = gzip.compress(body)
    res = run(tmp_path, GET, response(body, ", ".join(["gzip"] * 6)))
    assert any("too many content codings" in (r["note"] or "") for r in http_records(res)), res["records"]
