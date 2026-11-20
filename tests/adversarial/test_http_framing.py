"""Hostile HTTP/1.x framing: lengths and chunk sizes written by an adversary.

Each test builds the smallest capture that shows one problem, puts an ordinary
PNG download after it, and runs the whole extraction inside the budget (10 s, and
a memory ceiling on Linux). The bar: extraction finishes, the ordinary PNG is still
recovered, and the hostile stream carries the finding
"malformed HTTP framing (possible evasion)".
"""
import hashlib

import pytest

from _budget import extract_in_budget, good_http_session, png, run_in_budget, write_pcap

FINDING = "malformed HTTP framing (possible evasion)"
CLIENT, SERVER = ("10.9.0.20", 40000), ("10.9.0.10", 80)
OK_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def self_loop(template: bytes) -> bytes:
    """``template % k`` whose length is k: a negative length of -k jumps back to its own start."""
    for k in range(1, 1000):
        block = template % k
        if len(block) == k:
            return block
    raise ValueError("no fixed point")


def run(tmp_path, c2s, s2c):
    pcap = write_pcap(tmp_path / "hostile.pcap", [(CLIENT, SERVER, c2s, s2c), good_http_session()])
    return extract_in_budget(pcap, tmp_path / "out")


def assert_finding_and_good_png_kept(res, *expect):
    good = hashlib.sha256(png(6, 5)).hexdigest()
    assert any(r["sha256"] == good and r["discovered_by"] == "http" for r in res["records"]), \
        "the ordinary download after the hostile stream was lost"
    hostile = [n["note"] for n in res["notes"] if n.get("protocol") == "http"]
    assert hostile and all(n.startswith(FINDING) for n in hostile), res["notes"]
    for text in expect:
        assert any(text in n for n in hostile), (text, hostile)


# --- negative lengths: each one sends the parser back to where it started (a hang) ---

def test_negative_content_length_in_response_hangs_parser(tmp_path):
    s2c = self_loop(b"HTTP/1.1 200 OK\r\nContent-Length: -%d\r\n\r\n")
    assert_finding_and_good_png_kept(run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c), "Content-Length")


def test_negative_content_length_in_request_hangs_request_pairing(tmp_path):
    c2s = self_loop(b"GET / HTTP/1.1\r\nContent-Length: -%d\r\n\r\n")
    assert_finding_and_good_png_kept(run(tmp_path, c2s, OK_RESPONSE), "Content-Length")


def test_negative_content_length_in_upload_hangs_upload_parser(tmp_path):
    c2s = self_loop(b"POST /u HTTP/1.1\r\nContent-Length: -%d\r\n\r\n")
    assert_finding_and_good_png_kept(run(tmp_path, c2s, b""), "Content-Length")


def test_negative_chunk_size_in_response_hangs_dechunker(tmp_path):
    # "-6\r\n" is 4 bytes: skipping -6 + 2 bytes of data lands back on the same line.
    s2c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-6\r\n"
    assert_finding_and_good_png_kept(run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c), "chunk size")


def test_negative_chunk_size_in_upload_hangs_dechunker(tmp_path):
    c2s = b"POST /u HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n-6\r\n"
    assert_finding_and_good_png_kept(run(tmp_path, c2s, b""), "chunk size")


# --- lengths Python's int() rejects or accepts but HTTP does not ---

@pytest.mark.parametrize("value", [b"abc", b"9" * 5000, b"\xb2", b"+16", b"1_6", b" 16 16", b"-0"])
def test_content_length_that_is_not_plain_digits(tmp_path, value):
    # abc / superscript two: ValueError crashed extraction; 5000 digits: over int()'s digit limit;
    # +16, 1_6: int() accepts them, HTTP (1*DIGIT) does not, and proxies disagree on them.
    s2c = b"HTTP/1.1 200 OK\r\nContent-Length: " + value + b"\r\n\r\n" + b"x" * 16
    assert_finding_and_good_png_kept(run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c), "Content-Length")


@pytest.mark.parametrize("size", [b"0x10", b"1_0", b"+10", b"0" * 17 + b"1", b"4000001", b"zz"])
def test_chunk_size_that_is_not_plain_hex_or_too_large(tmp_path, size):
    # 4000001 hex = 64 MB + 1, over the cap.
    s2c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + size + b"\r\n" + b"y" * 16 + b"\r\n0\r\n\r\n"
    assert_finding_and_good_png_kept(run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c), "chunk size")


def test_content_length_over_64_mb_cap(tmp_path):
    s2c = b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n" + b"z" * 32
    assert_finding_and_good_png_kept(run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c), "64 MB")


# --- framing that two parsers read differently (request smuggling, evasion) ---

def test_conflicting_content_lengths_stop_parsing_the_stream(tmp_path):
    s2c = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 40\r\n\r\n" + b"w" * 40
    assert_finding_and_good_png_kept(run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c), "conflicting")


def test_duplicate_identical_content_length_is_reported_but_body_kept(tmp_path):
    body = png(5, 5)
    s2c = (b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\nContent-Length: %d\r\n\r\n"
           % (len(body), len(body)) + body)
    res = run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c)
    assert_finding_and_good_png_kept(res, "duplicate")
    assert any(r["sha256"] == hashlib.sha256(body).hexdigest() and r["discovered_by"] == "http"
               for r in res["records"])


def test_content_length_and_chunked_together_is_reported_chunked_wins(tmp_path):
    body = png(5, 4)
    s2c = (b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"
           + b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n")
    res = run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c)
    assert_finding_and_good_png_kept(res, "Transfer-Encoding")
    assert any(r["sha256"] == hashlib.sha256(body).hexdigest() and r["discovered_by"] == "http"
               for r in res["records"])


def test_chunk_data_not_followed_by_crlf(tmp_path):
    # Size says 4, but 8 bytes follow before the CRLF: the declared size lies about the data.
    s2c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nAAAAAAAA\r\n0\r\n\r\n"
    assert_finding_and_good_png_kept(run(tmp_path, b"GET / HTTP/1.1\r\n\r\n", s2c), "CRLF")


def test_finding_reaches_the_analyst_in_the_triage_summary(tmp_path):
    s2c = self_loop(b"HTTP/1.1 200 OK\r\nContent-Length: -%d\r\n\r\n")
    pcap = write_pcap(tmp_path / "hostile.pcap", [(CLIENT, SERVER, b"GET / HTTP/1.1\r\n\r\n", s2c),
                                                  good_http_session()])
    res = run_in_budget(f"""
from netsteg.pipeline import run_triage
s = run_triage({str(pcap)!r}, {str(tmp_path / "triage")!r})
result = {{"notes": s["notes"], "artifacts": s["artifacts"]}}
""")
    assert res["artifacts"] == 1
    assert any(n.startswith("stream 0: " + FINDING) for n in res["notes"]), res["notes"]
