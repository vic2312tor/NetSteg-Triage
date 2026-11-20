"""Hostile pcapng block framing, and capture files that are not captures at all.

Every pcapng block starts and ends with its own 32-bit length. dpkt's reader trusts
the leading one: it reads that many bytes (up to 4 GB, and ``read(-4)`` for a length
under 8), and any inconsistency is an uncaught exception that stopped the whole
extraction. A block must now be a multiple of 4 from 12 bytes to 16 MB (Wireshark's
limit), with matching trailing length; a packet may not claim more than its
interface's snaplen (256 KB if 0). Past a bad block reading stops, the packets
before it are kept, and the capture gets "malformed pcapng block (possible evasion)".
A file cut off mid-block, an empty file and a file that is not a capture are notes,
not crashes.
"""
import hashlib
import io
import struct

import dpkt
import pytest

from _budget import good_http_session, png, run_in_budget, write_pcap

FINDING = "malformed pcapng block (possible evasion)"


def good_pcapng(tmp_path, snaplen: int = 1500) -> bytes:
    """The ordinary one-PNG download as pcapng: SHB, IDB, then one EPB per packet."""
    classic = write_pcap(tmp_path / "good.pcap", [good_http_session()])
    buf = io.BytesIO()
    w = dpkt.pcapng.Writer(buf, snaplen=snaplen)
    with open(classic, "rb") as f:
        for ts, pkt in dpkt.pcap.Reader(f):
            w.writepkt(pkt, ts=ts)
    return buf.getvalue()


def epb(caplen: int, data: bytes, blen: int | None = None) -> bytes:
    body = struct.pack("<IIIII", 0, 0, 0, caplen, caplen) + data
    body += b"\0" * (-len(body) % 4)
    n = 12 + len(body) if blen is None else blen
    return struct.pack("<II", 6, n) + body + struct.pack("<I", n)


def extract(tmp_path, data: bytes, name="hostile.pcapng") -> dict:
    p = tmp_path / name
    p.write_bytes(data)
    return run_in_budget(f"""
from pathlib import Path
from netsteg.extraction.artifacts import extract_pngs
records = extract_pngs({str(p)!r}, {str(tmp_path / "out")!r})
summary = json.loads((Path({str(tmp_path / "out")!r}) / "summary.json").read_text())
result = {{"sha256": [r["sha256"] for r in records], "capture_notes": summary.get("capture_notes", [])}}
""")


def assert_kept_and_reported(res, *expect, evasion=True):
    assert hashlib.sha256(png(6, 5)).hexdigest() in res["sha256"], "packets before the bad block were lost"
    notes = [n["note"] for n in res["capture_notes"]]
    assert any(n.startswith(FINDING) for n in notes) == evasion, notes
    for text in expect:
        assert any(text in n for n in notes), (text, notes)


@pytest.mark.parametrize("tail, expect", [
    (struct.pack("<II", 6, 0xFFFFFFF0) + b"x" * 32, "4294967280"),     # read 4 GB
    (struct.pack("<II", 6, 4) + b"x" * 64, "length 4"),                 # read(-4): the rest of the file
    (struct.pack("<II", 6, 37) + b"x" * 40, "length 37"),               # not a multiple of 4
    (epb(4, b"abcd")[:-4] + struct.pack("<I", 999), "trailing length 999"),
    (epb(0xFFFF0000, b"abcd"), "4294901760"),                           # packet longer than the snaplen
    (epb(2000, b"y" * 2000), "cap of 1500"),
])
def test_hostile_block_after_good_packets(tmp_path, tail, expect):
    assert_kept_and_reported(extract(tmp_path, good_pcapng(tmp_path) + tail), expect)


def test_snaplen_zero_interface_caps_packets_at_256_kb(tmp_path):
    data = good_pcapng(tmp_path, snaplen=0) + epb(262145, b"z" * 262145)
    assert_kept_and_reported(extract(tmp_path, data), "cap of 262144")


def test_capture_cut_off_mid_block_is_a_note_not_evasion(tmp_path):
    res = extract(tmp_path, good_pcapng(tmp_path) + epb(4, b"abcd")[:20])
    assert_kept_and_reported(res, "cut off", evasion=False)


@pytest.mark.parametrize("data, expect", [
    (struct.pack("<II", 0x0A0D0D0A, 0xFFFFFFF0) + struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1), "4294967280"),
    (struct.pack("<II", 0x0A0D0D0A, 28) + struct.pack("<IHHq", 0x11111111, 1, 0, -1) + struct.pack("<I", 28),
     "byte-order"),
])
def test_hostile_section_header(tmp_path, data, expect):
    res = extract(tmp_path, data)
    notes = [n["note"] for n in res["capture_notes"]]
    assert res["sha256"] == [] and any(n.startswith(FINDING) and expect in n for n in notes), notes


def test_packet_before_any_interface_is_reported(tmp_path):
    shb = good_pcapng(tmp_path)[:28]
    res = extract(tmp_path, shb + epb(4, b"abcd"))
    assert any(n["note"].startswith(FINDING) and "interface" in n["note"] for n in res["capture_notes"])


@pytest.mark.parametrize("data", [b"", b"hello world, not a capture", b"\xd4\xc3\xb2\xa1\x02\x00"])
def test_file_that_is_not_a_capture_is_a_note_not_a_crash(tmp_path, data):
    res = extract(tmp_path, data, name="notacapture.pcap")
    assert res["sha256"] == []
    assert any("not a readable pcap or pcapng" in n["note"] for n in res["capture_notes"]), res["capture_notes"]
