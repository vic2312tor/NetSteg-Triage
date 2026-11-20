"""Hostile classic-pcap record headers.

Each record says how many bytes follow it (``incl_len``, 32 bits). dpkt's reader
and intake read exactly that many, so one 16-byte header can ask for 4 GB: on Linux
under the memory ceiling that is a MemoryError, elsewhere it reserves the memory.
A record may not be longer than the capture's snaplen, or 256 KB when snaplen is 0
or larger (libpcap's own limit). Past a lying length nothing can be trusted, so
reading stops there, the packets before it are kept, and the capture carries the
finding "malformed pcap record (possible evasion)".

A capture cut off inside a record header (a sensor killed mid-write) used to crash
reassembly with dpkt's NeedData; it must give a note and keep every whole packet.
"""
import hashlib
import struct

import pytest

from _budget import good_http_session, png, run_in_budget, write_pcap

FINDING = "malformed pcap record (possible evasion)"
SNAPLEN_OFFSET = 16                 # in the 24-byte global header


def capture(tmp_path, tail: bytes = b"", snaplen: int | None = None):
    """An ordinary one-PNG capture (dpkt writes snaplen 1500), then ``tail`` appended."""
    p = tmp_path / "hostile.pcap"
    write_pcap(p, [good_http_session()])
    data = bytearray(p.read_bytes())
    if snaplen is not None:
        data[SNAPLEN_OFFSET:SNAPLEN_OFFSET + 4] = struct.pack("<I", snaplen)
    p.write_bytes(bytes(data) + tail)
    return p


def record(incl: int, body: bytes = b"") -> bytes:
    return struct.pack("<IIII", 1790000100, 0, incl, incl) + body


def extract(tmp_path, pcap) -> dict:
    return run_in_budget(f"""
from pathlib import Path
from netsteg.extraction.artifacts import extract_pngs
records = extract_pngs({str(pcap)!r}, {str(tmp_path / "out")!r})
summary = json.loads((Path({str(tmp_path / "out")!r}) / "summary.json").read_text())
result = {{"sha256": [r["sha256"] for r in records], "capture_notes": summary.get("capture_notes", [])}}
""")


def assert_kept_and_reported(res, *expect):
    assert hashlib.sha256(png(6, 5)).hexdigest() in res["sha256"], "packets before the bad record were lost"
    notes = [n["note"] for n in res["capture_notes"]]
    for text in expect:
        assert any(text in n for n in notes), (text, notes)


def test_four_gigabyte_record_length(tmp_path):
    res = extract(tmp_path, capture(tmp_path, record(0xFFFFFFF0, b"x" * 32)))
    assert_kept_and_reported(res, FINDING, "4294967280", "cap of 1500")


def test_record_longer_than_snaplen(tmp_path):
    res = extract(tmp_path, capture(tmp_path, record(2000, b"y" * 2000)))
    assert_kept_and_reported(res, FINDING, "2000", "cap of 1500")


@pytest.mark.parametrize("snaplen", [0, 0xFFFFFFFF])
def test_snaplen_zero_or_huge_falls_back_to_256_kb(tmp_path, snaplen):
    res = extract(tmp_path, capture(tmp_path, record(262145), snaplen=snaplen))
    assert_kept_and_reported(res, FINDING, "262145", "cap of 262144")


@pytest.mark.parametrize("snaplen", [0, 0xFFFFFFFF])
def test_snaplen_zero_or_huge_still_reads_ordinary_packets(tmp_path, snaplen):
    res = extract(tmp_path, capture(tmp_path, snaplen=snaplen))
    assert_kept_and_reported(res)
    assert res["capture_notes"] == []


def test_capture_cut_off_inside_a_record_header(tmp_path):
    res = extract(tmp_path, capture(tmp_path, b"\x01\x02\x03\x04\x05"))
    assert_kept_and_reported(res, "cut off")
    assert not any(FINDING in n["note"] for n in res["capture_notes"]), "a cut-off capture is not evasion"


def test_intake_inventory_stops_at_the_bad_record(tmp_path):
    pcap = capture(tmp_path, record(0xFFFFFFF0, b"x" * 32))
    res = run_in_budget(f"""
from pathlib import Path
from netsteg.extraction.intake import read_capture_info
info = read_capture_info(Path({str(pcap)!r}))
result = {{"packets": info.packets, "notes": info.notes}}
""")
    assert res["packets"] > 0
    assert any(n.startswith(FINDING) and "4294967280" in n for n in res["notes"]), res["notes"]


def test_finding_reaches_the_analyst_in_the_triage_summary(tmp_path):
    pcap = capture(tmp_path, record(0xFFFFFFF0, b"x" * 32))
    res = run_in_budget(f"""
from netsteg.pipeline import run_triage
s = run_triage({str(pcap)!r}, {str(tmp_path / "triage")!r})
result = {{"notes": s["notes"], "artifacts": s["artifacts"]}}
""")
    assert res["artifacts"] == 1
    assert any(n.startswith("capture: " + FINDING) for n in res["notes"]), res["notes"]
