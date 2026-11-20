"""Hostile SMB2 offsets and lengths.

SMB2 READ/WRITE slices carry a 64-bit file offset. When slices overlap, the
assembler allocated a buffer as long as the highest offset + length any message
claimed: a slice "at" 2^31 cost 2 GB of memory, one at 2^62 a MemoryError that
stopped extraction. Slices are now placed by interval, so memory follows the
bytes actually carried, not the offsets claimed.

Fields that point outside their own message (a READ response's DataLength, a WRITE
request's DataOffset, a chained NextCommand) and offsets past 2^63 - 1 (no file
can be that long) are recorded as "malformed SMB2 message (possible evasion)" and
the slice is not used. A message cut short by the end of the capture is not
evasion: it still gives what it carries, as before.
"""
import hashlib
import struct

import pytest

from _budget import good_http_session, png, run_in_budget, write_pcap
from test_ftp_smb_extract import FID, create_req, create_resp, nbss, read_req, read_resp, smb2, write_req

FINDING = "malformed SMB2 message (possible evasion)"
CLIENT, SERVER = ("10.9.4.20", 40400), ("10.9.4.10", 445)
IMAGE = png(9, 7)


def extract(tmp_path, client_msgs, server_msgs) -> dict:
    pcap = write_pcap(tmp_path / "smb.pcap", [(CLIENT, SERVER, b"".join(client_msgs), b"".join(server_msgs)),
                                              good_http_session()])
    return run_in_budget(f"""
from pathlib import Path
from netsteg.extraction.artifacts import extract_pngs
records = extract_pngs({str(pcap)!r}, {str(tmp_path / "out")!r})
summary = json.loads((Path({str(tmp_path / "out")!r}) / "summary.json").read_text())
result = {{"records": [{{k: r.get(k) for k in ("protocol", "sha256", "status")}} for r in records],
           "notes": summary["notes"]}}
""")


def smb_notes(res):
    return [n["note"] for n in res["notes"] if n.get("protocol") == "smb"]


def assert_good_png_kept(res):
    assert hashlib.sha256(png(6, 5)).hexdigest() in [r["sha256"] for r in res["records"]]


@pytest.mark.parametrize("far", [1 << 31, 1 << 62])
def test_overlapping_writes_and_a_far_offset(tmp_path, far):
    # The two overlapping halves force the careful assembly path; the 1-byte slice
    # "at" 2 GB or 4 EB used to size its buffer.
    third = len(IMAGE) // 3
    res = extract(tmp_path, [nbss(create_req(4, "drop.png")), nbss(write_req(5, FID, 0, IMAGE[:2 * third])),
                             nbss(write_req(6, FID, third, IMAGE[third:])), nbss(write_req(7, FID, far, b"!"))],
                  [nbss(create_resp(4, FID, 0))])
    assert_good_png_kept(res)
    smb = [r for r in res["records"] if r["protocol"] == "smb"]
    assert smb and smb[0]["sha256"] == hashlib.sha256(IMAGE).hexdigest() and smb[0]["status"] == "truncated"
    assert smb_notes(res) == []            # a far offset is odd, not malformed


def test_offset_past_the_largest_file(tmp_path):
    res = extract(tmp_path, [nbss(create_req(4, "drop.png")), nbss(write_req(5, FID, 0, IMAGE)),
                             nbss(write_req(6, FID, (1 << 64) - 8, b"x" * 16))],
                  [nbss(create_resp(4, FID, 0))])
    assert_good_png_kept(res)
    assert any(n.startswith(FINDING) and "offset" in n for n in smb_notes(res)), res["notes"]


def test_read_response_length_past_its_message(tmp_path):
    lying = smb2(8, 5, struct.pack("<HBBIII", 17, 80, 0, 0x7FFFFFFF, 0, 0) + IMAGE, response=True)
    res = extract(tmp_path, [nbss(create_req(4, "x.png")), nbss(read_req(5, FID, 0, len(IMAGE)))],
                  [nbss(create_resp(4, FID, len(IMAGE))), nbss(lying)])
    assert_good_png_kept(res)
    assert any(n.startswith(FINDING) and "DataLength" in n for n in smb_notes(res)), res["notes"]


def test_write_data_offset_past_its_message(tmp_path):
    body = struct.pack("<HHIQ", 49, 0xFFF0, len(IMAGE), 0) + FID + struct.pack("<IIHHI", 0, 0, 0, 0, 0)
    res = extract(tmp_path, [nbss(create_req(4, "x.png")), nbss(smb2(9, 5, body + IMAGE))],
                  [nbss(create_resp(4, FID, 0))])
    assert_good_png_kept(res)
    assert any(n.startswith(FINDING) and "DataOffset" in n for n in smb_notes(res)), res["notes"]


@pytest.mark.parametrize("next_command", [3, 60, 0xFFFFFFF8])
def test_chained_next_command_out_of_bounds(tmp_path, next_command):
    chained = smb2(8, 5, read_req(5, FID, 0, 10)[64:], next_command=next_command) + read_req(6, FID, 0, 10)
    res = extract(tmp_path, [nbss(create_req(4, "x.png")), nbss(chained)], [nbss(create_resp(4, FID, 0))])
    assert_good_png_kept(res)
    assert any(n.startswith(FINDING) and "NextCommand" in n for n in smb_notes(res)), res["notes"]


def test_message_cut_by_end_of_capture_is_not_evasion(tmp_path):
    # The capture stops inside the READ response: its slice is still used, and no finding.
    whole = nbss(read_resp(5, IMAGE))
    res = extract(tmp_path, [nbss(create_req(4, "x.png")), nbss(read_req(5, FID, 0, len(IMAGE)))],
                  [nbss(create_resp(4, FID, len(IMAGE))), whole[:len(whole) - 40]])
    smb = [r for r in res["records"] if r["protocol"] == "smb"]
    assert smb and smb[0]["status"] == "truncated"
    assert not any(n.startswith(FINDING) for n in smb_notes(res)), res["notes"]
