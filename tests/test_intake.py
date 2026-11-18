import hashlib
import json
import os
import stat
import struct
from pathlib import Path

import pytest

from netsteg.cli import main
from netsteg.extraction.intake import IntakeError, intake, read_capture_info, verify


def make_pcap(path, packets=((1760000000, 0), (1760000005, 250000)), cut_tail=False):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)  # little-endian, usec, Ethernet
    for sec, usec in packets:
        frame = b"\x00" * 60
        data += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    if cut_tail:
        data = data[:-10]
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def test_intake_happy_path_with_sidecar(tmp_path):
    src = tmp_path / "capture.pcap"
    digest = make_pcap(src)
    (tmp_path / "capture.pcap.sha256").write_text(f"{digest}  capture.pcap\n")
    rec = intake(src, store=tmp_path / "evidence", case="t", examiner="tester")

    assert rec["sha256"] == digest and rec["hash_verified"]
    assert rec["reference_source"] == "capture.pcap.sha256"
    copy = rec["working_copy"]
    assert hashlib.sha256(Path(copy).read_bytes()).hexdigest() == digest
    assert not os.stat(copy).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)  # read-only
    cap = rec["capture"]
    assert cap["format"] == "pcap" and cap["link_type"] == "ETHERNET" and cap["packets"] == 2
    assert cap["first_packet_utc"].startswith("2025-10-09T08:53:20")
    log = (tmp_path / "evidence" / "custody_log.jsonl").read_text().splitlines()
    assert json.loads(log[0])["event"] == "intake"


def test_intake_refuses_hash_mismatch(tmp_path):
    src = tmp_path / "capture.pcap"
    make_pcap(src)
    with pytest.raises(IntakeError, match="HASH MISMATCH"):
        intake(src, store=tmp_path / "ev", expected_sha256="0" * 64)
    assert not (tmp_path / "ev" / "lab").exists() or not any((tmp_path / "ev" / "lab").iterdir())


def test_intake_refuses_duplicate(tmp_path):
    src = tmp_path / "capture.pcap"
    make_pcap(src)
    intake(src, store=tmp_path / "ev")
    with pytest.raises(IntakeError, match="already in custody"):
        intake(src, store=tmp_path / "ev")


def test_truncated_capture_is_flagged(tmp_path):
    src = tmp_path / "cut.pcap"
    make_pcap(src, cut_tail=True)
    info = read_capture_info(src)
    assert info.truncated_tail and info.packets == 1


def test_non_pcap_rejected(tmp_path):
    src = tmp_path / "notes.txt"
    src.write_text("not a capture at all, just some text")
    with pytest.raises(IntakeError, match="not a pcap"):
        read_capture_info(src)


def test_verify_detects_tampering(tmp_path):
    src = tmp_path / "capture.pcap"
    make_pcap(src)
    rec = intake(src, store=tmp_path / "ev", case="t")
    record_path = tmp_path / "ev" / "t" / rec["sha256"][:16] / "intake.json"
    assert verify(record_path)["intact"]
    copy = rec["working_copy"]
    os.chmod(copy, 0o644)
    with open(copy, "ab") as f:
        f.write(b"x")
    assert not verify(record_path)["intact"]


def test_cli_intake_and_verify(tmp_path, capsys):
    src = tmp_path / "capture.pcap"
    make_pcap(src)
    assert main(["intake", str(src), "--store", str(tmp_path / "ev"), "--case", "cli"]) == 0
    assert "Taken into custody" in capsys.readouterr().out
    record = next((tmp_path / "ev" / "cli").glob("*/intake.json"))
    assert main(["verify", str(record)]) == 0
    assert main(["intake", str(src), "--store", str(tmp_path / "ev2"), "--expected-sha256", "f" * 64]) == 2
