"""Hostile numbers in FTP commands and replies, and hostile SMTP sessions.

FTP carries lengths and ports as text (REST <offset>, PORT h1,h2,h3,h4,p1,p2,
EPRT |1|host|port|, 227/229 replies). Python's ``str.isdigit`` and the ``\\d`` regex
accept characters ``int()`` then rejects ("²") or digit strings longer than
``int()`` converts (over 4300 digits), so one control-connection line crashed the
whole extraction. Each case must now give the finding
"malformed FTP command (possible evasion)" and leave the rest of the capture intact.

SMTP reads no length from the stream (BDAT is reported as unsupported, the DATA
loop always moves forward); the last test pins that down inside the budget.
"""
import hashlib

import pytest

from _budget import extract_in_budget, good_http_session, png, write_pcap

FINDING = "malformed FTP command (possible evasion)"
FTP_CLIENT, FTP_SERVER = ("10.9.1.20", 40100), ("10.9.1.10", 21)
REPLIES = b"220 ftp ready\r\n331 password\r\n230 ok\r\n200 ok\r\n200 ok\r\n"


def run(tmp_path, client_lines: bytes, server_lines: bytes = REPLIES):
    pcap = write_pcap(tmp_path / "hostile.pcap",
                      [(FTP_CLIENT, FTP_SERVER, client_lines, server_lines), good_http_session()])
    return extract_in_budget(pcap, tmp_path / "out")


def assert_finding_and_good_png_kept(res, expect, protocol="ftp", finding=FINDING):
    good = hashlib.sha256(png(6, 5)).hexdigest()
    assert any(r["sha256"] == good for r in res["records"]), "the ordinary download was lost"
    hostile = [n["note"] for n in res["notes"] if n.get("protocol") == protocol]
    assert any(n.startswith(finding) and expect in n for n in hostile), res["notes"]


@pytest.mark.parametrize("line", [
    "REST ²".encode(),                       # isdigit() True, int() ValueError
    b"REST " + b"9" * 5000,                     # over int()'s 4300-digit limit
    "PORT 10,9,1,20,²,1".encode(),
    b"PORT 10,9,1,20," + b"9" * 5000 + b",1",
    "EPRT |1|10.9.1.20|²|".encode(),
    b"EPRT |1|10.9.1.20|" + b"9" * 5000 + b"|",
])
def test_ftp_command_numbers_that_crash_int(tmp_path, line):
    verb = line.split(b" ")[0].decode()
    res = run(tmp_path, b"USER a\r\nPASS b\r\nTYPE I\r\n" + line + b"\r\n")
    assert_finding_and_good_png_kept(res, verb)


@pytest.mark.parametrize("reply", [
    b"227 Entering Passive Mode (10,9,1,10," + b"9" * 5000 + b",1)",
    b"229 Entering Extended Passive Mode (|||" + b"9" * 5000 + b"|)",
    "227 Entering Passive Mode (10,9,1,10,٩٩٩,1)".encode(),     # Arabic-Indic digits match \\d
])
def test_ftp_passive_reply_numbers_that_crash_or_mislead(tmp_path, reply):
    res = run(tmp_path, b"USER a\r\nPASS b\r\nPASV\r\nRETR x.png\r\n",
              b"220 ftp ready\r\n331 password\r\n230 ok\r\n" + reply + b"\r\n150 go\r\n226 done\r\n")
    assert_finding_and_good_png_kept(res, reply[:3].decode())


def test_ftp_port_out_of_range_is_reported_not_used(tmp_path):
    res = run(tmp_path, b"USER a\r\nPASS b\r\nTYPE I\r\nPORT 10,9,1,20,999,999\r\n")
    assert_finding_and_good_png_kept(res, "PORT")


def test_smtp_hostile_lengths_stay_in_budget(tmp_path):
    client = (b"EHLO x\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\n" + b"..\r\n" * 2000 + b".\r\n"
              + b"MAIL FROM:<a@b>\r\nBDAT -5 LAST\r\nBDAT " + b"9" * 5000 + b"\r\n")
    pcap = write_pcap(tmp_path / "smtp.pcap", [(("10.9.2.20", 40200), ("10.9.2.10", 25), client,
                                               b"220 mail\r\n"), good_http_session()])
    res = extract_in_budget(pcap, tmp_path / "out")
    good = hashlib.sha256(png(6, 5)).hexdigest()
    assert any(r["sha256"] == good for r in res["records"])
    assert any("BDAT" in n["note"] for n in res["notes"]), res["notes"]
