"""Layer 1 on malformed and borderline PNGs: every flag the validator can raise, and what it must not raise."""
import json
import struct
import zlib

import pytest

from netsteg.detection import structural as st

SIG = st.PNG_SIGNATURE


def chunk(ctype: bytes, body: bytes = b"", crc: int | None = None) -> bytes:
    c = zlib.crc32(ctype + body) & 0xFFFFFFFF if crc is None else crc
    return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", c)


IHDR = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
IDAT = chunk(b"IDAT", zlib.compress(b"\x00\x00"))
IEND = chunk(b"IEND")
GOOD = SIG + IHDR + IDAT + IEND


def flags_of(tmp_path, data: bytes) -> list[str]:
    p = tmp_path / "x.png"
    p.write_bytes(data)
    r = st.validate_png(str(p), "A-1")
    assert r["layer"] == "structural" and r["artifact_id"] == "A-1" and r["payload_estimate"] is None
    assert r["score"] == (1.0 if r["flags"] else 0.0)
    return r["flags"]


def test_minimal_valid_png_is_clean(tmp_path):
    assert flags_of(tmp_path, GOOD) == []


@pytest.mark.parametrize("data, flag", [
    (b"GIF89a" + GOOD[8:], st.FLAG_BAD_SIGNATURE),
    (GOOD + b"PK\x03\x04secret", st.FLAG_DATA_AFTER_IEND),
    (SIG + IHDR + chunk(b"stEg", b"x" * 40) + IDAT + IEND, st.FLAG_PRIVATE_CHUNK),
    (SIG + IHDR + chunk(b"QQQQ", b"x") + IDAT + IEND, st.FLAG_UNKNOWN_CHUNK),
    (SIG + IHDR + chunk(b"tEXt", b"Comment\x00" + b"A" * 3000) + IDAT + IEND, st.FLAG_LARGE_TEXT_CHUNK),
    (SIG + IHDR + chunk(b"IDAT", zlib.compress(b"\x00\x00"), crc=0) + IEND, st.FLAG_CRC_ERROR),
    (SIG + IHDR + IDAT, st.FLAG_MALFORMED),                                   # no IEND
    (SIG + IHDR + IEND, st.FLAG_MALFORMED),                                   # no IDAT
    (SIG + IDAT + IHDR + IEND, st.FLAG_MALFORMED),                            # IHDR not first
    (SIG + IHDR + IDAT[:-6], st.FLAG_MALFORMED),                              # chunk runs past the end
    (SIG + IHDR + IDAT + b"\x00\x00", st.FLAG_MALFORMED),                     # truncated chunk header
    (SIG + IHDR + chunk(b"iDOT", b"x" * 500) + IDAT + IEND, st.FLAG_PRIVATE_CHUNK),   # vendor name, too big
], ids=["signature", "after-iend", "private", "unknown", "large-text", "crc", "no-iend", "no-idat",
        "ihdr-order", "short-chunk", "short-header", "oversized-vendor"])
def test_each_anomaly_raises_its_flag(tmp_path, data, flag):
    assert flag in flags_of(tmp_path, data)


@pytest.mark.parametrize("ctype, size", [(b"iDOT", 28), (b"vpAg", 9), (b"tEXt", 200), (b"pHYs", 9), (b"cICP", 4)])
def test_ordinary_metadata_is_not_flagged(tmp_path, ctype, size):
    assert flags_of(tmp_path, SIG + IHDR + chunk(ctype, b"\x01" * size) + IDAT + IEND) == []


def test_unreadable_path_is_malformed_not_a_crash(tmp_path):
    r = st.validate_png(str(tmp_path / "missing.png"))
    assert r["flags"] == [st.FLAG_MALFORMED] and r["artifact_id"] == "missing"


def test_command_line_exit_codes_and_json(tmp_path, capsys):
    (tmp_path / "ok.png").write_bytes(GOOD)
    assert st.main([str(tmp_path / "ok.png")]) == 0
    assert "[clean] ok" in capsys.readouterr().out
    (tmp_path / "bad.png").write_bytes(GOOD + b"tail")
    assert st.main([str(tmp_path), "--json"]) == 1                          # folder: one flagged
    assert [r["artifact_id"] for r in json.loads(capsys.readouterr().out)] == ["bad", "ok"]
    assert st.main([]) == 2
    assert st.main([str(tmp_path / "gone.png")]) == 1                       # reported as malformed, not raised
