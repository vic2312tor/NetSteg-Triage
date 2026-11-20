"""Data hidden inside IDAT: after the zlib stream, or as extra decompressed rows.

PNG viewers stop at the end of the zlib stream and draw exactly height rows, so
bytes glued after the stream inside the last IDAT, an extra IDAT chunk after it,
or rows beyond the image's height were invisible to every layer. The structural
layer now decompresses the image data (streamed, never more than the image needs
plus one byte) and checks it is exactly height x (row bytes + 1) for the bit depth
and colour type, summed over the seven Adam7 passes when interlaced, and that
nothing follows the end of the stream. Either kind of extra is reported as "data
after the end of the compressed image".

Every hostile file is checked in a budgeted child process (tests/adversarial/_budget.py).
"""
import io
import struct
import zipfile
import zlib

import pytest
from PIL import Image

from _budget import run_in_budget

FINDING = "data after the end of the compressed image"
ADAM7 = [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)]


def chunk(t: bytes, d: bytes) -> bytes:
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)


def build(w, h, raw: bytes, idat_tail: bytes = b"", extra_idat: bytes | None = None, interlace=0,
          colour=2, depth=8) -> bytes:
    stream = zlib.compress(raw) + idat_tail
    out = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, depth, colour, 0, 0, interlace))
           + chunk(b"IDAT", stream[:len(stream) // 2]) + chunk(b"IDAT", stream[len(stream) // 2:]))
    if extra_idat is not None:
        out += chunk(b"IDAT", extra_idat)
    return out + chunk(b"IEND", b"")


def rows(w, h, bpp=3) -> bytes:
    return b"".join(b"\x00" + bytes((x * 7 + y) & 0xFF for x in range(w * bpp)) for y in range(h))


def adam7_raw(w, h, bpp=3) -> bytes:
    out = b""
    for x0, y0, dx, dy in ADAM7:
        pw, ph = max(0, (w - x0 + dx - 1) // dx), max(0, (h - y0 + dy - 1) // dy)
        if pw and ph:
            out += rows(pw, ph, bpp)
    return out


def zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("plans.txt", "the hidden payload " * 20)
    return buf.getvalue()


def structural(tmp_path, image: bytes, name="x.png") -> dict:
    p = tmp_path / name
    p.write_bytes(image)
    return run_in_budget(f"""
from netsteg.detection.structural import validate_png
r = validate_png({str(p)!r})
result = {{"flags": r["flags"], "explanation": r["explanation"]}}
""")


# ---------------------------------------------------------------- hidden data
def test_zip_after_the_zlib_stream_inside_the_last_idat_is_flagged(tmp_path):
    image = build(20, 10, rows(20, 10), idat_tail=zip_bytes())
    with Image.open(io.BytesIO(image)) as im:                     # viewers still show a normal image
        im.load()
    res = structural(tmp_path, image)
    assert "idat_trailing_data" in res["flags"], res
    assert FINDING in res["explanation"] and f"{len(zip_bytes()):,} bytes after the zlib stream" in res["explanation"]


def test_zip_in_an_extra_idat_after_the_stream_is_flagged(tmp_path):
    res = structural(tmp_path, build(20, 10, rows(20, 10), extra_idat=zip_bytes()))
    assert "idat_trailing_data" in res["flags"], res


def test_extra_decompressed_rows_are_flagged(tmp_path):
    image = build(20, 10, rows(20, 10) + rows(20, 40))             # 40 rows beyond the 10 of the header
    res = structural(tmp_path, image)
    assert "idat_trailing_data" in res["flags"], res
    assert FINDING in res["explanation"] and "more than the 610" in res["explanation"]


def test_extra_rows_in_an_interlaced_image_are_flagged(tmp_path):
    clean = structural(tmp_path, build(13, 9, adam7_raw(13, 9), interlace=1), "a.png")
    assert clean["flags"] == [], clean
    res = structural(tmp_path, build(13, 9, adam7_raw(13, 9) + b"\x00" * 40, interlace=1), "b.png")
    assert "idat_trailing_data" in res["flags"], res


def test_a_zlib_bomb_in_idat_stays_in_budget_and_is_flagged(tmp_path):
    # 4x3 pixels need 39 bytes; this stream inflates to 1 GiB. Decompression stops at 40.
    co = zlib.compressobj(9)
    block = bytes(1 << 20)
    stream = rows(4, 3)[:0] + b"".join(co.compress(block) for _ in range(1024)) + co.flush()
    image = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 3, 8, 2, 0, 0, 0))
             + chunk(b"IDAT", stream) + chunk(b"IEND", b""))
    res = structural(tmp_path, image)
    assert "idat_trailing_data" in res["flags"], res
    assert res["_peak_mb"] < 200


def test_damaged_or_short_image_data_is_malformed(tmp_path):
    short = structural(tmp_path, build(20, 10, rows(20, 7)), "short.png")
    assert "malformed" in short["flags"] and "ends early" in short["explanation"], short
    data = zlib.compress(rows(20, 10))
    broken = data[:-4] + bytes(4)                                  # wrong Adler-32
    image = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 20, 10, 8, 2, 0, 0, 0))
             + chunk(b"IDAT", broken) + chunk(b"IEND", b""))
    res = structural(tmp_path, image, "broken.png")
    assert "malformed" in res["flags"] and "not a valid zlib stream" in res["explanation"], res


# ---------------------------------------------------------------- honest images stay clean
@pytest.mark.parametrize("mode, size", [("RGB", (33, 17)), ("RGBA", (8, 8)), ("L", (31, 5)), ("1", (13, 7)),
                                        ("P", (9, 9)), ("I;16", (6, 4)), ("LA", (5, 5))])
def test_pillow_images_of_every_colour_type_stay_clean(tmp_path, mode, size):
    buf = io.BytesIO()
    im = Image.new("RGB", size, (10, 200, 30)).convert(mode) if mode != "I;16" else Image.new("I;16", size, 300)
    im.save(buf, "PNG")
    res = structural(tmp_path, buf.getvalue())
    assert res["flags"] == [], (mode, res)


def test_verdict_explains_idat_trailing_data():
    from netsteg import verdict as vd
    st = {"layer": "structural", "score": 1.0, "flags": ["idat_trailing_data"], "payload_estimate": None,
          "explanation": "data after the end of the compressed image: 1,054 bytes after the zlib stream"}
    v = vd.build({"width": 20, "height": 10, "validation": {}}, {"tier": "high", "suspicion": 1.0,
                 "fired_layers": ["structural"], "held_layers": []}, {"structural": st})
    assert v["findings"][0]["title"] == "Data hidden inside the compressed image data"
    assert v["estimated_hidden_bytes"] == 1054


def test_payload_tab_carves_the_bytes_after_the_zlib_stream():
    from netsteg.forensics import payloads
    found = [p for p in payloads(build(20, 10, rows(20, 10), idat_tail=zip_bytes())) if "IDAT" in p["source"]]
    assert len(found) == 1 and found[0]["bytes"] == zip_bytes() and found[0]["identity"]["type"] == "zip"
    assert not [p for p in payloads(build(20, 10, rows(20, 10))) if "IDAT" in p["source"]]
