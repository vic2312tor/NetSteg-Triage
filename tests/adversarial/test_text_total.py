"""Text chunks in total: forty small chunks hold as much as one large one.

The structural layer flagged a tEXt/zTXt/iTXt chunk over 2,048 bytes, one chunk at
a time, so a payload split into many chunks just under that slipped through. The
stored size of every text chunk is now added up (the same basis as the per-chunk
rule), and a total over TEXT_TOTAL_LIMIT (8,192 bytes) is the structural finding
"large_text_total". Stored, not decompressed: ImageMagick keeps EXIF as a hex
"Raw profile type exif" zTXt chunk that doubles when inflated, and such ordinary
converted photos must stay clean.

Compressed text is still inflated, at most TEXT_INFLATE_CAP (8 MB) per file, so a
zlib bomb in a text chunk is reported (and the Payload tab stops there too). zlib
expands at most about 1,000:1, so text that inflates past 8 MB is stored in more
than 8 KB and the stored-size rules flag it as well.

Every hostile file is checked in a budgeted child process (tests/adversarial/_budget.py).
"""
import base64
import os
import shutil
import struct
import subprocess
import zlib

import pytest
from PIL import Image

from _budget import png, run_in_budget


def chunk(t: bytes, d: bytes) -> bytes:
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)


def with_chunks(chunks: list[bytes]) -> bytes:
    base = png(8, 8)
    return base[:33] + b"".join(chunks) + base[33:]


def payload(n: int) -> bytes:
    return base64.b64encode(os.urandom(n))[:n]


def structural(tmp_path, image: bytes, name="x.png") -> dict:
    p = tmp_path / name
    p.write_bytes(image)
    return run_in_budget(f"""
from netsteg.detection import structural as st
r = st.validate_png({str(p)!r})
result = {{"flags": r["flags"], "explanation": r["explanation"], **st.text_totals(open({str(p)!r}, "rb").read())}}
""")


def raw_profile_exif(n_bytes: int = 2600) -> bytes:
    """ImageMagick's "Raw profile type exif" zTXt: EXIF as hex lines of 72 digits, zlib-compressed."""
    exif = b"Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08" + bytes((i * 37) & 0xFF for i in range(n_bytes - 14))
    hexed = exif.hex().encode()
    text = b"\nexif\n%8d\n" % len(exif) + b"\n".join(hexed[i:i + 72] for i in range(0, len(hexed), 72)) + b"\n"
    return chunk(b"zTXt", b"Raw profile type exif\x00\x00" + zlib.compress(text, 9))


def test_forty_small_text_chunks_are_flagged_in_total(tmp_path):
    chunks = [chunk(b"tEXt", b"Comment\x00" + payload(2000)) for _ in range(40)]     # each under 2,048
    res = structural(tmp_path, with_chunks(chunks))
    assert res["stored"] == 40 * 2008 and res["chunks"] == 40
    assert res["flags"] == ["large_text_total"], res
    assert "80,320 bytes in total as stored, across 40 chunk(s)" in res["explanation"]


def test_six_1900_byte_text_chunks_are_flagged(tmp_path):
    chunks = [chunk(b"tEXt", b"Comment\x00" + payload(1900 - 8)) for _ in range(6)]  # 11,400 bytes stored
    res = structural(tmp_path, with_chunks(chunks))
    assert res["stored"] == 6 * 1900
    assert res["flags"] == ["large_text_total"], res


def test_imagemagick_raw_profile_exif_of_about_5_kb_stays_clean(tmp_path):
    z = raw_profile_exif()
    _key, _sep, rest = z[8:-4].partition(b"\x00")
    inflated = len(zlib.decompress(rest[1:]))
    assert 4500 < inflated < 6500 and len(z) - 12 < 2048       # ~5 KB of hex text, stored small
    res = structural(tmp_path, with_chunks([z]))
    assert res["flags"] == [], res
    assert res["inflated"] > res["stored"]


def test_compressed_text_is_counted_as_stored(tmp_path):
    packed = zlib.compress(b"A" * 200_000)
    body = b"XML:com.adobe.xmp\x00\x01\x00\x00\x00" + packed
    res = structural(tmp_path, with_chunks([chunk(b"iTXt", body)]))
    assert res["stored"] == len(body) and res["inflated"] == len(body) - len(packed) + 200_000
    assert res["flags"] == [], res


def test_a_zlib_bomb_in_ztxt_is_flagged_and_stays_in_budget(tmp_path):
    co = zlib.compressobj(9)
    bomb = b"".join(co.compress(bytes(1 << 20)) for _ in range(1024)) + co.flush()    # 1 GiB of zeros, ~1 MB
    image = with_chunks([chunk(b"zTXt", b"Comment\x00\x00" + bomb)])
    p = tmp_path / "bomb.png"
    p.write_bytes(image)
    res = run_in_budget(f"""
from netsteg.detection import structural as st
from netsteg.forensics import payloads
r = st.validate_png({str(p)!r})
carved = [x for x in payloads(open({str(p)!r}, "rb").read()) if "zTXt" in x["source"]]
result = {{"flags": r["flags"], "explanation": r["explanation"], "cap": st.TEXT_INFLATE_CAP,
           "inflated": st.text_totals(open({str(p)!r}, "rb").read())["inflated"], "carved": carved[0]["size"]}}
""")
    assert res["cap"] < res["inflated"] <= res["cap"] + 64 and res["carved"] == res["cap"], res
    assert "large_text_total" in res["flags"] and "decompression bomb" in res["explanation"]
    assert res["_peak_mb"] < 300


def test_ordinary_metadata_stays_clean(tmp_path):
    xmp = b"XML:com.adobe.xmp\x00\x00\x00\x00\x00" + b"<x:xmpmeta>" + b" " * 400 + b"</x:xmpmeta>"
    chunks = [chunk(b"tEXt", b"Software\x00NetSteg test"), chunk(b"iTXt", xmp),
              chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"a short caption")), raw_profile_exif()]
    res = structural(tmp_path, with_chunks(chunks))
    assert res["flags"] == [], res


@pytest.mark.skipif(not shutil.which("magick"), reason="ImageMagick (magick) is not installed")
def test_imagemagick_converted_jpeg_with_exif_stays_clean(tmp_path):
    exif = Image.Exif()
    exif[0x010F], exif[0x0110], exif[0x0131] = "NetSteg Test Camera", "Model 1", "NetSteg tests"
    exif[0x010E] = "x" * 3000                                       # ImageDescription: a large EXIF block
    Image.new("RGB", (64, 48), (120, 80, 40)).save(tmp_path / "photo.jpg", "JPEG", exif=exif.tobytes())
    subprocess.run(["magick", str(tmp_path / "photo.jpg"), str(tmp_path / "photo.png")], check=True, timeout=60)
    res = structural(tmp_path, (tmp_path / "photo.png").read_bytes(), "converted.png")
    assert res["flags"] == [], res


def test_verdict_explains_a_large_text_total():
    from netsteg import verdict as vd
    st = {"layer": "structural", "score": 1.0, "flags": ["large_text_total"], "payload_estimate": None,
          "explanation": "text chunks hold 11,400 bytes in total as stored, across 6 chunk(s) (over 8,192)"}
    v = vd.build({"width": 8, "height": 8, "validation": {}}, {"tier": "high", "suspicion": 1.0,
                 "fired_layers": ["structural"], "held_layers": []}, {"structural": st})
    assert v["findings"][0]["title"] == "Too much text metadata in total"
    assert v["estimated_hidden_bytes"] == 11400
