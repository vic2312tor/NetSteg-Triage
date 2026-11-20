"""Large PNGs and pixel bombs: bounded tile analysis, and the bomb as structural evidence.

The detection layers decoded every pixel into numpy arrays (the classical layers
cost about 300 bytes of memory per pixel): a 102 KB black 6000x6000 PNG took a
triage to 2.7 GB and 26 s. Images over a million pixels are now analysed in up to
16 tiles of 512x512 (the 8 with the most texture plus 8 seeded random ones, never
resized). A layer fires when its median tile is high (data across the image) or its
strongest tile stands well above the median (data in one region), with thresholds
fitted on clean RAISE photos so about 1% of honest large photos fire.

Skipping the pixel layers on a mostly flat image would be an evasion route (hide
an LSB payload in one region of a big flat canvas), so they always run on the
tiles. A PNG with far more pixels than its file holds (over 100x above a million
pixels, or over Pillow's 89.5-million limit) is also a structural finding,
"PNG pixel bomb (possible evasion)", ranked at least Medium on its own.

Images up to a million pixels (every benchmark and demo image) are analysed whole,
exactly as before.
"""
import io
import struct
import zlib

import numpy as np
import pytest
from PIL import Image

from _budget import png, run_in_budget, write_pcap

FINDING = "PNG pixel bomb (possible evasion)"
PIXEL_LAYERS = {"chi_square", "rs", "spa"}


def make_png(w: int, h: int, color_type: int = 2, bit_depth: int = 8) -> bytes:
    """Rows streamed through zlib, so a huge black image never exists in this process."""
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    samples = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    row_bytes = (w * samples * bit_depth + 7) // 8
    co = zlib.compressobj(6)
    rows = (b"\0" + bytes(row_bytes) for _ in range(h))
    idat = b"".join(co.compress(r) for r in rows) + co.flush()
    plte = chunk(b"PLTE", b"\0\0\0\xff\xff\xff") if color_type == 3 else b""
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, bit_depth, color_type, 0, 0, 0))
            + plte + chunk(b"IDAT", idat) + chunk(b"IEND", b""))


def black_canvas_with_payload(region: np.ndarray, at=(1700, 2300), side=4000) -> bytes:
    """A black side x side RGB PNG with ``region`` pasted at ``at`` (x, y): off the tile grid."""
    a = np.zeros((side, side, 3), np.uint8)
    x, y = at
    a[y:y + region.shape[0], x:x + region.shape[1]] = region
    b = io.BytesIO()
    Image.fromarray(a).save(b, "PNG")
    return b.getvalue()


def triage(tmp_path, image: bytes, memory_mb: int = 512) -> dict:
    """Triage a capture holding ``image`` and an ordinary small PNG; per-artifact tier and layers."""
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(image) + image
    good = png(6, 5)
    good_resp = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(good) + good
    pcap = write_pcap(tmp_path / "px.pcap", [(("10.9.5.2", 40500), ("10.9.5.1", 80), b"GET /p.png HTTP/1.1\r\n\r\n", resp),
                                             (("10.9.5.2", 40501), ("10.9.5.1", 80), b"GET /g.png HTTP/1.1\r\n\r\n",
                                              good_resp)])
    return run_in_budget(f"""
from pathlib import Path
from netsteg.pipeline import run_triage
out = Path({str(tmp_path / "t")!r})
s = run_triage({str(pcap)!r}, out)
arts = {{a["artifact_id"]: a for a in map(json.loads, (out / "artifacts.jsonl").read_text().splitlines())}}
big = max(arts, key=lambda k: arts[k]["size_bytes"])
dets = [d for d in map(json.loads, (out / "detections.jsonl").read_text().splitlines()) if d["artifact_id"] == big]
tri = next(t for t in map(json.loads, (out / "triage.jsonl").read_text().splitlines()) if t["artifact_id"] == big)
result = {{"notes": s["notes"], "artifacts": s["artifacts"], "tier": tri["tier"], "fired": tri["fired_layers"],
           "layers": {{d["layer"]: d for d in dets}}}}
""", memory_mb=memory_mb)


def test_lsb_payload_in_one_region_of_a_flat_canvas_is_flagged(tmp_path):
    # The evasion that skipping the pixel layers would allow: 4000x4000, black except one
    # 512x512 region of photo-like texture whose lowest bits carry data (40% of samples).
    rng = np.random.default_rng(1)
    y, x = np.mgrid[0:512, 0:512]
    photo = np.clip((x * 0.3 + y * 0.2)[..., None] + rng.normal(0, 3, (512, 512, 3)) + [40, 70, 100], 0, 255)
    photo = photo.astype(np.uint8)
    hide = rng.random(photo.shape) < 0.4                      # LSB replacement in 40% of samples
    stego = np.where(hide, (photo & 0xFE) | rng.integers(0, 2, photo.shape, dtype=np.uint8), photo)
    res = triage(tmp_path, black_canvas_with_payload(stego))
    assert res["tier"] in ("medium", "high"), res
    assert {"rs", "spa"} & set(res["fired"]), "the pixel layers (on tiles) did not fire"
    # Which of RS and SPA crosses depends on the 8 random tiles, seeded by the file's bytes
    # (Pillow's PNG encoder differs by platform); at least one must fire on the outlier.
    hit = next(res["layers"][k] for k in ("rs", "spa") if "tile_outlier" in res["layers"][k]["flags"])
    assert len(hit["tiles"]) == 16 and "16 tiles of 512x512" in hit["explanation"]
    tx, ty = hit["tile"]["x"], hit["tile"]["y"]
    assert tx < 1700 + 512 and tx + 512 > 1700 and ty < 2300 + 512 and ty + 512 > 2300, "not the payload's tile"


def test_same_canvas_without_payload_is_medium_not_high(tmp_path):
    rng = np.random.default_rng(1)
    y, x = np.mgrid[0:512, 0:512]
    photo = np.clip((x * 0.3 + y * 0.2)[..., None] + rng.normal(0, 3, (512, 512, 3)) + [40, 70, 100], 0, 255)
    res = triage(tmp_path, black_canvas_with_payload(photo.astype(np.uint8)))
    assert res["tier"] == "medium" and res["fired"] == ["structural"], res     # the pixel bomb alone
    assert not {"tile_median", "tile_outlier"} & set(res["layers"]["rs"]["flags"])
    assert "pixel_bomb" in res["layers"]["structural"]["flags"]


def test_pixel_bomb_is_a_structural_finding_and_tiles_stay_in_budget(tmp_path):
    res = triage(tmp_path, make_png(6000, 6000))           # 102 KB: 2.7 GB and 26 s before
    st = res["layers"]["structural"]
    assert "pixel_bomb" in st["flags"] and FINDING in st["explanation"] and "6000x6000" in st["explanation"]
    assert res["tier"] in ("medium", "high") and PIXEL_LAYERS <= set(res["layers"]), res


@pytest.mark.parametrize("w, h, color_type, bit_depth", [
    (12000, 12000, 0, 8),        # 144 MP grey: over Pillow's warning limit, under its error limit
    (40000, 40000, 3, 1),        # 1.6 G pixels, 1-bit palette: Pillow refuses it outright
])
def test_too_many_pixels_to_decode_is_medium_without_pixel_layers(tmp_path, w, h, color_type, bit_depth):
    res = triage(tmp_path, make_png(w, h, color_type, bit_depth))
    assert res["artifacts"] == 2 and res["tier"] in ("medium", "high"), res
    assert "pixel_bomb" in res["layers"]["structural"]["flags"]
    assert not PIXEL_LAYERS & set(res["layers"]) and any("pixel layers not run" in n for n in res["notes"])


def test_flat_image_up_to_a_megapixel_is_analysed_whole(tmp_path):
    res = triage(tmp_path, make_png(1000, 1000), memory_mb=2048)    # ratio about 1000, but only 1 MP
    assert "pixel_bomb" not in res["layers"]["structural"]["flags"]
    assert PIXEL_LAYERS <= set(res["layers"]) and not any("tiles" in d for d in res["layers"].values())


def test_honest_photo_over_a_megapixel_is_tiled_not_flagged(tmp_path):
    # The suite's clean-cover generator (tests/conftest.py) at 1100x1100. Pure uniform noise
    # would not do: its lowest bits are random, exactly what full LSB replacement looks like.
    from conftest import make_photo_png
    res = triage(tmp_path, make_photo_png(11, n=1100))
    assert "pixel_bomb" not in res["layers"]["structural"]["flags"]
    assert len(res["layers"]["rs"]["tiles"]) == 9              # 3 x 3 grid, edge-aligned: all analysed
    assert res["tier"] == "low", res


def test_portal_scan_of_a_pixel_bomb(tmp_path):
    bomb = tmp_path / "bomb.png"
    bomb.write_bytes(make_png(6000, 6000))
    res = run_in_budget(f"""
from pathlib import Path
from netsteg.scan_server import ScanSession
s = ScanSession(Path({str(tmp_path / "s")!r}))
msg = s.scan("bomb.png", Path({str(bomb)!r}).read_bytes())
a = s.artifacts[0]
from netsteg import forensics as fx
try:
    fx.bit_plane_png(a["path"], 0, 0); view = "rendered"
except ValueError as exc:
    view = str(exc)
result = {{"msg": msg, "view": view}}
""")
    assert FINDING in res["msg"] and FINDING in res["view"], res
