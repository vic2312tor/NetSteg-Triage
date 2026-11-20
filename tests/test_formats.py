"""Non-PNG images in the scan portal, and the caution on dithered screen captures."""
import io

import numpy as np
import pytest
from PIL import Image

from conftest import make_photo_png
from netsteg import formats
from netsteg.dataset.embed import embed
from netsteg.forensics import screen_dither
from netsteg.scan_server import ScanSession


def encode(png: bytes, fmt: str, **kw) -> bytes:
    b = io.BytesIO()
    Image.open(io.BytesIO(png)).convert("RGB").save(b, fmt, **kw)
    return b.getvalue()


PHOTO = make_photo_png(7, n=160)
STEGO = embed(PHOTO, "lsb_replacement", 0.8, seed=1)
ZIP = b"PK\x03\x04" + b"\x00" * 26 + b"secret_plan.txt" + b"x" * 200


@pytest.mark.parametrize("fmt, kw, name", [("JPEG", {"quality": 90}, "jpeg"), ("BMP", {}, "bmp"), ("GIF", {}, "gif"),
                                           ("TIFF", {}, "tiff"), ("WEBP", {"lossless": True}, "webp")])
def test_sniff_reads_the_bytes_not_the_name(fmt, kw, name):
    assert formats.sniff(encode(PHOTO, fmt, **kw)) == name
    assert formats.sniff(b"not an image at all") is None


@pytest.mark.parametrize("fmt, kw", [("JPEG", {"quality": 90}), ("BMP", {}), ("GIF", {}), ("WEBP", {"lossless": True})])
def test_appended_data_is_measured_after_each_formats_end_marker(fmt, kw):
    clean = encode(PHOTO, fmt, **kw)
    assert formats.trailing_bytes(clean, formats.sniff(clean)) == 0
    assert formats.trailing_bytes(clean + ZIP, formats.sniff(clean)) == len(ZIP)


def test_jpeg_exif_thumbnail_end_marker_is_not_mistaken_for_the_image_end():
    exif = Image.Exif()
    exif[0x010E] = "description"
    thumb = encode(make_photo_png(3, n=32), "JPEG")
    jpg = encode(PHOTO, "JPEG", exif=exif.tobytes() + thumb)              # a second FFD9 inside APP1
    assert formats.trailing_bytes(jpg, "jpeg") == 0


@pytest.mark.parametrize("fmt, kw, pixels", [("JPEG", {"quality": 90}, False), ("WEBP", {"quality": 90}, False),
                                             ("GIF", {}, False), ("BMP", {}, True), ("TIFF", {}, True),
                                             ("WEBP", {"lossless": True}, True)])
def test_pixel_layers_run_only_where_pixel_values_survive(fmt, kw, pixels):
    d = formats.describe(encode(PHOTO, fmt, **kw))
    assert d["pixels"] is pixels and (d["pixel_reason"] is None) is pixels


@pytest.mark.parametrize("fmt, kw", [("BMP", {}), ("TIFF", {}), ("WEBP", {"lossless": True})])
def test_lossless_working_copy_is_pixel_exact(fmt, kw):
    src = encode(STEGO, fmt, **kw)
    with Image.open(io.BytesIO(formats.to_png(src))) as a, Image.open(io.BytesIO(STEGO)) as b:
        assert a.tobytes() == b.convert("RGB").tobytes()


def test_unsupported_bytes_are_refused_with_a_clear_message():
    with pytest.raises(ValueError, match="not a supported image"):
        formats.describe(b"%PDF-1.7 ...")


def test_portal_scans_other_formats_and_keeps_the_original(tmp_path):
    s = ScanSession(tmp_path / "s")
    s.scan("stego.bmp", encode(STEGO, "BMP"))
    s.scan("photo.jpg", encode(PHOTO, "JPEG", quality=90))
    s.scan("zip.jpg", encode(PHOTO, "JPEG", quality=90) + ZIP)
    t = {a["filename"]: next(x for x in s.triage if x["artifact_id"] == a["artifact_id"]) for a in s.artifacts}
    assert t["stego.bmp"]["tier"] == "high" and "spa" in t["stego.bmp"]["fired_layers"]
    assert t["photo.jpg"]["tier"] == "low"
    assert t["zip.jpg"]["tier"] == "high" and t["zip.jpg"]["fired_layers"] == ["structural"]
    jpg = next(a for a in s.artifacts if a["filename"] == "photo.jpg")
    assert jpg["source_format"] == "JPEG" and jpg["original_path"].endswith(".jpg")
    import hashlib
    from pathlib import Path
    assert hashlib.sha256(Path(jpg["original_path"]).read_bytes()).hexdigest() == jpg["sha256"]
    v = s.file_context(jpg)["verdict"]
    assert any(f["title"] == "Pixel analysis does not apply to this file" for f in v["findings"])
    assert any("steghide" in c for c in v["caveats"])
    z = s.file_context(next(a for a in s.artifacts if a["filename"] == "zip.jpg"))["verdict"]
    assert "JPEG end marker" in z["techniques"][0]


def _dithered_screen(n=256, seed=0) -> bytes:
    """A dark 'terminal': background dithered between two neighbouring colours, plus text blocks."""
    rng = np.random.default_rng(seed)
    a = np.empty((n, n, 3), np.uint8)
    a[:] = (34, 39, 51)
    for c in (1, 2):                                                      # ±1 dither on green and blue
        a[..., c] -= (rng.random((n, n)) < 0.5).astype(np.uint8)
    for y in range(20, n - 20, 24):
        a[y:y + 10, 16:16 + int(rng.integers(60, n - 40))] = (220, 220, 230)
    b = io.BytesIO()
    Image.fromarray(a).save(b, "PNG")
    return b.getvalue()


def test_screen_dither_profile_separates_dithered_screens_from_photos(tmp_path):
    (tmp_path / "s.png").write_bytes(_dithered_screen())
    (tmp_path / "p.png").write_bytes(PHOTO)
    (tmp_path / "g.png").write_bytes(make_photo_png(4, n=160, mode="L"))
    assert screen_dither(tmp_path / "s.png")["screen_dither"] is True
    assert screen_dither(tmp_path / "p.png")["screen_dither"] is False
    assert screen_dither(tmp_path / "g.png")["screen_dither"] is False   # grayscale: never a screen capture
    assert screen_dither(tmp_path / "missing.png")["screen_dither"] is False


def test_single_estimator_hit_on_a_dithered_screen_carries_a_caution(tmp_path):
    from netsteg import verdict
    p = tmp_path / "s.png"
    p.write_bytes(_dithered_screen())
    a = {"artifact_id": "A", "path": str(p), "width": 256, "height": 256, "validation": {}}
    dets = {"structural": {"score": 0, "flags": []}, "rs": {"score": 0.1, "payload_estimate": 0.0},
            "spa": {"score": 1.0, "payload_estimate": 0.58}}
    one = verdict.build(a, {"tier": "high", "suspicion": 0.85, "fired_layers": ["spa"]}, dets)
    assert "screen capture" in one["caveats"][0] and one["techniques"][0].startswith("Uncertain")
    assert one["tier"] == "high" and one["suspicion"] == 0.85                # explanation only: score unchanged
    both = verdict.build(a, {"tier": "high", "suspicion": 0.93, "fired_layers": ["rs", "spa"]}, dets)
    assert "screen capture" in both["caveats"][0]                           # dithering fools RS and SPA alike
    assert both["tier"] == "high" and both["suspicion"] == 0.93
    photo = tmp_path / "p.png"
    photo.write_bytes(PHOTO)
    clean_photo = verdict.build({**a, "path": str(photo)}, {"tier": "high", "suspicion": 0.93,
                                                             "fired_layers": ["rs", "spa"]}, dets)
    assert not any("screen capture" in c for c in clean_photo["caveats"])  # photos never get the caution


def test_payload_tab_carves_a_zip_appended_to_a_jpeg(tmp_path):
    s = ScanSession(tmp_path / "s")
    s.scan("zip.jpg", encode(PHOTO, "JPEG", quality=90) + ZIP)
    a = s.artifacts[0]
    ctx = s.forensic_context(a)
    first = ctx["payloads"][0]
    assert first["source"] == "Bytes after the JPEG end marker" and first["flagged"] and first["size"] == len(ZIP)
    name, blob = s.payload_bytes(a, 0)
    assert blob == ZIP and name.endswith(".zip")
