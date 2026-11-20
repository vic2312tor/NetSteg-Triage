"""Image formats other than PNG: recognise them, find data hidden after their end
marker, and decide whether pixel steganalysis is meaningful for them.

* **Lossless** formats (BMP, lossless WebP, uncompressed or LZW TIFF) keep every
  pixel value exactly, so LSB hiding survives and the pixel layers apply. They are
  analysed on a pixel-exact PNG working copy; the original file and its SHA-256 are
  what the case records. GIF is lossless but palette-based: structural check only.
* **Lossy** formats (JPEG, lossy WebP, JPEG-compressed TIFF) store frequency
  coefficients, not pixels. Tools such as steghide, OutGuess, F5 and JSteg hide data in
  those coefficients, which LSB tests on decoded pixels cannot see. For these files only
  the structural check runs (data after the end marker), and the report says why.
"""
from __future__ import annotations

import io
import struct

from PIL import Image

EXTENSIONS = {"jpeg": "jpg", "bmp": "bmp", "gif": "gif", "tiff": "tif", "webp": "webp"}
SUFFIXES = (".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tif", ".tiff", ".webp")
PIXEL_MODES = {"L", "LA", "RGB", "RGBA", "P", "1"}


def sniff(data: bytes) -> str | None:
    """The format from the file's first bytes (never from its name)."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if data[:2] == b"BM" and len(data) > 26:
        return "bmp"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def _jpeg_end(data: bytes) -> int | None:
    """Offset just past the EOI marker that ends the main image, skipping EXIF thumbnails."""
    i = 2
    n = len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            return None
        marker = data[i + 1]
        if marker == 0xD9:
            return i + 2
        if marker in (0x01, *range(0xD0, 0xD8)):            # standalone markers
            i += 2
            continue
        seg = struct.unpack(">H", data[i + 2:i + 4])[0]
        i += 2 + seg
        if marker == 0xDA:                                  # start of scan: entropy-coded data follows
            while i + 1 < n:
                if data[i] == 0xFF and data[i + 1] not in (0x00, *range(0xD0, 0xD8)):
                    break
                i += 1
    return None


def _gif_end(data: bytes) -> int | None:
    n = len(data)
    if n < 13:
        return None
    i = 13
    if data[10] & 0x80:
        i += 3 * (2 ** ((data[10] & 7) + 1))
    while i < n:
        b = data[i]
        if b == 0x3B:
            return i + 1
        if b == 0x21:                                       # extension: label, then sub-blocks
            i += 2
        elif b == 0x2C:                                     # image descriptor (+ local colour table)
            if i + 10 > n:
                return None
            flags = data[i + 9]
            i += 10
            if flags & 0x80:
                i += 3 * (2 ** ((flags & 7) + 1))
            i += 1                                          # LZW minimum code size
        else:
            return None
        while i < n and data[i] != 0:                       # sub-blocks
            i += data[i] + 1
        i += 1
    return None


def trailing_bytes(data: bytes, fmt: str) -> int:
    """How many bytes follow the image's own end marker: where appended files hide."""
    end = None
    if fmt == "jpeg":
        end = _jpeg_end(data)
    elif fmt == "gif":
        end = _gif_end(data)
    elif fmt == "bmp":
        end = struct.unpack("<I", data[2:6])[0] or None
    elif fmt == "webp":
        end = struct.unpack("<I", data[4:8])[0] + 8
        end += end % 2
    if end is None or end > len(data):
        return 0
    return len(data) - end


def is_lossless(data: bytes, fmt: str, im: Image.Image) -> bool:
    if fmt in ("bmp", "gif"):
        return True
    if fmt == "webp":
        return b"VP8L" in data[12:64]
    if fmt == "tiff":
        return str(im.info.get("compression", "raw")).lower() not in ("jpeg", "tiff_jpeg", "webp")
    return False


def describe(data: bytes) -> dict:
    """What NetSteg will do with a non-PNG image. Raises ValueError if it is not one."""
    fmt = sniff(data)
    if fmt in (None, "png"):
        raise ValueError("not a supported image (PNG, JPEG, BMP, GIF, TIFF or WebP) or a pcap/pcapng capture")
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
    except Exception as exc:
        raise ValueError(f"{fmt.upper()} file could not be decoded: {exc}") from None
    frames = getattr(im, "n_frames", 1)
    lossless = is_lossless(data, fmt, im)
    pixels = lossless and im.mode in PIXEL_MODES
    reason = None
    if not lossless:
        reason = (f"{fmt.upper()} is lossy: it stores frequency coefficients, not pixels. Tools such as steghide, "
                  "OutGuess and F5 hide data in those coefficients, which the pixel layers cannot test. Only the "
                  "structural check (data after the end marker) was run.")
    elif fmt == "gif":
        pixels = False
        reason = ("GIF stores at most 256 colours from a palette. The pixel layers are calibrated on photos and misread "
                  "palette images, and GIF hiding tools work on palette indices. Only the structural check (data after "
                  "the end marker) was run.")
    elif not pixels:
        reason = f"Pixel layers do not support image mode {im.mode}. Only the structural check was run."
    return {"format": fmt, "mode": im.mode, "width": im.width, "height": im.height, "frames": frames,
            "lossless": lossless, "pixels": pixels, "pixel_reason": reason,
            "trailing_bytes": trailing_bytes(data, fmt)}


def to_png(data: bytes) -> bytes:
    """A pixel-exact PNG of the first frame (alpha dropped, values unchanged)."""
    im = Image.open(io.BytesIO(data))
    im.seek(0)
    mode = {"1": "L", "LA": "L", "RGBA": "RGB", "P": "RGB"}.get(im.mode, im.mode)
    out = io.BytesIO()
    (im.convert(mode) if mode != im.mode else im).save(out, "PNG")
    return out.getvalue()
