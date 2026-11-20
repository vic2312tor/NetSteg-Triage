"""Pixel budget: spot PNG pixel bombs from the header, before anything decodes them.

A small PNG can decode to an enormous image: a 102 KB black 6000x6000 PNG took a
triage to 2.7 GB and 26 s when the pixel layers decoded it whole. Large images are
now analysed in tiles (``detection.tiles``), and the mismatch itself is evidence:
like the gzip limit in ``extraction.http``, a PNG is a pixel bomb when

* it has more pixels than Pillow's own limit (89.5 million, ``Image.MAX_IMAGE_PIXELS``):
  too many to decode within budget, so the pixel layers cannot run at all; or
* it has more than a million pixels and its raw image data (width x height x
  samples x bit depth) is over 100 times the size of the file.

The structural layer reports either as the flag ``pixel_bomb``, which fusion counts
as at least Medium. Images up to a million pixels are never pixel bombs. The check
reads only the IHDR chunk.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path

MAX_PIXELS = 89_478_485            # Pillow's default Image.MAX_IMAGE_PIXELS (its warning threshold)
FREE_PIXELS = 1_000_000            # always analysed
MAX_RATIO = 100                    # raw image bytes per file byte
FINDING = "PNG pixel bomb (possible evasion)"
_SAMPLES = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}       # PNG colour type -> samples per pixel


class PixelBomb(ValueError):
    """Raised by pixel views asked to decode a pixel bomb."""


def pixel_bomb(header: bytes, file_size: int) -> str | None:
    """Why this PNG (its first 26 bytes or more, and total size) is a pixel bomb, or None."""
    if len(header) < 26 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        return None                                     # not a PNG header: the layers report that
    w, h, depth, colour = struct.unpack(">IIBB", header[16:26])
    pixels = w * h
    raw = pixels * _SAMPLES.get(colour, 4) * max(depth, 1) // 8
    if pixels > MAX_PIXELS:
        return (f"{w}x{h} is {pixels:,} pixels, over the {MAX_PIXELS:,}-pixel limit, "
                "too many to decode: the pixel layers could not run")
    if pixels > FREE_PIXELS and raw > MAX_RATIO * max(file_size, 1):
        return (f"{w}x{h} decodes to {raw:,} bytes, {raw // max(file_size, 1):,} times its {file_size:,}-byte file "
                f"(limit {MAX_RATIO}x above a million pixels)")
    return None


def png_pixels(header: bytes) -> int | None:
    """Width x height from a PNG header, or None if it is not one."""
    if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
        return None
    w, h = struct.unpack(">II", header[16:24])
    return w * h


def pixel_bomb_file(path: str | Path) -> str | None:
    """``pixel_bomb`` for a file on disk (reads 33 bytes)."""
    try:
        with open(path, "rb") as f:
            header = f.read(33)
        return pixel_bomb(header, os.path.getsize(path))
    except OSError:
        return None


def check_file(path: str | Path) -> None:
    """Raise PixelBomb (a ValueError) before a pixel view decodes a bomb."""
    reason = pixel_bomb_file(path)
    if reason:
        raise PixelBomb(f"{FINDING}: {reason}")
