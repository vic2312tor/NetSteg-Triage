"""Structural stego variants of PNG images (task T-010).

Creates test PNGs that hide a payload in the FILE STRUCTURE (not in the
pixels). Three variants are produced from each cover image:

  post_iend      payload appended after the final IEND chunk
  private_chunk  payload inside a private ancillary chunk ("stEg")
  large_text     payload (base64) inside one large tEXt chunk

Only the Python standard library is used.

Usage:
  python structural_variants.py COVER_DIR OUT_DIR [--payload-bytes 2048] [--seed 1]
"""
import argparse
import base64
import json
import random
import struct
import zlib
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"
VARIANTS = ("post_iend", "private_chunk", "large_text")


def make_chunk(ctype: bytes, data: bytes) -> bytes:
    """Build one PNG chunk: length + type + data + CRC."""
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def parse_chunks(png: bytes):
    """Return a list of (type, data) for every chunk up to and including IEND."""
    if not png.startswith(PNG_SIG):
        raise ValueError("not a PNG file")
    pos, chunks = len(PNG_SIG), []
    while pos + 8 <= len(png):
        length = struct.unpack(">I", png[pos:pos + 4])[0]
        ctype = png[pos + 4:pos + 8]
        data = png[pos + 8:pos + 8 + length]
        chunks.append((ctype, data))
        pos += 12 + length
        if ctype == b"IEND":
            break
    if not chunks or chunks[-1][0] != b"IEND":
        raise ValueError("PNG has no complete IEND chunk")
    return chunks
