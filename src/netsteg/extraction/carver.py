"""Signature carver and PNG validation gate (WS1, task T-019; FR-4, FR-5, FR-6).

Carver
    Scans raw reassembled TCP data for the 8-byte PNG signature and walks the
    chunk structure using each chunk's length field (Garfinkel, 2007), stopping
    at IEND. It works on any protocol, including ones the parsers do not know,
    but it cannot see inside encoded data (gzip, Base64) and, because it stops
    at IEND, it does not keep bytes appended after the image.

Validation gate
    Every candidate, from any path, is checked the same way: signature, chunk
    lengths, CRC-32 of every chunk, IHDR first, IEND present, and whether the
    image actually decodes. Bytes after IEND are counted (a Layer 1 signal)
    but never removed.
"""
from __future__ import annotations

import io
import struct
import zlib
from dataclasses import asdict, dataclass, field

from netsteg.extraction.png import PNG_SIGNATURE

MAX_CHUNK = 64 * 1024 * 1024   # a corrupted length field ends the walk instead of eating the stream


@dataclass
class ChunkWalk:
    end: int                    # offset just past the last byte belonging to the image
    status: str                 # complete | truncated | corrupt
    chunks: list = field(default_factory=list)   # chunk types in order
    crc_errors: int = 0
    note: str = ""


def walk_chunks(data: bytes, start: int = 0) -> ChunkWalk:
    """Follow PNG chunks from a signature at `start` to IEND (or until the data runs out)."""
    pos = start + 8
    w = ChunkWalk(end=pos, status="truncated")
    while True:
        if pos + 12 > len(data):
            w.end, w.note = len(data), "data ends before IEND"
            return w
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        if length > MAX_CHUNK or not ctype.isalpha():
            w.end, w.status, w.note = pos, "corrupt", f"invalid chunk header at +{pos - start}"
            return w
        if pos + 12 + length > len(data):
            w.end, w.note = len(data), f"{ctype.decode('latin-1')} chunk cut off"
            w.chunks.append(ctype.decode("latin-1"))
            return w
        body = data[pos + 8:pos + 8 + length]
        stored = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])[0]
        if zlib.crc32(ctype + body) & 0xFFFFFFFF != stored:
            w.crc_errors += 1
        w.chunks.append(ctype.decode("latin-1"))
        pos += 12 + length
        if ctype == b"IEND":
            w.end = pos
            w.status = "corrupt" if w.crc_errors else "complete"
            if w.crc_errors:
                w.note = f"{w.crc_errors} chunk CRC error(s)"
            return w


@dataclass
class Validation:
    signature_ok: bool
    ihdr_first: bool
    iend_present: bool
    crc_errors: int
    trailing_bytes: int         # bytes after IEND (kept, reported for Layer 1)
    chunk_types: list
    decodes: bool
    status: str                 # complete | truncated | corrupt
    note: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _decodes(data: bytes) -> bool:
    try:
        from PIL import Image
        with Image.open(io.BytesIO(data)) as im:
            im.load()
        return True
    except Exception:
        return False


def validate_png(data: bytes) -> Validation:
    """The validation gate: one verdict per file, same rules for every extraction path."""
    if not data.startswith(PNG_SIGNATURE):
        return Validation(False, False, False, 0, 0, [], False, "corrupt", "no PNG signature")
    w = walk_chunks(data, 0)
    iend = bool(w.chunks) and w.chunks[-1] == "IEND" and w.status != "truncated"
    trailing = len(data) - w.end if iend else 0
    decodes = _decodes(data[:w.end]) if iend else False
    status = w.status
    note = w.note
    if status == "complete" and not decodes:
        status, note = "corrupt", "chunk structure valid but image does not decode"
    return Validation(True, bool(w.chunks) and w.chunks[0] == "IHDR", iend, w.crc_errors,
                      trailing, w.chunks, decodes, status, note)


def carve(data: bytes):
    """Yield (offset, png_bytes, ChunkWalk) for every PNG signature found in `data`."""
    pos = data.find(PNG_SIGNATURE)
    while pos >= 0:
        w = walk_chunks(data, pos)
        yield pos, data[pos:w.end], w
        nxt = w.end if w.status == "complete" and w.end > pos else pos + 8
        pos = data.find(PNG_SIGNATURE, nxt)
