"""Forensic views of one PNG: its anatomy, bit planes, pixel-pair histogram and payloads.

These back the scan portal's Visual and Payload tabs:

* ``anatomy`` walks the file chunk by chunk and labels each part (critical,
  standard, known vendor, suspicious) plus any bytes after IEND;
* ``bit_plane_png`` renders one bit of one colour channel as a black-and-white
  image: in a natural photo the lowest bit still shows the picture's edges, and
  data hidden there looks like uniform noise;
* ``pair_histogram`` counts pixel values, the view the chi-square test works on;
* ``payloads`` carves what the structural layer flagged (bytes after IEND, private
  chunks, text chunks) and a sequential LSB read, and ``describe`` identifies each
  one by its magic bytes, entropy and, for text, base64 decoding.

Nothing here modifies the evidence: it reads the working copy only.
"""
from __future__ import annotations

import base64
import binascii
import io
import math
import re
import struct
import zlib
from pathlib import Path

import numpy as np
from PIL import Image

from netsteg.detection.pixels import check_file, pixel_bomb
from netsteg.detection.c2pa_box import image_trailing, signature_status, THUMBNAIL_NOTE_RATIO
from netsteg.detection.structural import (BENIGN_PRIVATE_CHUNKS, C2PA_CHUNK, c2pa_manifest, idat_scan, KNOWN_CHUNKS,
                                          TEXT_CHUNK_WARN_SIZE, TEXT_CHUNKS)

PNG_SIG = b"\x89PNG\r\n\x1a\n"
CRITICAL = {"IHDR", "PLTE", "IDAT", "IEND"}

MAGIC = [  # (prefix, offset, type, description)
    (b"PK\x03\x04", 0, "zip", "ZIP archive (also .docx, .xlsx, .jar, .apk)"),
    (b"%PDF", 0, "pdf", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", 0, "png", "PNG image"),
    (b"\xff\xd8\xff", 0, "jpeg", "JPEG image"),
    (b"GIF8", 0, "gif", "GIF image"),
    (b"\x1f\x8b", 0, "gzip", "gzip-compressed data"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z", "7-Zip archive"),
    (b"Rar!", 0, "rar", "RAR archive"),
    (b"BZh", 0, "bzip2", "bzip2-compressed data"),
    (b"\x7fELF", 0, "elf", "Linux executable (ELF)"),
    (b"MZ", 0, "exe", "Windows executable (PE/MZ)"),
    (b"Salted__", 0, "openssl", "OpenSSL-encrypted data (salted)"),
    (b"-----BEGIN PGP", 0, "pgp", "PGP armoured message"),
    (b"\x85\x01\x0c", 0, "gpg", "GPG encrypted data"),
    (b"SQLite format 3", 0, "sqlite", "SQLite database"),
    (b"\x00\x00\x00\x18ftyp", 0, "mp4", "MP4 video"),
    (b"ID3", 0, "mp3", "MP3 audio"),
    (b"RIFF", 0, "riff", "RIFF container (WAV/AVI/WebP)"),
]


# ---------------------------------------------------------------- basics
def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 = constant, 8 = indistinguishable from random)."""
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).astype(float)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


def hexdump(data: bytes, limit: int = 256) -> list[dict]:
    """Rows of offset / hex / ASCII for the first ``limit`` bytes."""
    rows = []
    for i in range(0, min(len(data), limit), 16):
        chunk = data[i:i + 16]
        rows.append({"offset": f"{i:08x}", "hex": " ".join(f"{b:02x}" for b in chunk),
                     "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)})
    return rows


def describe(data: bytes, depth: int = 0) -> dict:
    """Identify a byte string: type, plain-language description, entropy and a verdict."""
    ent = entropy(data)
    for magic, off, kind, desc in MAGIC:
        if data[off:off + len(magic)] == magic:
            out = {"type": kind, "description": desc, "entropy": round(ent, 2)}
            if kind == "zip":
                names = re.findall(rb"PK\x03\x04.{26}", data[:65536], re.S)
                files = []
                for m in re.finditer(rb"PK\x03\x04", data[:1 << 20]):
                    try:
                        n, x = struct.unpack("<HH", data[m.start() + 26:m.start() + 30])
                        files.append(data[m.start() + 30:m.start() + 30 + n].decode("utf-8", "replace"))
                    except struct.error:
                        break
                if files:
                    out["contents"] = files[:20]
                del names
            out["meaning"] = f"A complete {desc.split(' (')[0]} is hidden here."
            return out
    pr = _printable_ratio(data)
    if pr > 0.95 and data:
        text = data.decode("utf-8", "replace")
        out = {"type": "text", "description": "Readable text", "entropy": round(ent, 2),
               "text": text[:2000], "meaning": "Plain text is hidden here: read it below."}
        stripped = re.sub(rb"\s+", b"", data)
        if depth == 0 and len(stripped) >= 16 and re.fullmatch(rb"[A-Za-z0-9+/=_-]+", stripped):
            try:
                dec = base64.b64decode(stripped + b"=" * (-len(stripped) % 4), validate=False)
                inner = describe(dec, depth + 1)
                out.update({"type": "base64", "description": "Base64-encoded data",
                            "decoded": {"size": len(dec), **inner},
                            "meaning": f"Base64 text that decodes to {len(dec):,} bytes of "
                                       f"{inner['description'].lower()}."})
            except (binascii.Error, ValueError):
                pass
        return out
    if ent >= 7.5:
        return {"type": "random", "description": "High-entropy data", "entropy": round(ent, 2),
                "meaning": "Indistinguishable from random: most likely encrypted or compressed. "
                           "It cannot be read without the key or the tool that made it."}
    if ent < 1.0:
        return {"type": "padding", "description": "Low-entropy filler", "entropy": round(ent, 2),
                "meaning": "Mostly repeated bytes, such as padding. Not obviously a payload."}
    return {"type": "binary", "description": "Unidentified binary data", "entropy": round(ent, 2),
            "meaning": "Structured binary data of no recognised type."}


# ---------------------------------------------------------------- anatomy
def anatomy(data: bytes) -> dict:
    """The file chunk by chunk, each labelled for the anatomy map."""
    chunks, off, trailing = [], len(PNG_SIG), 0
    if not data.startswith(PNG_SIG):
        return {"ok": False, "chunks": [], "trailing": 0, "size": len(data)}
    while off + 8 <= len(data):
        (length,) = struct.unpack(">I", data[off:off + 4])
        ctype = data[off + 4:off + 8].decode("ascii", "replace")
        end = off + 12 + length
        if end > len(data):
            chunks.append({"type": ctype, "offset": off, "length": length, "kind": "broken",
                           "note": "chunk runs past the end of the file"})
            break
        crc_ok = struct.unpack(">I", data[end - 4:end])[0] == (zlib.crc32(data[off + 4:end - 4]) & 0xFFFFFFFF)
        if ctype in CRITICAL:
            kind, note = "critical", {"IHDR": "header: size and colour type", "IDAT": "compressed pixels",
                                      "IEND": "end of image", "PLTE": "palette"}[ctype]
        elif ctype in TEXT_CHUNKS:
            kind = "suspicious" if length > TEXT_CHUNK_WARN_SIZE else "standard"
            note = "text metadata" + (" (oversized)" if kind == "suspicious" else "")
        elif ctype in KNOWN_CHUNKS:
            kind, note = "standard", "standard metadata"
        elif ctype in BENIGN_PRIVATE_CHUNKS and length <= BENIGN_PRIVATE_CHUNKS[ctype]:
            kind, note = "vendor", "known vendor chunk (harmless)"
        elif ctype == C2PA_CHUNK:
            kind, note = _c2pa_note(data, data[off + 8:off + 8 + length])
        else:
            kind, note = "suspicious", "non-standard chunk"
        if not crc_ok:
            kind, note = "suspicious", note + "; CRC mismatch"
        chunks.append({"type": ctype, "offset": off, "length": length, "kind": kind, "note": note, "crc_ok": crc_ok})
        off = end
        if ctype == "IEND":
            trailing = len(data) - off
            break
    # Merge runs of IDAT so the map stays readable.
    merged = []
    for c in chunks:
        if merged and c["type"] == "IDAT" and merged[-1]["type"] == "IDAT" and c["kind"] == merged[-1]["kind"]:
            merged[-1]["length"] += c["length"] + 12
            merged[-1]["count"] = merged[-1].get("count", 1) + 1
        else:
            merged.append(dict(c))
    return {"ok": True, "size": len(data), "trailing": trailing, "trailing_offset": len(data) - trailing,
            "chunks": merged}


def _c2pa_note(data: bytes, body: bytes) -> tuple[str, str]:
    """Anatomy kind and note for a caBX chunk: C2PA with its signature state, or suspicious."""
    manifest, why = c2pa_manifest(body)
    if manifest is None:
        return "suspicious", f"caBX chunk that is not a well-formed C2PA manifest ({why})"
    state, detail = signature_status(data)
    note = f"C2PA Content Credentials (signed provenance manifest); signature {state} ({detail})"
    thumbs = manifest["thumbnails"]
    if thumbs:
        note += "; thumbnail " + ", ".join(f"{t['label']} {size_text(t['size'])}" for t in thumbs)
        pixels = _idat_bytes(data)
        big = [t for t in thumbs if t["size"] > THUMBNAIL_NOTE_RATIO * pixels]
        if big:                          # a note for the analyst only: no flag, no score
            note += (f"; unusually large: {', '.join(t['label'] for t in big)} is bigger than the image's own "
                     f"compressed pixel data ({size_text(pixels)})")
    return "vendor", note


def _idat_bytes(data: bytes) -> int:
    """Total size of the IDAT chunks: the image's compressed pixel data."""
    total, off = 0, len(PNG_SIG)
    while off + 12 <= len(data):
        (length,) = struct.unpack(">I", data[off:off + 4])
        if data[off + 4:off + 8] == b"IDAT":
            total += length
        elif data[off + 4:off + 8] == b"IEND":
            break
        off += 12 + length
    return total


def _idat_after_stream(data: bytes) -> bytes:
    """Bytes after the end of the zlib stream in IDAT (empty for a pixel bomb or a broken file)."""
    if not data.startswith(PNG_SIG) or data[12:16] != b"IHDR" or pixel_bomb(data[:26], len(data)):
        return b""
    idats, off = [], len(PNG_SIG)
    while off + 12 <= len(data):
        (length,) = struct.unpack(">I", data[off:off + 4])
        ctype = data[off + 4:off + 8]
        if ctype == b"IDAT":
            idats.append(data[off + 8:off + 8 + length])
        if ctype == b"IEND":
            break
        off += 12 + length
    scan = idat_scan(data[16:29], idats) if idats else None
    return scan["after"] if scan and not scan["error"] else b""


def _thumbnail_payloads(data: bytes, start: int, length: int) -> list[dict]:
    """Bytes after the end marker of each thumbnail in a well-formed C2PA manifest."""
    body = data[start:start + length]
    manifest, _ = c2pa_manifest(body)
    out = []
    for t in (manifest or {}).get("thumbnails", []):
        blob = body[t["offset"]:t["offset"] + t["size"]]
        n = image_trailing(blob) or 0
        if n:
            out.append({"source": f"Bytes after C2PA thumbnail '{t['label']}'", "offset": start + t["offset"] + t["size"] - n,
                        "size": n, "flagged": True, "bytes": blob[-n:]})
    return out


# ---------------------------------------------------------------- pixels
def _channels(path) -> tuple[list[str], np.ndarray]:
    check_file(path)                              # a pixel bomb is refused before it is decoded
    with Image.open(path) as im:
        if im.mode in ("L", "LA", "1", "I", "I;16"):
            return ["Grey"], np.asarray(im.convert("L"))[..., None]
        return ["Red", "Green", "Blue"], np.asarray(im.convert("RGB"))


def bit_plane_png(path, channel: int = 0, bit: int = 0, max_side: int = 1600) -> bytes:
    """One bit of one channel as a black/white PNG (nearest-neighbour if downsized)."""
    names, arr = _channels(path)
    c = arr[..., min(channel, arr.shape[-1] - 1)]
    plane = (((c >> bit) & 1) * 255).astype(np.uint8)
    im = Image.fromarray(plane, "L")
    if max(im.size) > max_side:
        s = max_side / max(im.size)
        im = im.resize((max(1, int(im.width * s)), max(1, int(im.height * s))), Image.NEAREST)
    b = io.BytesIO()
    im.save(b, "PNG", optimize=True)
    return b.getvalue()


def plane_randomness(path) -> list[dict]:
    """How noise-like each channel's lowest bit is: share of neighbours that differ.

    A natural photo keeps structure in its lowest bit (neighbours often agree), so the
    share sits below 0.5; data hidden in it pushes the share towards 0.5 (pure noise).
    """
    names, arr = _channels(path)
    out = []
    for i, n in enumerate(names):
        p = (arr[..., i] & 1).astype(np.int8)
        diff = (np.abs(np.diff(p, axis=1)).mean() + np.abs(np.diff(p, axis=0)).mean()) / 2
        out.append({"channel": n, "index": i, "neighbour_change": round(float(diff), 3)})
    return out


def pair_histogram(path, channel: int = 0) -> dict:
    """Counts of each pixel value 0-255 for one channel, for the pairs-of-values view."""
    names, arr = _channels(path)
    c = arr[..., min(channel, arr.shape[-1] - 1)]
    h = np.bincount(c.ravel(), minlength=256)
    pairs = h.reshape(128, 2)
    nz = pairs.sum(1) > 10
    imbalance = float((np.abs(pairs[nz, 0] - pairs[nz, 1]) / pairs[nz].sum(1)).mean()) if nz.any() else 0.0
    return {"channel": names[min(channel, len(names) - 1)], "counts": h.tolist(), "pair_imbalance": round(imbalance, 4),
            "channels": names}


# ---------------------------------------------------------------- payloads
def lsb_stream(path, nbytes: int = 4096) -> bytes:
    """Lowest bits read in pixel order (R, G, B per pixel), packed MSB-first: how simple tools embed."""
    names, arr = _channels(path)
    bits = (arr.reshape(-1) & 1)[: nbytes * 8]
    return np.packbits(bits).tobytes()


def payloads(data: bytes, path=None) -> list[dict]:
    """Everything that could carry hidden bytes, carved and identified."""
    out = []
    a = anatomy(data)
    if a.get("trailing"):
        blob = data[a["trailing_offset"]:]
        out.append({"source": "Bytes after IEND", "offset": a["trailing_offset"], "size": len(blob),
                    "flagged": True, "bytes": blob})
    after = _idat_after_stream(data)
    if after:
        out.append({"source": "Bytes after the compressed image (IDAT)", "offset": None, "size": len(after),
                    "flagged": True, "bytes": after})
    for c in a.get("chunks", []):
        if c["type"] == C2PA_CHUNK and c["kind"] == "vendor":
            out += _thumbnail_payloads(data, c["offset"] + 8, c["length"])
        if c["kind"] != "suspicious" and c["type"] not in TEXT_CHUNKS:
            continue
        if c["type"] in CRITICAL:
            continue
        body = data[c["offset"] + 8:c["offset"] + 8 + c["length"]]
        label = f"'{c['type']}' chunk"
        if c["type"] in ("tEXt", "zTXt", "iTXt"):
            key, _, rest = body.partition(b"\x00")
            label = f"'{c['type']}' text chunk, key '{key.decode('latin-1')[:40]}'"
            if c["type"] == "zTXt" and rest[:1] == b"\x00":
                try:
                    rest = zlib.decompress(rest[1:])
                except zlib.error:
                    pass
            elif c["type"] == "iTXt":
                parts = rest.split(b"\x00", 4)
                if len(parts) == 5:
                    flag, rest = parts[0][:1], parts[4]
                    if flag == b"\x01":
                        try:
                            rest = zlib.decompress(rest)
                        except zlib.error:
                            pass
            body = rest
        out.append({"source": label, "offset": c["offset"], "size": len(body),
                    "flagged": c["kind"] == "suspicious", "bytes": body})
    if path is not None:
        try:
            blob = lsb_stream(path)
            out.append({"source": "Sequential LSB read (first 4 KB)", "offset": None, "size": len(blob),
                        "flagged": False, "bytes": blob,
                        "note": "The lowest bit of each colour value, in pixel order, as many simple tools embed. "
                                "Tools that scatter bits with a key, as NetSteg's own test data does, look random "
                                "here even when data is present."})
        except OSError:
            pass
    for i, p in enumerate(out):
        p["id"] = i
        p["identity"] = describe(p["bytes"])
        p["hex"] = hexdump(p["bytes"])
    return out


def public(p: dict) -> dict:
    """A payload record without its raw bytes (for JSON and templates)."""
    return {k: v for k, v in p.items() if k != "bytes"}


def size_text(n: int) -> str:
    return f"{n:,} bytes" if n < 1024 else f"{n / 1024:,.1f} KB"


def read(path) -> bytes:
    return Path(path).read_bytes()


def entropy_label(e: float) -> str:
    return "random-looking" if e >= 7.5 else "compressed or mixed" if e >= 6 else "structured" if e >= 3 else "repetitive"


__all__ = ["anatomy", "bit_plane_png", "plane_randomness", "pair_histogram", "payloads", "describe", "entropy",
           "hexdump", "public", "lsb_stream", "size_text", "entropy_label", "read", "math"]


DITHER_MIN_PM1 = 0.40        # share of neighbouring pixels exactly ±1 apart
DITHER_MAX_COLOURS = 0.02    # distinct colours per pixel: screens use few, photos many


def screen_dither(path, max_side: int = 1024) -> dict:
    """Does this look like a colour screen capture whose flat areas are dithered by ±1?

    Dithering (a dark terminal or a gradient rendered with noise to avoid banding) makes
    neighbouring pixels differ by exactly 1, the same fingerprint LSB hiding leaves, so
    SPA or RS can fire on a clean screenshot. Photos have many colours and wider
    differences; grayscale images are never classed as screen captures.
    Measured on a centre crop of at most ``max_side`` pixels a side.
    """
    out = {"screen_dither": False, "pm1_share": None, "colour_ratio": None}
    try:
        with Image.open(path) as im:
            im.load()
            if im.mode not in ("RGB", "RGBA", "P"):
                return out
            a = np.asarray(im.convert("RGB"), dtype=np.int16)
    except Exception:
        return out
    h, w = a.shape[:2]
    y0, x0 = max(0, (h - max_side) // 2), max(0, (w - max_side) // 2)
    a = a[y0:y0 + max_side, x0:x0 + max_side]
    if a.shape[0] < 16 or a.shape[1] < 16:
        return out
    if not (np.any(a[..., 0] != a[..., 1]) or np.any(a[..., 1] != a[..., 2])):
        return out                                            # grey stored as RGB
    d = np.abs(a[:, 1:] - a[:, :-1]).max(axis=2)
    pm1 = float(np.mean(d == 1))
    flat = a.reshape(-1, 3)
    colours = len(np.unique(flat[:, 0].astype(np.int32) << 16 | flat[:, 1].astype(np.int32) << 8 | flat[:, 2]))
    ratio = colours / flat.shape[0]
    out.update(pm1_share=round(pm1, 3), colour_ratio=round(ratio, 4),
               screen_dither=pm1 >= DITHER_MIN_PM1 and ratio <= DITHER_MAX_COLOURS)
    return out
