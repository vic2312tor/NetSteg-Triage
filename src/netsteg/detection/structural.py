"""Layer 1: PNG structural validator (owner: Owen Chokoza).

Flags data after IEND, unknown/private chunks, oversized text chunks, CRC errors.

This is the structural ("Layer 1") stego-triage check. It reads a PNG purely as
a sequence of chunks and reports anything that departs from a clean, ordinary
PNG, without decoding the image. It is designed to catch the structural stego
variants produced by T-010 (post-IEND payloads, private chunks, oversized tEXt).

Output follows the "Detection result" contract in docs/interfaces.md (section 3):

    {
      "artifact_id": "A-000137",
      "layer": "structural",
      "score": 1.0,
      "payload_estimate": null,
      "flags": ["data_after_iend"],
      "explanation": "1,204 bytes found after IEND chunk"
    }

NOTE: docs/interfaces.md gives only one flag example ("data_after_iend"). The
other flag strings below follow the same naming style and the method names in
section 1 (post_iend, private_chunk, large_text_chunk). These flag strings
should be confirmed with the interface owners before M1 sign-off, since field
names lock at M1.

Usage:
    python -m netsteg.detection.structural image.png
    python -m netsteg.detection.structural folder_of_pngs/

Or from code:
    from netsteg.detection.structural import validate_png
    result = validate_png("image.png", artifact_id="A-000137")
    print(result["score"], result["flags"])
"""

from __future__ import annotations

import os
import sys
import json
import struct
import zlib
from typing import List, Dict, Any, Optional

from netsteg.detection.c2pa_box import BadC2pa, C2PA_MAX_SIZE, image_trailing, parse as parse_c2pa  # noqa: F401

# The 8 bytes every PNG file must start with.
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

# Any tEXt / zTXt / iTXt chunk larger than this (bytes) is treated as suspicious.
# A normal text comment is short; T-010's "large tEXt" variant is not.
TEXT_CHUNK_WARN_SIZE = 2048

# Chunk types defined by the PNG spec (ISO/IEC 15948). Anything outside this set
# is "unknown"; if its first letter is lowercase it is a private/ancillary chunk.
KNOWN_CHUNKS = {
    "IHDR", "PLTE", "IDAT", "IEND",          # critical
    "tRNS", "cHRM", "gAMA", "iCCP", "sBIT",  # ancillary, standard
    "sRGB", "tEXt", "zTXt", "iTXt", "bKGD",
    "hIST", "pHYs", "sPLT", "tIME", "eXIf",
    # PNG Third Edition (W3C, 2025): colour-space / HDR metadata and APNG animation.
    "cICP", "mDCV", "cLLI", "acTL", "fcTL", "fdAT",
}

# Widely used vendor chunks with a known, harmless purpose, and the largest size they
# legitimately take. Within the cap they are not flagged (every macOS screenshot carries
# iDOT); a larger one is still flagged, so a familiar name cannot hide a payload.
BENIGN_PRIVATE_CHUNKS = {
    "iDOT": 64,   # Apple: parallel-decoding hints, written into macOS/iOS screenshots (28 bytes)
    "vpAg": 9,    # ImageMagick: virtual page size
    "caNv": 16,   # ImageMagick: canvas geometry
    "orNT": 1,    # ImageMagick: orientation
}

# C2PA Content Credentials ("caBX"): a signed provenance manifest that cameras, phones,
# Adobe tools and AI image services now embed. Only a chunk that parses completely as one
# C2PA manifest store (detection.c2pa_box: box sizes adding up exactly, the claim, its
# signature and well-formed assertions, nothing to spare) is not flagged. Anything else
# named caBX is a private chunk. Thumbnails inside the manifest are checked as images.
C2PA_CHUNK = "caBX"


def c2pa_manifest(body: bytes) -> tuple[Optional[dict], str]:
    """(parsed manifest, "") for a well-formed caBX body, else (None, why it was rejected)."""
    try:
        return parse_c2pa(body), ""
    except BadC2pa as exc:
        return None, str(exc)


def is_c2pa_manifest(body: bytes) -> bool:
    """True if a caBX chunk body is exactly one well-formed C2PA manifest store."""
    return c2pa_manifest(body)[0] is not None


TEXT_CHUNKS = {"tEXt", "zTXt", "iTXt"}

# Text in total, across every tEXt, zTXt and iTXt chunk, counted as stored (chunk length,
# the same basis as TEXT_CHUNK_WARN_SIZE): forty small chunks hold as much as one large
# one. Stored, not decompressed, because ImageMagick keeps EXIF as a hex "Raw profile type
# exif" zTXt chunk that doubles when inflated. Measured on 2,086 files (screenshot-set,
# demo-sweep, the demo capture, 2,000 clean covers): the largest clean total was 472 bytes.
TEXT_TOTAL_LIMIT = 8192
# Compressed text is still inflated, to catch a decompression bomb, but never past this
# much per file: text inflating beyond it is reported as a bomb.
TEXT_INFLATE_CAP = 8 * 1024 * 1024


def inflate_capped(data: bytes, cap: int) -> tuple[bytes, bool]:
    """(up to ``cap`` bytes of zlib-inflated ``data``, True if there was more). Raises zlib.error."""
    d = zlib.decompressobj()
    out = d.decompress(data, cap + 1)
    return out[:cap], len(out) > cap or bool(d.unconsumed_tail)


def text_chunk_text(chunk_type: str, body: bytes, cap: int) -> tuple[bytes, bytes, bool, int]:
    """(keyword, text, truncated, stored length) of a tEXt/zTXt/iTXt chunk.

    Compressed text is inflated to at most ``cap`` bytes; damaged compressed text is
    returned as stored. iTXt is: keyword NUL, compression flag, compression method,
    language NUL, translated keyword NUL, text.
    """
    key, _sep, rest = body.partition(b"\x00")
    stored = rest
    try:
        if chunk_type == "zTXt" and rest[:1] == b"\x00":
            stored = rest[1:]
            text, more = inflate_capped(stored, cap)
            return key, text, more, len(stored)
        if chunk_type == "iTXt" and len(rest) >= 2:
            fields = rest[2:].split(b"\x00", 2)
            if len(fields) == 3:
                stored = fields[2]
                if rest[:2] == b"\x01\x00":
                    text, more = inflate_capped(stored, cap)
                    return key, text, more, len(stored)
    except zlib.error:
        pass
    return key, stored, False, len(stored)


def text_size(chunk_type: str, body: bytes, cap: int) -> int:
    """Bytes a text chunk holds with compressed text counted inflated (text at most cap, + 1 if more)."""
    _key, text, more, stored = text_chunk_text(chunk_type, body, cap)
    return len(body) - stored + len(text) + more


def text_totals(data: bytes) -> dict:
    """Text chunks of a PNG: count, stored bytes, and inflated bytes (capped at TEXT_INFLATE_CAP + 1)."""
    out, off = {"chunks": 0, "stored": 0, "inflated": 0}, len(PNG_SIGNATURE)
    while off + 12 <= len(data):
        (length,) = struct.unpack(">I", data[off:off + 4])
        ctype = data[off + 4:off + 8].decode("ascii", "replace")
        if ctype in TEXT_CHUNKS:
            out["chunks"] += 1
            out["stored"] += length
            if out["inflated"] <= TEXT_INFLATE_CAP:
                out["inflated"] += text_size(ctype, data[off + 8:off + 8 + length], TEXT_INFLATE_CAP - out["inflated"])
        if ctype == "IEND":
            break
        off += 12 + length
    return out

# Flag strings this layer can emit (see NOTE in the module docstring).
FLAG_DATA_AFTER_IEND = "data_after_iend"
FLAG_PRIVATE_CHUNK = "private_chunk"
FLAG_UNKNOWN_CHUNK = "unknown_chunk"
FLAG_LARGE_TEXT_CHUNK = "large_text_chunk"
FLAG_LARGE_TEXT_TOTAL = "large_text_total"
FLAG_CRC_ERROR = "crc_error"
FLAG_BAD_SIGNATURE = "bad_signature"
FLAG_MALFORMED = "malformed"
FLAG_PIXEL_BOMB = "pixel_bomb"
FLAG_THUMBNAIL_TRAILING = "thumbnail_trailing_data"
FLAG_IDAT_TRAILING = "idat_trailing_data"
IDAT_FINDING = "data after the end of the compressed image"
# A pixel bomb alone is a warning, not proof of hidden data: fusion counts a structural
# score from its fire point up to (not including) 1.0 as at least Medium.
PIXEL_BOMB_SCORE = 0.6


def _crc(chunk_type: bytes, chunk_data: bytes) -> int:
    """The CRC-32 a PNG chunk should carry, over its type + data."""
    return zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF


def validate_png(path: str, artifact_id: Optional[str] = None) -> Dict[str, Any]:
    """Read one PNG as a chunk stream and return a Detection result dict.

    The dict matches docs/interfaces.md section 3. `score` is 1.0 if anything
    irregular is found, else 0.0. `payload_estimate` is always null for the
    structural layer (it detects, it does not size the payload).
    """
    # Collect (flag, human-readable detail) pairs as we go.
    findings: List[tuple] = []

    def add(flag: str, detail: str) -> None:
        findings.append((flag, detail))

    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        add(FLAG_MALFORMED, f"could not read file: {exc}")
        return _result(path, artifact_id, findings)

    # 1. Signature.
    if not data.startswith(PNG_SIGNATURE):
        add(FLAG_BAD_SIGNATURE, "first 8 bytes are not a PNG header")
        return _result(path, artifact_id, findings)

    offset = len(PNG_SIGNATURE)
    seen_iend = False
    seen_ihdr = False
    idat_count = 0
    idats: List[bytes] = []
    text_stored = text_inflated = text_chunks = 0

    # 2. Walk the chunks.
    while offset < len(data):
        # Each chunk is: 4-byte length, 4-byte type, <length> bytes data, 4-byte CRC.
        if offset + 8 > len(data):
            add(FLAG_MALFORMED, f"truncated chunk header at byte {offset}")
            break

        (length,) = struct.unpack(">I", data[offset:offset + 4])
        chunk_type_bytes = data[offset + 4:offset + 8]
        chunk_type = chunk_type_bytes.decode("ascii", errors="replace")

        data_start = offset + 8
        data_end = data_start + length
        crc_end = data_end + 4

        if crc_end > len(data):
            add(FLAG_MALFORMED,
                f"chunk '{chunk_type}' claims {length} bytes but the file ends early")
            break

        chunk_data = data[data_start:data_end]
        (stored_crc,) = struct.unpack(">I", data[data_end:crc_end])
        expected_crc = _crc(chunk_type_bytes, chunk_data)

        # --- checks on this chunk ---

        if stored_crc != expected_crc:
            add(FLAG_CRC_ERROR,
                f"CRC mismatch in chunk '{chunk_type}' at byte {offset} "
                f"(stored {stored_crc:#010x}, expected {expected_crc:#010x})")

        if chunk_type == "IHDR":
            seen_ihdr = True
            if offset != len(PNG_SIGNATURE):
                add(FLAG_MALFORMED, "IHDR is not the first chunk")

        if chunk_type == "IDAT":
            idat_count += 1
            idats.append(chunk_data)

        if chunk_type in TEXT_CHUNKS and length > TEXT_CHUNK_WARN_SIZE:
            add(FLAG_LARGE_TEXT_CHUNK,
                f"oversized {chunk_type} chunk: {length} bytes "
                f"(over {TEXT_CHUNK_WARN_SIZE})")
        if chunk_type in TEXT_CHUNKS:
            text_chunks += 1
            text_stored += length
            if text_inflated <= TEXT_INFLATE_CAP:
                text_inflated += text_size(chunk_type, chunk_data, TEXT_INFLATE_CAP - text_inflated)

        benign_cap = BENIGN_PRIVATE_CHUNKS.get(chunk_type)
        c2pa, c2pa_why = c2pa_manifest(chunk_data) if chunk_type == C2PA_CHUNK else (None, "")
        if c2pa:
            _check_thumbnails(c2pa, chunk_data, add)
        if chunk_type not in KNOWN_CHUNKS and not c2pa and not (benign_cap is not None and length <= benign_cap):
            # Private / ancillary chunks have a lowercase first letter.
            if benign_cap is not None:
                add(FLAG_PRIVATE_CHUNK,
                    f"chunk '{chunk_type}' is {length} bytes; this vendor chunk is normally at most "
                    f"{benign_cap} bytes (at byte {offset})")
            elif chunk_type[:1].islower():
                add(FLAG_PRIVATE_CHUNK,
                    f"private/ancillary chunk '{chunk_type}' ({length} bytes) at byte {offset}"
                    + (f": not a well-formed C2PA manifest ({c2pa_why})" if c2pa_why else ""))
            else:
                add(FLAG_UNKNOWN_CHUNK,
                    f"unknown chunk '{chunk_type}' ({length} bytes) at byte {offset}")

        if chunk_type == "IEND":
            seen_iend = True
            # Anything after IEND's CRC is trailing data — the classic
            # post-IEND stego variant.
            trailing = len(data) - crc_end
            if trailing > 0:
                add(FLAG_DATA_AFTER_IEND,
                    f"{trailing:,} bytes found after IEND chunk")
            break

        offset = crc_end

    # 3. Structural sanity checks.
    if not seen_ihdr:
        add(FLAG_MALFORMED, "no IHDR chunk found")
    if idat_count == 0:
        add(FLAG_MALFORMED, "no IDAT (image data) chunk found")
    if not seen_iend:
        add(FLAG_MALFORMED, "no IEND chunk found (file may be truncated)")

    if text_stored > TEXT_TOTAL_LIMIT:
        add(FLAG_LARGE_TEXT_TOTAL,
            f"text chunks hold {text_stored:,} bytes in total as stored, across {text_chunks} chunk(s) "
            f"(over {TEXT_TOTAL_LIMIT:,})")
    if text_inflated > TEXT_INFLATE_CAP:
        add(FLAG_LARGE_TEXT_TOTAL,
            f"compressed text decompresses to more than {TEXT_INFLATE_CAP:,} bytes (decompression bomb)")

    # 4. Pixel bomb: far more pixels than the file can honestly hold (read from IHDR only).
    from netsteg.detection.pixels import FINDING as PIXEL_BOMB, pixel_bomb
    reason = pixel_bomb(data[:26], len(data))
    if reason:
        add(FLAG_PIXEL_BOMB, f"{PIXEL_BOMB}: {reason}")
    # 5. Image data: exactly what the header needs, nothing after the zlib stream (a bomb is
    #    already reported and would take too long to inflate).
    elif seen_ihdr and idats and data[12:16] == b"IHDR":
        flag_detail = idat_extent(data[16:29], idats)
        if flag_detail:
            add(*flag_detail)
    return _result(path, artifact_id, findings)


# Adam7 passes: (first column, first row, column step, row step).
_ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))
_DEPTHS = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
_STEP = 1 << 20                     # inflate at most 1 MB at a time; the output is counted, never kept


def expected_image_bytes(ihdr: bytes) -> Optional[int]:
    """Decompressed size the IHDR implies: rows x (row bytes + filter byte), per Adam7 pass if interlaced.

    None if the header is not one the PNG spec allows (the decoder reports that).
    """
    if len(ihdr) < 13:
        return None
    w, h, depth, colour, _comp, _filt, interlace = struct.unpack(">IIBBBBB", ihdr[:13])
    if depth not in _DEPTHS.get(colour, ()) or interlace > 1 or not w or not h:
        return None
    bits = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[colour] * depth

    def size(pw: int, ph: int) -> int:
        return ph * ((pw * bits + 7) // 8 + 1) if pw and ph else 0
    if not interlace:
        return size(w, h)
    return sum(size(max(0, (w - x0 + dx - 1) // dx), max(0, (h - y0 + dy - 1) // dy)) for x0, y0, dx, dy in _ADAM7)


def idat_scan(ihdr: bytes, idats: List[bytes]) -> Optional[dict]:
    """Inflate the IDAT data within budget: expected and produced sizes, the bytes after the stream.

    Inflates in 1 MB steps, counting and discarding the output, and stops one byte past
    the expected size, so a zlib bomb costs at most the image's own size in time and
    1 MB of memory. None if the header is not a valid PNG header.
    """
    expected = expected_image_bytes(ihdr)
    if expected is None:
        return None
    d = zlib.decompressobj()
    out = {"expected": expected, "produced": 0, "after": b"", "error": None, "complete": False}
    after: List[bytes] = []
    try:
        for body in idats:
            if d.eof:
                after.append(body)
                continue
            buf = body
            while buf and not d.eof and out["produced"] <= expected:
                out["produced"] += len(d.decompress(buf, min(_STEP, expected + 1 - out["produced"])))
                buf = d.unconsumed_tail
            if out["produced"] > expected:
                break
            if d.eof:
                after.append(d.unused_data)
    except zlib.error as exc:
        out["error"] = str(exc)
    out["after"] = b"".join(after)
    out["complete"] = d.eof
    return out


def idat_extent(ihdr: bytes, idats: List[bytes]) -> Optional[tuple]:
    """(flag, detail) if the IDAT data is not exactly one zlib stream of the expected size, else None."""
    scan = idat_scan(ihdr, idats)
    if scan is None:
        return None
    expected, produced = scan["expected"], scan["produced"]
    if scan["error"]:
        return FLAG_MALFORMED, f"image data (IDAT) is not a valid zlib stream ({scan['error']})"
    if produced > expected:
        return (FLAG_IDAT_TRAILING, f"{IDAT_FINDING}: the image data decompresses to more than the "
                                    f"{expected:,} bytes its {_header_text(ihdr)} needs")
    if scan["after"]:
        return FLAG_IDAT_TRAILING, f"{IDAT_FINDING}: {len(scan['after']):,} bytes after the zlib stream in IDAT"
    if not scan["complete"] or produced < expected:
        return FLAG_MALFORMED, (f"image data (IDAT) ends early: {produced:,} of the {expected:,} bytes its "
                                f"{_header_text(ihdr)} needs")
    return None


def _header_text(ihdr: bytes) -> str:
    w, h, depth, colour, _c, _f, interlace = struct.unpack(">IIBBBBB", ihdr[:13])
    return (f"{w}x{h} header (bit depth {depth}, colour type {colour}"
            + (", interlaced" if interlace else "") + ")")


def _check_thumbnails(manifest: dict, body: bytes, add) -> None:
    """C2PA thumbnails are images too: bytes after their own end marker are hidden data."""
    for t in manifest["thumbnails"]:
        blob = body[t["offset"]:t["offset"] + t["size"]]
        trailing = image_trailing(blob)
        if trailing:
            add(FLAG_THUMBNAIL_TRAILING,
                f"C2PA thumbnail '{t['label']}' ({t['size']:,} bytes) has {trailing:,} bytes after its end marker")
        elif trailing is None and t["media_type"] in ("image/png", "image/jpeg"):
            add(FLAG_MALFORMED, f"C2PA thumbnail '{t['label']}' is not a readable {t['media_type']} image")


def _result(path: str, artifact_id: Optional[str], findings: List[tuple]) -> Dict[str, Any]:
    """Assemble the Detection result dict from the collected findings."""
    # If no artifact_id was supplied, fall back to the file's base name so the
    # field is never empty. Real runs pass the id from the Artifact record.
    if artifact_id is None:
        artifact_id = os.path.splitext(os.path.basename(path))[0]

    flags = [flag for flag, _detail in findings]
    # De-duplicate while keeping order (e.g. several private chunks → one flag).
    seen = set()
    unique_flags = []
    for flag in flags:
        if flag not in seen:
            seen.add(flag)
            unique_flags.append(flag)

    if findings:
        explanation = "; ".join(detail for _flag, detail in findings)
        score = PIXEL_BOMB_SCORE if unique_flags == [FLAG_PIXEL_BOMB] else 1.0
    else:
        explanation = "no structural anomalies found"
        score = 0.0

    return {
        "artifact_id": artifact_id,
        "layer": "structural",
        "score": score,
        "payload_estimate": None,   # structural layer does not estimate payload size
        "flags": unique_flags,
        "explanation": explanation,
    }


def _iter_pngs(target: str):
    """Yield PNG paths from a file or (recursively) a folder."""
    if os.path.isdir(target):
        for root, _dirs, files in os.walk(target):
            for name in sorted(files):
                if name.lower().endswith(".png"):
                    yield os.path.join(root, name)
    else:
        yield target


def main(argv: List[str]) -> int:
    if len(argv) < 1:
        print("usage: python -m netsteg.detection.structural <file-or-folder.png> [--json]")
        return 2

    args = [a for a in argv if not a.startswith("--")]
    target = args[0]
    results = [validate_png(p) for p in _iter_pngs(target)]

    if not results:
        print(f"no PNG files found at: {target!r}")
        return 2

    flagged = [r for r in results if r["score"] > 0.0]

    if "--json" in argv:
        # Machine-readable: exactly the Detection result records.
        print(json.dumps(results, indent=2))
    else:
        # Human-readable summary.
        # File names and chunk types come from the evidence: printed through safe_text.clean,
        # so an escape sequence in either cannot recolour or clear the terminal.
        from netsteg.safe_text import clean
        for r in results:
            status = "FLAGGED" if r["score"] > 0.0 else "clean"
            print(f"[{status}] {clean(r['artifact_id'])}  flags={r['flags']}")
            if r["score"] > 0.0:
                print(f"    {clean(r['explanation'], None)}")
        print(f"\n{len(flagged)} of {len(results)} file(s) flagged.")

    # Exit non-zero if anything was flagged, so automated checks can react.
    return 1 if flagged else 0


if __name__ == "__main__":
    # When run as a plain script (python structural.py ...), argv[0] is the
    # script name, so pass everything after it.
    raise SystemExit(main(sys.argv[1:]))
