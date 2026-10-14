"""Layer 1: PNG structural validator (owner: Owen Chokoza).

Flags data after IEND, unknown/private chunks, oversized text chunks, CRC errors.

This is the structural ("Layer 1") stego-triage check. It reads a PNG purely as
a sequence of chunks and reports anything that departs from a clean, ordinary
PNG, without decoding the image. It is designed to catch the structural stego
variants produced by T-010 (post-IEND payloads, private chunks, oversized tEXt).

Usage:
    python -m netsteg.detection.structural image.png
    python -m netsteg.detection.structural folder_of_pngs/

Or from code:
    from netsteg.detection.structural import validate_png
    report = validate_png("image.png")
    print(report.flagged, report.findings)
"""

from __future__ import annotations

import os
import sys
import json
import struct
import zlib
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any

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
}

TEXT_CHUNKS = {"tEXt", "zTXt", "iTXt"}


@dataclass
class Report:
    """The result for one PNG file."""
    path: str
    flagged: bool = False
    findings: List[str] = field(default_factory=list)
    chunks: List[Dict[str, Any]] = field(default_factory=list)
    error: str = ""

    def flag(self, message: str) -> None:
        self.flagged = True
        self.findings.append(message)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _crc(chunk_type: bytes, chunk_data: bytes) -> int:
    """The CRC-32 a PNG chunk should carry, over its type + data."""
    return zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF


def validate_png(path: str) -> Report:
    """Read one PNG as a chunk stream and report anything irregular."""
    report = Report(path=path)

    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        report.error = f"could not read file: {exc}"
        report.flag(report.error)
        return report

    # 1. Signature.
    if not data.startswith(PNG_SIGNATURE):
        report.flag("bad PNG signature (first 8 bytes are not a PNG header)")
        return report

    offset = len(PNG_SIGNATURE)
    seen_iend = False
    seen_ihdr = False
    idat_count = 0

    # 2. Walk the chunks.
    while offset < len(data):
        # Each chunk is: 4-byte length, 4-byte type, <length> bytes data, 4-byte CRC.
        if offset + 8 > len(data):
            report.flag(f"truncated chunk header at byte {offset}")
            break

        (length,) = struct.unpack(">I", data[offset:offset + 4])
        chunk_type_bytes = data[offset + 4:offset + 8]
        chunk_type = chunk_type_bytes.decode("ascii", errors="replace")

        data_start = offset + 8
        data_end = data_start + length
        crc_end = data_end + 4

        if crc_end > len(data):
            report.flag(
                f"chunk '{chunk_type}' claims {length} bytes but the file ends early"
            )
            break

        chunk_data = data[data_start:data_end]
        (stored_crc,) = struct.unpack(">I", data[data_end:crc_end])
        expected_crc = _crc(chunk_type_bytes, chunk_data)
        crc_ok = (stored_crc == expected_crc)

        report.chunks.append({
            "type": chunk_type,
            "length": length,
            "offset": offset,
            "crc_ok": crc_ok,
        })

        # --- checks on this chunk ---

        if not crc_ok:
            report.flag(
                f"CRC mismatch in chunk '{chunk_type}' at byte {offset} "
                f"(stored {stored_crc:#010x}, expected {expected_crc:#010x})"
            )

        if chunk_type == "IHDR":
            seen_ihdr = True
            if offset != len(PNG_SIGNATURE):
                report.flag("IHDR is not the first chunk")

        if chunk_type == "IDAT":
            idat_count += 1

        if chunk_type in TEXT_CHUNKS and length > TEXT_CHUNK_WARN_SIZE:
            report.flag(
                f"oversized {chunk_type} chunk: {length} bytes "
                f"(over {TEXT_CHUNK_WARN_SIZE}); possible hidden payload"
            )

        if chunk_type not in KNOWN_CHUNKS:
            # Private / ancillary chunks have a lowercase first letter.
            kind = "private/ancillary" if chunk_type[:1].islower() else "unknown"
            report.flag(
                f"{kind} chunk '{chunk_type}' ({length} bytes) at byte {offset}"
            )

        if chunk_type == "IEND":
            seen_iend = True
            # 3. Anything after IEND's CRC is trailing data — the classic
            #    post-IEND stego variant.
            trailing = len(data) - crc_end
            if trailing > 0:
                report.flag(
                    f"{trailing} bytes of data found after IEND; "
                    f"possible hidden payload"
                )
            break

        offset = crc_end

    # 4. Structural sanity checks.
    if not seen_ihdr:
        report.flag("no IHDR chunk found")
    if idat_count == 0:
        report.flag("no IDAT (image data) chunk found")
    if not seen_iend:
        report.flag("no IEND chunk found (file may be truncated)")

    return report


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
        print("usage: python -m netsteg.detection.structural <file-or-folder.png>")
        return 2

    target = argv[0]
    reports = [validate_png(p) for p in _iter_pngs(target)]

    if not reports:
        print(f"no PNG files found at: {target}")
        return 2

    # Human-readable summary.
    flagged = [r for r in reports if r.flagged]
    for r in reports:
        status = "FLAGGED" if r.flagged else "clean"
        print(f"[{status}] {r.path}")
        for finding in r.findings:
            print(f"    - {finding}")

    print(f"\n{len(flagged)} of {len(reports)} file(s) flagged.")

    # Machine-readable output, so later tasks (and T-004's score format) can
    # consume it. Written next to nothing for now — just printed as JSON.
    if "--json" in argv:
        print(json.dumps([r.to_dict() for r in reports], indent=2))

    # Exit non-zero if anything was flagged, so automated checks can react.
    return 1 if flagged else 0


if __name__ == "__main__":
    # When run as a plain script (python structural.py ...), argv[0] is the
    # script name, so pass everything after it.
    raise SystemExit(main(sys.argv[1:]))
