"""Evidence intake for PCAP files (WS1, task T-014; requirements FR-1, NFR-1, NFR-2, NFR-3).

Before any analysis, a capture is taken into custody:

1. Hash the original (SHA-256) and, if a reference hash is known, check it matches.
2. Copy it into the evidence store and confirm the copy is bit-identical.
3. Make the working copy read-only, so no later stage can change it.
4. Read basic capture metadata (format, link type, packet count, first/last packet time).
5. Write an intake record and append a line to the chain-of-custody log.

Everything later in the pipeline works on the copy; the original is never opened for writing.
This follows NIST SP 800-86 (work on copies, hash originals, record every step) and
ISO/IEC 27037 (integrity and chain of custody).
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import platform
import shutil
import stat
import struct
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from netsteg import __version__

CHUNK = 1024 * 1024

# Classic libpcap magic numbers -> (byte order, timestamp resolution in fractions of a second)
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),      # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),      # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # big-endian, nanoseconds
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
LINKTYPES = {0: "NULL", 1: "ETHERNET", 101: "RAW", 113: "LINUX_SLL", 276: "LINUX_SLL2"}
MAX_RECORD = 256 * 1024            # libpcap's largest snapshot length (MAXIMUM_SNAPLEN)
RECORD_FINDING = "malformed pcap record (possible evasion)"


def record_cap(snaplen: int) -> int:
    """Longest believable record: the capture's snaplen, or 256 KB if snaplen is 0 or larger.

    A record header is hostile input: its 32-bit length could ask for 4 GB.
    """
    return snaplen if 0 < snaplen <= MAX_RECORD else MAX_RECORD


def oversized_record(index: int, offset: int, incl: int, cap: int) -> str:
    return (f"{RECORD_FINDING}: record {index} at byte {offset} claims {incl} bytes, over the cap of "
            f"{cap} (snaplen, or 256 KB); the capture is not read past it")


class IntakeError(Exception):
    """Raised when evidence fails an integrity check. The run must stop."""


@dataclass
class CaptureInfo:
    format: str
    link_type: str | None = None
    snaplen: int | None = None
    packets: int | None = None
    first_packet_utc: str | None = None
    last_packet_utc: str | None = None
    truncated_tail: bool = False
    notes: list[str] = field(default_factory=list)


def sha256_file(path: Path) -> str:
    """Stream a file through SHA-256 (works for multi-GB captures)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def _utc(seconds: int, frac: int, resolution: int) -> str:
    ts = datetime.fromtimestamp(seconds + frac / resolution, tz=timezone.utc)
    return ts.isoformat(timespec="microseconds")


def read_capture_info(path: Path) -> CaptureInfo:
    """Read format and packet metadata without changing the file."""
    with open(path, "rb") as f:
        head = f.read(24)
        if head[:4] == PCAPNG_MAGIC:
            return CaptureInfo(format="pcapng", notes=["pcapng: packet metadata not parsed by intake"])
        if head[:4] not in PCAP_MAGIC or len(head) < 24:
            raise IntakeError(f"{path.name} is not a pcap or pcapng file")
        order, resolution = PCAP_MAGIC[head[:4]]
        _, _, _, _, snaplen, linktype = struct.unpack(order + "HHiIII", head[4:24])
        info = CaptureInfo(format="pcap", link_type=LINKTYPES.get(linktype, str(linktype)), snaplen=snaplen)
        cap = record_cap(snaplen)
        count, first, last = 0, None, None
        while True:
            offset = f.tell()
            rec = f.read(16)
            if not rec:
                break
            if len(rec) < 16:
                info.truncated_tail = True
                break
            sec, frac, incl, _orig = struct.unpack(order + "IIII", rec)
            if incl > cap:
                info.notes.append(oversized_record(count + 1, offset, incl, cap))
                break
            body = f.read(incl)
            if len(body) < incl:
                info.truncated_tail = True
                break
            count += 1
            if first is None:
                first = (sec, frac)
            last = (sec, frac)
        info.packets = count
        if first:
            info.first_packet_utc = _utc(*first, resolution)
            info.last_packet_utc = _utc(*last, resolution)
        if info.truncated_tail:
            info.notes.append("last packet record is incomplete (capture cut off mid-write)")
        return info


def _reference_hash(src: Path, expected: str | None) -> tuple[str | None, str | None]:
    """Use an explicit hash, else a sidecar '<file>.sha256' written at capture time."""
    if expected:
        return expected.strip().lower(), "provided"
    sidecar = src.with_name(src.name + ".sha256")
    if sidecar.exists():
        return sidecar.read_text().split()[0].lower(), str(sidecar.name)
    return None, None


def intake(src: str | Path, store: str | Path = "evidence", case: str = "lab",
           examiner: str | None = None, expected_sha256: str | None = None) -> dict:
    """Take a PCAP into custody. Returns the intake record (also written to disk)."""
    src = Path(src).resolve()
    if not src.is_file():
        raise IntakeError(f"no such file: {src}")
    received = datetime.now(timezone.utc).isoformat(timespec="seconds")

    original_hash = sha256_file(src)
    reference, reference_source = _reference_hash(src, expected_sha256)
    if reference and reference != original_hash:
        raise IntakeError(
            f"HASH MISMATCH for {src.name}: expected {reference} ({reference_source}), got {original_hash}. "
            "The file changed after capture; do not analyse it.")

    dest_dir = Path(store) / case / original_hash[:16]
    dest = dest_dir / src.name
    record_path = dest_dir / "intake.json"
    if record_path.exists():
        raise IntakeError(f"already in custody: {record_path} (same SHA-256). Use the existing copy.")
    dest_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    copy_hash = sha256_file(dest)
    if copy_hash != original_hash:
        dest.unlink()
        raise IntakeError("working copy does not match the original; copy discarded")
    os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)  # read-only: 0o444

    info = read_capture_info(dest)
    record = {
        "event": "intake",
        "case": case,
        "received_utc": received,
        "examiner": examiner or getpass.getuser(),
        "source_path": str(src),
        "working_copy": str(dest.resolve()),
        "size_bytes": src.stat().st_size,
        "sha256": original_hash,
        "reference_sha256": reference,
        "reference_source": reference_source,
        "hash_verified": bool(reference),
        "working_copy_read_only": True,
        "capture": asdict(info),
        "tool": {"netsteg": __version__, "python": sys.version.split()[0],
                 "platform": f"{platform.system()} {platform.machine()}"},
    }
    record_path.write_text(json.dumps(record, indent=2) + "\n")
    with open(Path(store) / "custody_log.jsonl", "a") as log:
        log.write(json.dumps({k: record[k] for k in
                              ("event", "received_utc", "examiner", "case", "sha256", "working_copy")}) + "\n")
    return record


def verify(record_path: str | Path) -> dict:
    """Re-hash a working copy and confirm it still matches its intake record (NFR-1)."""
    record = json.loads(Path(record_path).read_text())
    now_hash = sha256_file(Path(record["working_copy"]))
    result = {"working_copy": record["working_copy"], "sha256_at_intake": record["sha256"],
              "sha256_now": now_hash, "intact": now_hash == record["sha256"]}
    store = Path(record_path).parents[2]
    with open(store / "custody_log.jsonl", "a") as log:
        log.write(json.dumps({"event": "verify", "checked_utc":
                              datetime.now(timezone.utc).isoformat(timespec="seconds"),
                              "sha256": record["sha256"], "intact": result["intact"]}) + "\n")
    return result
