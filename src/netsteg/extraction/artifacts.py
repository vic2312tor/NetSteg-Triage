"""Write recovered PNGs and their provenance records (artifact record, docs/interfaces.md)."""
from __future__ import annotations

import csv
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path

from netsteg.extraction.http import HttpObject, extract_http
from netsteg.extraction.intake import sha256_file
from netsteg.extraction.png import is_png
from netsteg.extraction.smtp import MailPart, extract_smtp
from netsteg.extraction.tcp import reassemble


def png_size(data: bytes) -> tuple[int | None, int | None]:
    """Width and height from the IHDR chunk, if present."""
    if len(data) >= 24 and data[12:16] == b"IHDR":
        return struct.unpack(">II", data[16:24])
    return None, None


def looks_like_png(obj: HttpObject) -> bool:
    # Trust the bytes, not the label: a PNG served as application/octet-stream still counts.
    return is_png(obj.body) or (obj.content_type or "").lower().startswith("image/png")


def _base(artifact_id, pcap_sha256, s, protocol, src, dst, body, status, path, note):
    w, h = png_size(body)
    return {
        "artifact_id": artifact_id, "pcap_sha256": pcap_sha256, "stream_id": s.stream_id,
        "protocol": protocol, "src": src, "dst": dst,
        "first_seen": datetime.fromtimestamp(s.first_ts, timezone.utc).isoformat(timespec="milliseconds"),
        "size_bytes": len(body), "width": w, "height": h,
        "sha256": hashlib.sha256(body).hexdigest(), "status": status, "path": str(path),
        "discovered_by": protocol, "note": note,
    }


def extract_pngs(pcap: str | Path, out_dir: str | Path, pcap_sha256: str | None = None,
                 protocols=("http", "smtp")) -> list[dict]:
    """Rebuild TCP streams once, then recover every PNG sent over HTTP and/or SMTP."""
    pcap = Path(pcap)
    out = Path(out_dir)
    (out / "artifacts").mkdir(parents=True, exist_ok=True)
    pcap_sha256 = pcap_sha256 or sha256_file(pcap)
    streams = reassemble(pcap)
    records, notes = [], []

    def save(body):
        artifact_id = f"A-{len(records) + 1:06d}"
        path = out / "artifacts" / f"{artifact_id}.png"
        path.write_bytes(body)
        return artifact_id, path

    for s in streams:
        if "http" in protocols:
            for obj in extract_http(s):
                if not obj.body or not looks_like_png(obj):
                    continue
                aid, path = save(obj.body)
                r = _base(aid, pcap_sha256, s, "http", s.server, s.client, obj.body, obj.status, path, obj.note)
                r.update({"uri": obj.uri, "host": obj.host, "http_status": obj.status_code,
                          "transfer_encoding": obj.transfer_encoding, "content_encoding": obj.content_encoding,
                          "stream_gaps": len(s.s2c.gaps), "stream_conflicts": s.s2c.conflicts})
                records.append(r)
        if "smtp" in protocols:
            for part in extract_smtp(s):
                if part.note and not part.body:
                    notes.append({"stream_id": s.stream_id, "note": part.note})
                    continue
                if not (is_png(part.body) or part.content_type == "image/png"):
                    continue
                aid, path = save(part.body)
                r = _base(aid, pcap_sha256, s, "smtp", s.client, s.server, part.body, part.status, path, part.note)
                r.update({"mail_from": part.mail_from, "rcpt_to": part.rcpt_to, "subject": part.subject,
                          "filename": part.filename, "message_index": part.message_index,
                          "transfer_encoding": part.transfer_encoding,
                          "stream_gaps": len(s.c2s.gaps), "stream_conflicts": s.c2s.conflicts})
                records.append(r)
    with open(out / "artifacts.jsonl", "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    summary = {"pcap": str(pcap), "pcap_sha256": pcap_sha256, "streams": len(streams),
               "pngs": len(records),
               "by_protocol": {p: sum(r["protocol"] == p for r in records) for p in protocols},
               "by_status": {k: sum(r["status"] == k for r in records) for k in ("complete", "truncated", "corrupt")},
               "notes": notes,
               "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return records


def extract_http_pngs(pcap, out_dir, pcap_sha256=None) -> list[dict]:
    """HTTP only (kept for T-017 callers)."""
    return extract_pngs(pcap, out_dir, pcap_sha256, protocols=("http",))


def score_against_manifest(records: list[dict], manifest: str | Path, transfer_log: str | Path | None = None,
                           protocol: str | None = "http") -> dict:
    """RQ1 scoring: how many images sent over `protocol` were recovered byte-exact."""
    with open(manifest, newline="") as f:
        rows = [r for r in csv.DictReader(f) if protocol is None or r["protocol"] == protocol]
    if transfer_log:
        with open(transfer_log, newline="") as f:
            ok = {r["image_id"] for r in csv.DictReader(f) if r["status"] == "ok"}
        rows = [r for r in rows if r["image_id"] in ok]
    got = {r["sha256"] for r in records}
    exact = [r["image_id"] for r in rows if r["sha256"] in got]
    missed = [r["image_id"] for r in rows if r["sha256"] not in got]
    expected = {r["sha256"] for r in rows}
    spurious = [r["artifact_id"] for r in records if r["sha256"] not in expected]
    return {"sent": len(rows), "exact": len(exact), "missed": missed, "spurious": spurious}
