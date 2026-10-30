"""Write recovered PNGs and their provenance records (artifact record, docs/interfaces.md)."""
from __future__ import annotations

import csv
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path

from netsteg.extraction.carver import carve, validate_png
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


SEVERITY = {"complete": 0, "truncated": 1, "corrupt": 2}


def extract_pngs(pcap: str | Path, out_dir: str | Path, pcap_sha256: str | None = None,
                 protocols=("http", "smtp", "carve")) -> list[dict]:
    """Rebuild TCP streams once, recover PNGs over HTTP/SMTP, then signature-carve every stream.

    Every artifact passes the same validation gate. A carved image that the protocol
    path already recovered from the same stream is not duplicated: the existing
    record gains "carver" in also_found_by.
    """
    pcap = Path(pcap)
    out = Path(out_dir)
    (out / "artifacts").mkdir(parents=True, exist_ok=True)
    pcap_sha256 = pcap_sha256 or sha256_file(pcap)
    streams = reassemble(pcap)
    records, notes = [], []
    bodies = {}   # artifact_id -> bytes, for de-duplication against carved data

    def save(body):
        artifact_id = f"A-{len(records) + 1:06d}"
        path = out / "artifacts" / f"{artifact_id}.png"
        path.write_bytes(body)
        bodies[artifact_id] = body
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
        if "carve" in protocols:
            for direction, d in (("s2c", s.s2c), ("c2s", s.c2s)):
                src, dst = (s.server, s.client) if direction == "s2c" else (s.client, s.server)
                for run_offset, run in d.runs:
                    for off, data, walk in carve(run):
                        known = [r for r in records if r["stream_id"] == s.stream_id
                                 and bodies[r["artifact_id"]].startswith(data)]
                        tag = "carver"
                        if not known and walk.status != "complete":
                            # A broken carve (e.g. a PNG seen through gzip stored blocks or chunk
                            # framing) whose signature + IHDR (first 33 bytes) match an image the
                            # protocol path already recovered from this stream is a fragment of it.
                            known = [r for r in records if r["stream_id"] == s.stream_id
                                     and r["discovered_by"] != "carver"
                                     and bodies[r["artifact_id"]][:33] == data[:33]]
                            tag = "carver-fragment"
                        if known:
                            for r in known:
                                if tag not in r.setdefault("also_found_by", []):
                                    r["also_found_by"].append(tag)
                            continue
                        aid, path = save(data)
                        r = _base(aid, pcap_sha256, s, "tcp", src, dst, data, walk.status, path, walk.note)
                        r.update({"discovered_by": "carver", "stream_offset": run_offset + off,
                                  "direction": direction,
                                  "stream_gaps": len(d.gaps), "stream_conflicts": d.conflicts})
                        records.append(r)
    # Validation gate: same checks for every artifact, whichever path found it.
    for r in records:
        v = validate_png(bodies[r["artifact_id"]])
        r["validation"] = v.as_dict()
        r["transfer_status"] = r["status"]
        if SEVERITY[v.status] > SEVERITY[r["status"]]:
            r["status"] = v.status
            r["note"] = "; ".join(x for x in (r["note"], v.note) if x)
    with open(out / "artifacts.jsonl", "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    summary = {"pcap": str(pcap), "pcap_sha256": pcap_sha256, "streams": len(streams),
               "pngs": len(records),
               "by_discovery": {p: sum(r["discovered_by"] == p for r in records) for p in ("http", "smtp", "carver")},
               "carver_confirmed": sum("carver" in r.get("also_found_by", []) for r in records),
               "by_status": {k: sum(r["status"] == k for r in records) for k in ("complete", "truncated", "corrupt")},
               "notes": notes,
               "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return records


def extract_http_pngs(pcap, out_dir, pcap_sha256=None) -> list[dict]:
    """HTTP only (kept for T-017 callers)."""
    return extract_pngs(pcap, out_dir, pcap_sha256, protocols=("http",))


def carve_only(pcap, out_dir, pcap_sha256=None) -> list[dict]:
    """Signature carving alone (condition C3 comparison)."""
    return extract_pngs(pcap, out_dir, pcap_sha256, protocols=("carve",))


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
