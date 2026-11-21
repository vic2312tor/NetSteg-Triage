"""Write recovered PNGs and their provenance records (artifact record, docs/interfaces.md)."""
from __future__ import annotations

import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path

from netsteg.extraction.carver import carve, validate_png
from netsteg.extraction.ftp import extract_ftp
from netsteg.extraction.http import HttpObject, extract_http, extract_http_uploads
from netsteg.extraction.intake import sha256_file
from netsteg.extraction.png import is_png
from netsteg.extraction.provenance import match_manifest, score_against_manifest
from netsteg.extraction.smb import extract_smb
from netsteg.extraction.smtp import extract_smtp
from netsteg.extraction.tcp import OVERLAP_POLICY, reassemble

__all__ = ["extract_pngs", "extract_http_pngs", "carve_only",
           "match_manifest", "score_against_manifest", "png_size", "looks_like_png"]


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


def _alternates(d, j: int, carved: list):
    """Candidate images carved from the "last copy wins" version of run ``j`` of direction ``d`` that a
    conflicting overlap touches and that overlap an image carved from the first-copy run
    (``carved``: (start, end, artifact_id) in stream offsets). Yields (stream offset, bytes, walk)."""
    run_offset, alt_run = d.last_runs[j]
    end = run_offset + len(alt_run)
    conflicts = [(o, o + n) for o, n in d.conflict_ranges if run_offset <= o < end]
    for off, data, walk in carve(alt_run):
        lo, hi = run_offset + off, run_offset + off + len(data)
        hit = [(st, en) for st, en, _ in carved if st < hi and lo < en]
        if any(cs < min(hi, en) and max(lo, st) < ce for st, en in hit for cs, ce in conflicts):
            yield lo, data, walk


SEVERITY = {"complete": 0, "truncated": 1, "corrupt": 2}
ALL_PROTOCOLS = ("http", "smtp", "ftp", "smb", "carve")


def extract_pngs(pcap: str | Path, out_dir: str | Path, pcap_sha256: str | None = None,
                 protocols=ALL_PROTOCOLS) -> list[dict]:
    """Rebuild TCP streams once, recover PNGs over HTTP/SMTP/FTP/SMB, then signature-carve every stream.

    Every artifact passes the same validation gate. A carved image that the protocol
    path already recovered from the same stream is not duplicated: the existing
    record gains "carver" in also_found_by.

    Hostile or malformed framing (HTTP lengths, FTP numbers) and unreadable sessions
    are recorded per stream in ``summary.json`` under ``notes``; extraction goes on.
    """
    pcap = Path(pcap)
    out = Path(out_dir)
    (out / "artifacts").mkdir(parents=True, exist_ok=True)
    pcap_sha256 = pcap_sha256 or sha256_file(pcap)
    # Problems with the capture file itself (a hostile record length, a cut-off record);
    # summary.json lists them under "capture_notes".
    capture_notes: list[dict] = []
    streams = reassemble(pcap, capture_notes)
    records, notes = [], []
    bodies = {}   # artifact_id -> bytes, for de-duplication against carved data

    def save(body):
        artifact_id = f"A-{len(records) + 1:06d}"
        path = out / "artifacts" / f"{artifact_id}.png"
        path.write_bytes(body)
        bodies[artifact_id] = body
        return artifact_id, path

    # FTP sends each file on its own data connection, named only on the control
    # connection, so transfers are resolved across all streams first.
    ftp_by_stream: dict = {}
    if "ftp" in protocols:
        for obj in extract_ftp(streams, notes):
            ftp_by_stream.setdefault(obj.stream_id, []).append(obj)

    for s in streams:
        if "http" in protocols:
            for obj in extract_http(s, notes):
                if not obj.body or not looks_like_png(obj):
                    continue
                aid, path = save(obj.body)
                r = _base(aid, pcap_sha256, s, "http", s.server, s.client, obj.body, obj.status, path, obj.note)
                r.update({"uri": obj.uri, "host": obj.host, "http_status": obj.status_code,
                          "transfer_encoding": obj.transfer_encoding, "content_encoding": obj.content_encoding,
                          "stream_gaps": len(s.s2c.gaps), "stream_conflicts": s.s2c.conflicts})
                records.append(r)
            for obj in extract_http_uploads(s, notes):
                if not obj.body or not looks_like_png(obj):
                    continue
                aid, path = save(obj.body)
                r = _base(aid, pcap_sha256, s, "http", s.client, s.server, obj.body, obj.status, path, obj.note)
                r.update({"uri": obj.uri, "host": obj.host, "http_method": obj.method, "direction": "upload",
                          "transfer_encoding": obj.transfer_encoding, "content_encoding": obj.content_encoding,
                          "stream_gaps": len(s.c2s.gaps), "stream_conflicts": s.c2s.conflicts})
                records.append(r)
        if "smtp" in protocols:
            for part in extract_smtp(s):
                if part.note and not part.body:
                    notes.append({"stream_id": s.stream_id, "protocol": "smtp", "note": part.note})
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
        for obj in ftp_by_stream.get(s.stream_id, []):
            if not is_png(obj.body):
                continue
            aid, path = save(obj.body)
            r = _base(aid, pcap_sha256, s, "ftp", obj.src, obj.dst, obj.body, obj.status, path, obj.note)
            r.update({"filename": obj.filename, "ftp_command": obj.command, "direction": obj.direction,
                      "ftp_user": obj.user, "ftp_mode": obj.mode, "transfer_type": obj.transfer_type,
                      "ftp_reply": obj.reply_code, "control_stream_id": obj.control_stream_id,
                      "stream_gaps": obj.stream_gaps, "stream_conflicts": obj.stream_conflicts})
            records.append(r)
        if "smb" in protocols:
            for obj in extract_smb(s, notes):
                if not is_png(obj.body):
                    continue
                aid, path = save(obj.body)
                read = obj.operation == "read"
                src, dst = (s.server, s.client) if read else (s.client, s.server)
                d = s.s2c if read else s.c2s
                r = _base(aid, pcap_sha256, s, "smb", src, dst, obj.body, obj.status, path, obj.note)
                r.update({"filename": obj.filename, "smb_operation": obj.operation,
                          "direction": "download" if read else "upload", "smb_file_id": obj.file_id,
                          "declared_size": obj.declared_size,
                          "stream_gaps": len(d.gaps), "stream_conflicts": d.conflicts})
                records.append(r)
        if "carve" in protocols:
            for direction, d in (("s2c", s.s2c), ("c2s", s.c2s)):
                src, dst = (s.server, s.client) if direction == "s2c" else (s.client, s.server)
                for j, (run_offset, run) in enumerate(d.runs):
                    carved = []      # (start, end, artifact_id) of each image carved from this run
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
                            carved.append((run_offset + off, run_offset + off + len(data), known[0]["artifact_id"]))
                            continue
                        aid, path = save(data)
                        r = _base(aid, pcap_sha256, s, "tcp", src, dst, data, walk.status, path, walk.note)
                        r.update({"discovered_by": "carver", "stream_offset": run_offset + off,
                                  "direction": direction,
                                  "stream_gaps": len(d.gaps), "stream_conflicts": d.conflicts})
                        records.append(r)
                        carved.append((run_offset + off, run_offset + off + len(data), aid))
                    if d.conflicts:
                        for alt_off, data, walk in _alternates(d, j, carved):
                            if any(r["stream_id"] == s.stream_id and bodies[r["artifact_id"]] == data
                                   for r in records):
                                continue        # the other copy carried the same image
                            first_id = next(a for st, en, a in carved if st < alt_off + len(data) and alt_off < en)
                            if validate_png(data).status != "complete":
                                # Not a valid image (bad CRC, cut off or does not decode): no second
                                # artifact, only a line added to the first one's overlap caution.
                                for r in records:
                                    if r["artifact_id"] == first_id:
                                        r["other_copy_invalid"] = True
                                continue
                            aid, path = save(data)
                            note = (f"alternate reassembly of {first_id}: the last copy of conflicting "
                                    "TCP overlaps kept, as a receiver that keeps later copies would see it")
                            r = _base(aid, pcap_sha256, s, "tcp", src, dst, data, walk.status, path,
                                      "; ".join(x for x in (note, walk.note) if x))
                            r.update({"discovered_by": "carver", "stream_offset": alt_off, "direction": direction,
                                      "stream_gaps": len(d.gaps), "stream_conflicts": d.conflicts,
                                      "overlap_policy": "last", "alternate_of": first_id})
                            records.append(r)
    # Validation gate: same checks for every artifact, whichever path found it.
    for r in records:
        r.setdefault("overlap_policy", OVERLAP_POLICY)   # how stream_conflicts were resolved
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
               "by_discovery": {p: sum(r["discovered_by"] == p for r in records)
                                for p in ("http", "smtp", "ftp", "smb", "carver")},
               "carver_confirmed": sum("carver" in r.get("also_found_by", []) for r in records),
               "by_status": {k: sum(r["status"] == k for r in records) for k in ("complete", "truncated", "corrupt")},
               "notes": notes,
               "capture_notes": capture_notes,
               "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return records


def extract_http_pngs(pcap, out_dir, pcap_sha256=None) -> list[dict]:
    """HTTP only (kept for T-017 callers)."""
    return extract_pngs(pcap, out_dir, pcap_sha256, protocols=("http",))


def carve_only(pcap, out_dir, pcap_sha256=None) -> list[dict]:
    """Signature carving alone (condition C3 comparison)."""
    return extract_pngs(pcap, out_dir, pcap_sha256, protocols=("carve",))


# `match_manifest` (per-artifact provenance) and `score_against_manifest` (RQ1 scoring)
# live in netsteg.extraction.provenance and are re-exported above for existing callers.
