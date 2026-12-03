"""``netsteg scan``: scan your own PNG images (or captures) from a browser page.

Starts a small web server on this computer only (127.0.0.1) and opens a page
where files can be dropped in. Each file is scanned by every layer and the page
shows all scanned images ranked together, in the same interactive report as
``netsteg triage``:

* a ``.png`` is scanned as it is;
* a ``.pcap`` / ``.pcapng`` has every PNG carved out of it first (HTTP, SMTP,
  FTP, SMB, signature carving), then each is scanned.

Uploads are copied into a session folder (``--work``, default ``scan_session``)
with a hash and the original file name, so the session survives a restart and
its ranking is reproducible. Only the Python standard library serves the page.
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import secrets
import shutil
import stat
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

MAX_BYTES = 200 * 1024 * 1024
SMALL_BODY = 64 * 1024            # every POST except /api/scan (forms and JSON)
REQUEST_TIMEOUT = 30              # seconds a client may stall mid-request before its thread is freed
# Changing the case or reading the disk: administrators only once accounts exist.
ADMIN_ONLY = {"/api/reset": "clear the case", "/api/sweep": "sweep folders on this computer",
              "/api/sweep/cancel": "stop a folder sweep"}
PNG_SIG = b"\x89PNG\r\n\x1a\n"
SWEEP_SUFFIXES = (".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tif", ".tiff", ".webp")


def _other_size(path) -> tuple[int | None, int | None]:
    try:
        from PIL import Image
        with Image.open(path) as im:
            return im.size
    except Exception:
        return None, None


SWEEP_SKIP_LIST = 200             # skipped items listed in the sweep summary (all are counted)
_FILE_KINDS = ((stat.S_ISFIFO, "FIFO"), (stat.S_ISSOCK, "socket"), (stat.S_ISCHR, "character device"),
               (stat.S_ISBLK, "block device"), (stat.S_ISDIR, "folder"))


def _kind(mode: int) -> str:
    return next((name for test, name in _FILE_KINDS if test(mode)), "special file")


def _open_regular(path: Path, root: Path):
    """``(file, stat, None)`` for a regular file the sweep may read, else ``(None, None, reason)``.

    A FIFO, socket or device named ``x.png`` would block ``open()`` forever or never end, so
    only regular files are opened: checked with ``lstat`` first, opened with ``O_NONBLOCK``
    (where the OS has it) and ``O_NOFOLLOW``, and checked again on the open descriptor, so a
    swap between the check and the open is caught too. A symlink is followed only when its
    target is inside ``root`` (the resolved folder being swept)."""
    target, st = path, os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        target = path.resolve()
        if root not in target.parents:
            return None, None, "symlink to outside the folder"
        st = os.lstat(target)
    if not stat.S_ISREG(st.st_mode):
        return None, None, f"not a regular file ({_kind(st.st_mode)})"
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        return None, None, f"not a regular file ({_kind(st.st_mode)})"
    return os.fdopen(fd, "rb"), st, None


def _native_structural(aid: str, source: dict) -> dict:
    """Layer 1 for a non-PNG image: data after the format's own end marker."""
    n, fmt = source["trailing_bytes"], source["format"].upper()
    return {"artifact_id": aid, "layer": "structural", "score": 1.0 if n else 0.0, "payload_estimate": None,
            "flags": ["data_after_iend"] if n else [],
            "explanation": (f"{n:,} bytes after the {fmt} end marker" if n else
                            f"{fmt} file ends at its end marker; nothing appended")}
# What each scan type runs. Quick = structural only (decisive, instant); Standard adds
# the classical LSB statistics; Deep adds the trained model (Layer 3).
SCAN_TYPES = {
    "quick": ("structural",),
    "standard": ("structural", "classical"),
    "deep": ("structural", "classical", "ml"),
}
SCAN_LABELS = {"quick": "Quick", "standard": "Standard", "deep": "Deep"}
# Folders a sweep skips unless asked: operating-system and application resources hold
# thousands of icons that are not evidence and would drown the ranking.
SKIP_DIRS = {"Library", "System", "Applications", "Program Files", "Program Files (x86)", "Windows", "AppData",
             "node_modules", "site-packages", "dist-packages", "__pycache__", "venv", ".venv", "Caches", "proc", "sys",
             "dev", "usr", "bin", "sbin", "opt", "snap"}
# Folders NetSteg writes itself (demo builds, experiment work, generated datasets). They hold deliberately
# made stego images, so a sweep of a home folder would otherwise "find" hundreds of them.
GENERATED_DIRS = {"demo_run", "scan_session"}
GENERATED_MARKER = ".netsteg-generated"


def is_generated(folder: Path) -> bool:
    return (folder.name in GENERATED_DIRS or (folder / GENERATED_MARKER).exists()
            or (folder / "dataset_summary.json").exists()
            or (folder.name == "work" and folder.parent.parent.name == "results"))


SKIP_SUFFIXES = (".app", ".framework", ".bundle", ".photoslibrary", ".xcassets", ".appex", ".plugin")
PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")


def _short(p: Path) -> str:
    """A folder as an analyst would say it: ~/Downloads rather than /Users/victor/Downloads."""
    try:
        return "~/" + Path(p).resolve().relative_to(Path.home().resolve()).as_posix()
    except ValueError:
        return str(p)


class ScanSession:
    """Scanned artifacts and their detections, kept on disk in ``root``."""

    def __init__(self, root: str | Path, model=None, thresholds=None):
        from netsteg.pipeline import _load_ml

        self.root = Path(root)
        (self.root / "artifacts").mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.ml, self.ml_note = _load_ml(model)
        self.op_model, self.thresholds_path = None, thresholds
        if thresholds:
            from netsteg.scoring import operating_points as op
            self.op_model = op.load(thresholds)
        self.sweep_state: dict = {"running": False}
        self._sweep_cancel = threading.Event()
        self.counts = {"high": 0, "medium": 0, "low": 0}
        self._limits: dict = {}
        self.triage: list = []
        self.artifacts = self._read("artifacts.jsonl")
        self.detections = self._read("detections.jsonl")
        self.render()

    # -- storage
    def _read(self, name):
        p = self.root / name
        if not p.exists():
            return []
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]

    def _write(self, name, rows):
        with open(self.root / name, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")

    def _next_id(self) -> str:
        return f"U-{len(self.artifacts) + 1:06d}"

    def describe(self) -> str:
        txt = "Local scan · model: " + ("loaded" if self.ml is not None else "none (Deep scan off)")
        txt += " · thresholds: " + (Path(self.thresholds_path).name if self.op_model else "built-in")
        return txt

    # -- scanning
    def available_types(self) -> list[str]:
        return [t for t in SCAN_TYPES if t != "deep" or self.ml is not None]

    def _add_png(self, data: bytes, filename: str, origin: dict, user: str | None = None,
                 scan_type: str = "standard", source: dict | None = None) -> dict:
        """Scan one image. ``data`` is the evidence file as received. For a non-PNG image,
        ``source`` is :func:`netsteg.formats.describe` plus ``png`` (a pixel-exact PNG
        working copy): pixel layers run on that copy only when the format is lossless, and
        the structural layer checks the original file for data after its end marker."""
        import hashlib

        from netsteg.extraction.artifacts import png_size
        from netsteg.extraction.carver import validate_png
        from netsteg.pipeline import detect_one

        sha = hashlib.sha256(data).hexdigest()
        groups = SCAN_TYPES[scan_type]
        dup = next((a for a in self.artifacts if a["sha256"] == sha), None)
        if dup is not None:
            have = SCAN_TYPES.get(dup.get("scan_type", "deep"), SCAN_TYPES["deep"])
            missing = tuple(g for g in groups if g not in have)
            if not missing:
                return {"artifact_id": dup["artifact_id"], "status": "duplicate", "errors": []}
            dets, errs = detect_one(dup["path"], dup["artifact_id"], self.ml, self._pixel_groups(missing, source))
            self.detections.extend(dets)
            dup["scan_type"] = scan_type
            dup.setdefault("rescanned", []).append({"by": user, "scan_type": scan_type,
                                                    "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            return {"artifact_id": dup["artifact_id"], "status": "upgraded", "errors": errs}
        aid = self._next_id()
        path = self.root / "artifacts" / f"{aid}.png"
        png = source["png"] if source else data
        path.write_bytes(png)
        if source:
            from netsteg.formats import EXTENSIONS
            (self.root / "artifacts" / f"{aid}.{EXTENSIONS[source['format']]}").write_bytes(data)
        w, h = png_size(png)
        v = validate_png(png)
        rec = {"artifact_id": aid, "sha256": sha, "path": str(path), "filename": filename,
               "size_bytes": len(data), "width": w, "height": h, "status": v.status,
               "validation": v.as_dict(), "pcap_sha256": None, "stream_id": None,
               "first_seen": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "scanned_by": user, "scan_type": scan_type, **origin}
        if source:
            rec["source_format"] = source["format"].upper()
            rec["original_path"] = str(self.root / "artifacts" / f"{aid}.{EXTENSIONS[source['format']]}")
            rec["pixel_analysis"] = source["pixel_reason"]
            rec["validation"]["trailing_bytes"] = source["trailing_bytes"]
        if not source or source["pixels"]:     # alpha LSB note (never a score); see detection.alpha
            from netsteg.pipeline import alpha_fields
            rec.update(alpha_fields(path))
        dets, errs = detect_one(path, aid, self.ml, self._pixel_groups(groups, source))
        if source and "structural" in groups:
            dets.insert(0, _native_structural(aid, source))
        self.artifacts.append(rec)
        self.detections.extend(dets)
        return {"artifact_id": aid, "status": "new", "errors": errs}

    @staticmethod
    def _pixel_groups(groups, source):
        if not source:
            return groups
        return tuple(g for g in groups if g != "structural" and source["pixels"])

    def _add_image(self, data: bytes, filename: str, origin: dict, user, scan_type: str) -> dict:
        """Any supported image: PNG directly, other formats through :mod:`netsteg.formats`."""
        if data.startswith(PNG_SIG):
            return self._add_png(data, filename, origin, user, scan_type)
        from netsteg import formats
        source = formats.describe(data)
        source["png"] = formats.to_png(data)
        return self._add_png(data, filename, origin, user, scan_type, source)

    def scan(self, name: str, data: bytes, user: str | None = None, scan_type: str = "standard") -> str:
        """Scan one uploaded file; returns a one-line summary for the page."""
        import time as _t

        if scan_type not in SCAN_TYPES:
            raise ValueError(f"unknown scan type {scan_type!r}; use quick, standard or deep")
        if scan_type not in self.available_types():
            raise ValueError("Deep scan needs a trained model: run `netsteg demo` once, or start with --model")
        t0 = _t.time()
        with self.lock:
            label = SCAN_LABELS[scan_type]
            if data[:4] not in PCAP_MAGIC:
                r = self._add_image(data, name, {"protocol": "upload", "src": "local file", "dst": "-",
                                                 "discovered_by": "upload"}, user, scan_type)
                msg = {"new": f"{label} scan as {r['artifact_id']}",
                       "upgraded": f"{r['artifact_id']} upgraded to a {label} scan",
                       "duplicate": f"already scanned as {r['artifact_id']} (same SHA-256)"}[r["status"]]
            else:
                msg = self._scan_pcap(name, data, user, scan_type)
            self.render()
            bomb = data.startswith(PNG_SIG) and any(
                d["artifact_id"] == r["artifact_id"] and "pixel_bomb" in (d.get("flags") or [])
                for d in self.detections)
            return f"{msg} ({_t.time() - t0:.1f} s)" + ("; PNG pixel bomb (possible evasion)" if bomb else "")

    def _scan_pcap(self, name: str, data: bytes, user: str | None = None, scan_type: str = "standard") -> str:
        from netsteg.extraction.artifacts import extract_pngs

        tmp = self.root / "_pcap"
        if tmp.exists():
            shutil.rmtree(tmp)
        tmp.mkdir()
        cap = tmp / "upload.pcap"
        cap.write_bytes(data)
        try:
            found = extract_pngs(cap, tmp / "out")
            new = upgraded = copies = 0
            first_in_scan: dict[str, dict] = {}     # sha256 -> record created by this scan
            portal_id: dict[str, str] = {}          # artifact_id in the capture -> artifact_id here
            for a in found:
                origin = {k: a.get(k) for k in ("protocol", "src", "dst", "discovered_by", "also_found_by",
                                                "stream_id", "pcap_sha256", "first_seen", "uri",
                                                "stream_conflicts", "overlap_policy", "other_copy_invalid")}
                origin["capture"] = name
                if a.get("alternate_of"):          # "last copy wins" reassembly of an earlier artifact
                    origin["alternate_of"] = portal_id.get(a["alternate_of"], a["alternate_of"])
                first = first_in_scan.get(a["sha256"])
                if first is not None:
                    # An identical copy within this capture: analysed once; the copy keeps its own
                    # record (its id in the capture) and provenance on the first copy's page.
                    first.setdefault("copies", []).append(
                        {"artifact_id": a["artifact_id"], "identical_to": first["artifact_id"],
                         "filename": a.get("filename"), **origin})
                    copies += 1
                    portal_id[a["artifact_id"]] = first["artifact_id"]
                    continue
                body = Path(a["path"]).read_bytes()
                r = self._add_png(body, a.get("filename") or a.get("uri") or f"{name}:{a['artifact_id']}",
                                  origin, user, scan_type)
                portal_id[a["artifact_id"]] = r["artifact_id"]
                new += r["status"] == "new"
                upgraded += r["status"] == "upgraded"
                if r["status"] == "new":
                    first_in_scan[a["sha256"]] = self.artifacts[-1]
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        extra = f", {upgraded} upgraded" if upgraded else ""
        if copies:
            extra += f", {copies} identical cop{'y' if copies == 1 else 'ies'} analysed once"
        return f"{SCAN_LABELS[scan_type]} scan: {len(found)} PNG(s) carved from the capture, {new} new{extra}"

    # -- per-file views (landing page, report page, search)
    def _image(self, a: dict) -> str:
        try:
            return Path(a["path"]).resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return f"artifacts/{a['artifact_id']}.png"

    def summary(self, a: dict) -> dict:
        t = next((x for x in self.triage if x["artifact_id"] == a["artifact_id"]), {})
        layers = {d["layer"] for d in self.detections if d["artifact_id"] == a["artifact_id"]}
        from netsteg.safe_text import clean
        return {"artifact_id": a["artifact_id"], "sha256": a["sha256"], "filename": clean(a.get("filename") or a["artifact_id"]),
                "tier": t.get("tier", "low"), "suspicion": t.get("suspicion", 0.0), "rank": t.get("rank"),
                "fired": len(t.get("fired_layers", [])), "ran": len(layers), "scan_type": a.get("scan_type"),
                "image": self._image(a), "first_seen": a.get("first_seen")}

    def recent(self, n: int = 6) -> list[dict]:
        return [self.summary(a) for a in reversed(self.artifacts[-n:])]

    def find(self, q: str) -> list[dict]:
        q = (q or "").strip().lower()
        if not q:
            return []
        out = []
        for a in self.artifacts:
            if q in (a["sha256"], a["artifact_id"].lower()) or q in (a.get("filename") or "").lower() \
                    or q == a.get("md5") or q == a.get("sha1"):
                out.append(self.summary(a))
            elif len(q) in (32, 40):
                from netsteg.web_pages import file_hashes
                try:
                    h = file_hashes(a["path"])
                except OSError:
                    continue
                if q in (h["md5"], h["sha1"]):
                    out.append(self.summary(a))
        return sorted(out, key=lambda r: r["rank"] or 1e9)

    def by_sha(self, sha: str) -> dict | None:
        return next((a for a in self.artifacts if a["sha256"] == sha.lower()), None)

    def file_context(self, a: dict, forensics: bool = True) -> dict:
        from netsteg.web_pages import LAYER_INFO, LAYER_ORDER, file_hashes, pretty_flag

        aid = a["artifact_id"]
        t = next((x for x in self.triage if x["artifact_id"] == aid), {"tier": "low", "suspicion": 0.0, "rank": None})
        fired = set(t.get("fired_layers", []))
        held = set(t.get("held_layers", []))
        dets = {d["layer"]: d for d in self.detections if d["artifact_id"] == aid}
        thr = {k: v["threshold"] for k, v in (self.op_model or {}).get("layers", {}).items()}
        from netsteg.scoring.fusion import FIRE_THRESHOLD
        layers, flags = [], []
        for key in LAYER_ORDER:
            if key == "ml" and self.ml is None and key not in dets:
                continue
            title, group, about = LAYER_INFO[key]
            d = dets.get(key)
            L = {"key": key, "title": title, "group": group, "about": about, "ran": d is not None,
                 "fired": key in fired, "held": key in held, "score": None, "threshold": None, "explanation": "", "label": "Flagged"}
            if d is not None:
                L.update(score=d.get("score"), explanation=d.get("explanation", ""),
                         threshold=None if key == "structural" else thr.get(key, FIRE_THRESHOLD))
                if key in fired:
                    L["label"] = pretty_flag((d.get("flags") or ["Flagged"])[0])
                    flags += [pretty_flag(f) for f in d.get("flags") or []]
            layers.append(L)
        order = list(SCAN_TYPES)
        st = a.get("scan_type") or "deep"
        upgrades = [x for x in order[order.index(st) + 1:] if x in self.available_types()] if st in order else []
        if a.get("protocol") == "disk":
            key, title = ("src", a.get("src")), f"Other images in {a.get('src')}"
        elif a.get("capture") or a.get("pcap_sha256"):
            key, title = ("pcap_sha256", a.get("pcap_sha256")), f"Other images carved from {a.get('capture') or 'the same capture'}"
        else:
            key, title = (None, None), "Other uploads"
        related = [self.summary(b) for b in self.artifacts if b["artifact_id"] != aid and
                   (key[0] is None and b.get("protocol") == "upload" or key[0] and b.get(key[0]) == key[1])][:50]
        hist = []
        p = self.root / "audit.jsonl"
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                h = json.loads(line)
                if h.get("sha256") == a["sha256"] or h.get("artifact_id") == aid:
                    extra = {k: v for k, v in h.items() if k not in ("time", "user", "action", "sha256", "artifact_id", "prev", "hash")}
                    h["summary"] = " · ".join(f"{k}: {v}" for k, v in extra.items())
                    hist.append(h)
        dec = self.decisions().get(aid, {})
        if dec.get("by"):
            hist.append({"time": dec.get("at"), "user": dec["by"], "action": "current decision",
                         "summary": (dec.get("decision") or "none") + (f" · note: {dec['note'][:80]}" if dec.get("note") else "")})
        n_ran = sum(L["ran"] for L in layers)
        from netsteg import verdict as vd
        try:
            from PIL import Image
            with Image.open(a["path"]) as im:
                channels = 1 if im.mode in ("L", "LA", "1", "I", "I;16") else 3
        except OSError:
            channels = 3
        verdict = vd.build(a, t, dets, thr, channels=channels, scan_type=a.get("scan_type"))
        from netsteg.safe_text import display_record
        return {"a": display_record(a), "t": t, "verdict": verdict, "tier": t.get("tier", "low"), "fired": len(fired), "ran": n_ran,
                "ring": {"high": "var(--high)", "medium": "var(--med)"}.get(t.get("tier"), "var(--low)"),
                "layers": layers, "notrun": [L for L in layers if not L["ran"]], "n_held": len(held), "flags": sorted(set(flags)),
                "hashes": file_hashes(a["path"]), "v": a.get("validation") or {}, "image": self._image(a),
                "total": len(self.artifacts), "related": related, "relation_title": title, "history": hist,
                "decision": dec, "upgrades": upgrades, "scanned_at": (a.get("rescanned") or [{}])[-1].get("at") or a.get("first_seen"),
                **(self.forensic_context(a) if forensics else {})}

    LIMIT_RATES = (0.02, 0.05, 0.1, 0.2, 0.4, 0.8)
    LIMIT_METHODS = (("lsb_replacement", "LSB replacement"), ("lsb_matching", "LSB matching (±1)"))

    def limits(self, a: dict) -> dict:
        """Hide random data in this image at rising rates and record where the tool starts to see it.

        Uses this file as the cover, so the answer is specific to its size, texture and
        colour, unlike a benchmark average. Cached per file; takes a few seconds.
        """
        import tempfile

        from netsteg.dataset.embed import embed, stable_seed
        from netsteg.pipeline import detect_one
        from netsteg.scoring.fusion import fuse

        if a["sha256"] in self._limits:
            return self._limits[a["sha256"]]
        from netsteg.detection.pixels import check_file
        check_file(a["path"])                     # embedding into a pixel bomb would decode it
        cover = Path(a["path"]).read_bytes()
        groups = ("classical", "ml") if self.ml is not None else ("classical",)
        w, h = a.get("width") or 0, a.get("height") or 0
        try:
            from PIL import Image
            with Image.open(a["path"]) as im:
                ch = 1 if im.mode in ("L", "LA", "1", "I", "I;16") else 3
        except OSError:
            ch = 3
        series = []
        with tempfile.TemporaryDirectory() as tmp:
            dets, _ = detect_one(a["path"], "base", self.ml, groups)
            base = fuse(dets, operating_points=self.op_model)[0]
            for method, label in self.LIMIT_METHODS:
                pts = []
                for r in self.LIMIT_RATES:
                    p = Path(tmp) / f"{method}_{r}.png"
                    p.write_bytes(embed(cover, method, r, stable_seed(7, a["sha256"], method, r)))
                    d, _ = detect_one(p, "x", self.ml, groups)
                    t = fuse(d, operating_points=self.op_model)[0]
                    pts.append({"rate": r, "suspicion": round(t["suspicion"], 4), "tier": t["tier"],
                                "fired": t.get("fired_layers", []), "bytes": int(w * h * ch * r / 8)})
                first = next((x for x in pts if x["tier"] != "low"), None)
                series.append({"method": method, "label": label, "points": pts,
                               "floor": first["rate"] if first else None, "floor_bytes": first["bytes"] if first else None})
        out = {"base": {"suspicion": round(base["suspicion"], 4), "tier": base["tier"]}, "series": series,
               "rates": list(self.LIMIT_RATES), "tiers": {"high": 0.70, "medium": 0.40}, "ml": self.ml is not None,
               "capacity_bytes": int(w * h * ch / 8)}
        self._limits[a["sha256"]] = out
        return out

    def evaluation_context(self) -> dict:
        """Research questions with measured results, plus what this session shows live."""
        from netsteg import findings as ev
        from netsteg.web_pages import LAYER_INFO
        op = self.op_model or {}
        layers = [{"key": k, "title": LAYER_INFO.get(k, (k,))[0], **v} for k, v in (op.get("layers") or {}).items()]
        carved = [a for a in self.artifacts if a.get("pcap_sha256")]
        n = len(self.artifacts)
        flagged = sum(1 for t in self.triage if t["tier"] != "low")
        from netsteg.experiment import find_results
        from netsteg.releases import source_root
        measured = find_results(source_root(), Path.cwd(), self.root.parent)
        return {"measured": measured, "questions": ev.QUESTIONS, "detection": ev.DETECTION, "rule2b": ev.RULE_2B, "tried": ev.TRIED,
                "bench": ev.BENCHMARK, "op_layers": layers, "op": op,
                "live": {"files": n, "carved": len(carved), "complete": sum(1 for a in carved if a.get("status") == "complete"),
                         "flagged": flagged, "review_pct": round(100 * flagged / n, 1) if n else 0},
                "describe": self.describe()}

    def network_context(self) -> dict:
        """Hosts and image flows from carved traffic, laid out inside (left) vs outside (right)."""
        from netsteg.verdict import host_of, is_internal
        rank = {"high": 3, "medium": 2, "low": 1}
        edges: dict = {}
        for a in self.artifacts:
            if is_internal(a.get("src")) is None or is_internal(a.get("dst")) is None:
                continue                          # uploads and disk files have no network flow
            s, d = host_of(a["src"]), host_of(a["dst"])
            key = (s, d, (a.get("protocol") or "?").upper())
            e = edges.setdefault(key, {"src": s, "dst": d, "proto": key[2], "images": [], "tier": "low"})
            sm = self.summary(a)
            e["images"].append(sm)
            if rank[sm["tier"]] > rank[e["tier"]]:
                e["tier"] = sm["tier"]
        hosts: dict = {}
        for e in edges.values():
            for h, role in ((e["src"], "out"), (e["dst"], "in")):
                H = hosts.setdefault(h, {"ip": h, "internal": is_internal(h) is not False, "sent": 0, "received": 0, "flagged": 0})
                H["sent" if role == "out" else "received"] += len(e["images"])
                H["flagged"] += sum(1 for i in e["images"] if i["tier"] != "low")
        inside = sorted((h for h in hosts.values() if h["internal"]), key=lambda h: h["ip"])
        outside = sorted((h for h in hosts.values() if not h["internal"]), key=lambda h: h["ip"])
        W, row = 1000, 92
        H = max(len(inside), len(outside), 1) * row + 70
        for col, x in ((inside, 420), (outside, W - 190)):
            top = (H - len(col) * row) / 2 + row / 2
            for i, h in enumerate(col):
                h["x"], h["y"] = x, top + i * row
        out = []
        for n, e in enumerate(sorted(edges.values(), key=lambda e: rank[e["tier"]])):
            a, b = hosts[e["src"]], hosts[e["dst"]]
            e["id"] = n
            e["outbound"] = a["internal"] and not b["internal"]
            e["inbound"] = b["internal"] and not a["internal"]
            e["n_flagged"] = sum(1 for i in e["images"] if i["tier"] != "low")
            e["width"] = min(2 + len(e["images"]) * 1.4, 9)
            if a is b:
                e["path"] = f"M{a['x']},{a['y'] - 20} c60,-60 60,60 0,40"
            else:
                mx = (a["x"] + b["x"]) / 2
                bend = 0 if a["x"] != b["x"] else (-300 if a["x"] < W / 2 else 300)
                e["path"] = f"M{a['x']},{a['y']} C{mx + bend},{a['y']} {mx + bend},{b['y']} {b['x']},{b['y']}"
            e["lx"], e["ly"] = (a["x"] + b["x"]) / 2 + (0 if a["x"] != b["x"] else (-262 if a["x"] < W / 2 else 262)), (a["y"] + b["y"]) / 2
            out.append(e)
        flagged = [e for e in out if e["n_flagged"]]
        return {"hosts": inside + outside, "edges": out, "W": W, "H": H, "n_inside": len(inside), "n_outside": len(outside),
                "exfil": sum(e["n_flagged"] for e in flagged if e["outbound"]),
                "infil": sum(e["n_flagged"] for e in flagged if e["inbound"]),
                "lateral": sum(e["n_flagged"] for e in flagged if not e["outbound"] and not e["inbound"]),
                "n_images": sum(len(e["images"]) for e in out), "describe": self.describe()}

    def case_context(self) -> dict:
        """Everything the printable case report needs: counts, flagged or reviewed files, audit trail."""
        decs = self.decisions()
        tiers = {x["artifact_id"]: x for x in self.triage}
        files = []
        for a in self.artifacts:
            t = tiers.get(a["artifact_id"], {})
            d = decs.get(a["artifact_id"], {})
            if t.get("tier") not in ("high", "medium") and not d.get("decision"):
                continue
            ctx = self.file_context(a)
            files.append({"a": ctx["a"], "t": t, "verdict": ctx["verdict"], "hashes": ctx["hashes"], "image": ctx["image"],
                          "decision": d, "n_payloads": ctx.get("n_flagged_payloads", 0),
                          "techniques": [x for x in ctx["verdict"].get("techniques", []) if x != "None detected"]})
        files.sort(key=lambda f: (f["t"].get("rank") or 1e9))
        p = self.root / "audit.jsonl"
        trail = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []
        sources = sorted({a.get("capture") or a.get("src") or a.get("protocol") or "upload" for a in self.artifacts})
        analysts = sorted({r.get("user") for r in trail if r.get("user")})
        from netsteg.auth import verify_audit
        return {"files": files, "trail": trail[-300:], "trail_total": len(trail), "sources": sources, "analysts": analysts,
                "counts": {"total": len(self.artifacts), "high": self.counts.get("high", 0),
                           "medium": self.counts.get("medium", 0), "low": self.counts.get("low", 0),
                           "escalated": sum(1 for d in decs.values() if d.get("decision") == "escalated"),
                           "dismissed": sum(1 for d in decs.values() if d.get("decision") == "dismissed")},
                "describe": self.describe(), "chain": verify_audit(self.root)}

    def forensic_context(self, a: dict) -> dict:
        """Anatomy map, bit-plane noise and carved payloads for the Visual and Payload tabs."""
        from netsteg import forensics as fx
        try:
            data = fx.read(a["path"])
            anat = fx.anatomy(data)
            pls = self._payloads(a, data)
            planes = fx.plane_randomness(a["path"])
        except (OSError, ValueError):
            # the file is gone or unreadable (moved, deleted, permissions): views stay empty, pages still render
            return {"anatomy": {"ok": False, "chunks": [], "trailing": 0, "size": 0, "trailing_share": 0},
                    "payloads": [], "planes": [], "n_flagged_payloads": 0, "missing": True}
        total = max(1, anat["size"])
        for c in anat["chunks"]:
            c["share"] = max(0.6, 100 * (c["length"] + 12) / total)
        anat["trailing_share"] = max(1.5, 100 * anat["trailing"] / total) if anat["trailing"] else 0
        return {"anatomy": anat, "planes": planes,
                "payloads": [fx.public(p) for p in pls],
                "n_flagged_payloads": sum(1 for p in pls if p["flagged"])}

    def _payloads(self, a: dict, png: bytes) -> list[dict]:
        """Payloads in the PNG working copy, plus, for a JPEG/BMP/GIF/TIFF/WebP original,
        the bytes after that file's own end marker."""
        from netsteg import forensics as fx
        pls = fx.payloads(png, a["path"])
        n = (a.get("validation") or {}).get("trailing_bytes") or 0
        if a.get("original_path") and n:
            blob = fx.read(a["original_path"])[-n:]
            extra = {"source": f"Bytes after the {a.get('source_format', 'image')} end marker",
                     "offset": None, "size": n, "flagged": True, "bytes": blob,
                     "identity": fx.describe(blob), "hex": fx.hexdump(blob)}
            pls = [extra] + pls
            for i, p in enumerate(pls):
                p["id"] = i
        return pls

    def payload_bytes(self, a: dict, index: int) -> tuple[str, bytes]:
        from netsteg import forensics as fx
        pls = self._payloads(a, fx.read(a["path"]))
        p = pls[index]
        ext = {"zip": "zip", "pdf": "pdf", "png": "png", "jpeg": "jpg", "gif": "gif", "gzip": "gz", "text": "txt",
               "base64": "txt", "7z": "7z", "rar": "rar"}.get(p["identity"]["type"], "bin")
        return f"{a['artifact_id']}-payload-{index}.{ext}", p["bytes"]

    def rescan(self, artifact_id: str, scan_type: str, user: str | None = None) -> str:
        a = next((x for x in self.artifacts if x["artifact_id"] == artifact_id), None)
        if a is None:
            raise ValueError("unknown artifact")
        data = Path(a.get("original_path") or a["path"]).read_bytes()
        return self.scan(a.get("filename") or artifact_id, data, user, scan_type)

    # -- analyst decisions (kept on the server so they carry the analyst's name)
    def decisions(self) -> dict:
        p = self.root / "decisions.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}

    def decide(self, artifact_id: str, decision: str, note: str, user: str | None) -> dict:
        if decision not in ("", "escalated", "dismissed"):
            raise ValueError("decision must be escalated, dismissed or empty")
        with self.lock:
            if not any(a["artifact_id"] == artifact_id for a in self.artifacts):
                raise ValueError("unknown artifact")
            d = self.decisions()
            d[artifact_id] = {"decision": decision, "note": note[:4000], "by": user,
                              "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            (self.root / "decisions.json").write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
            return d[artifact_id]

    # -- sweep: scan every PNG under a folder on this computer, in the background
    def sweep_start(self, folder: str, scan_type: str, user: str | None = None,
                    include_system: bool = False, min_side: int = 64) -> dict:
        root = Path(os.path.expanduser(folder or "~")).resolve()
        if not root.is_dir():
            raise ValueError(f"{root} is not a folder on this computer")
        if scan_type not in self.available_types():
            raise ValueError("Deep scan needs a trained model: run `netsteg demo` once, or start with --model")
        if self.sweep_state.get("running"):
            raise ValueError("a sweep is already running")
        self._sweep_cancel.clear()
        self.sweep_state = {"running": True, "root": _short(root), "root_full": str(root), "scan_type": scan_type, "by": user,
                            "started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                            "pngs_found": 0, "scanned": 0, "new": 0, "duplicates": 0, "skipped_small": 0,
                            "errors": 0, "folders": 0, "current": "", "include_system": include_system,
                            "min_side": min_side, "skipped_special": 0, "skipped": []}
        threading.Thread(target=self._sweep, args=(root, scan_type, user, include_system, min_side),
                         daemon=True).start()
        return self.sweep_state

    def sweep_cancel(self) -> None:
        self._sweep_cancel.set()

    def _walk(self, root: Path, include_system: bool):
        own = self.root.resolve()
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
            here = Path(dirpath)
            keep = []
            for d in dirnames:
                full = (here / d)
                if full.resolve() == own or own in full.resolve().parents:
                    continue                                   # never sweep our own evidence copies
                if not include_system and (d.startswith(".") or d in SKIP_DIRS or d.endswith(SKIP_SUFFIXES)):
                    continue
                if not include_system and is_generated(full):
                    self.sweep_state["skipped_generated"] = self.sweep_state.get("skipped_generated", 0) + 1
                    continue                                   # NetSteg's own demo/experiment images
                if os.path.islink(full):
                    continue
                keep.append(d)
            dirnames[:] = sorted(keep)
            self.sweep_state["folders"] += 1
            for f in sorted(filenames):
                if f.lower().endswith(SWEEP_SUFFIXES):
                    yield here / f
            if self._sweep_cancel.is_set():
                return

    def _sweep(self, root: Path, scan_type: str, user, include_system: bool, min_side: int) -> None:
        import time as _t

        from netsteg import auth
        from netsteg.extraction.artifacts import png_size
        from netsteg.safe_text import clean

        st = self.sweep_state
        auth.audit(self.root, user, "sweep_start", folder=str(root), scan_type=scan_type,
                   include_system=include_system, min_side=min_side)
        last_render = _t.time()
        try:
            for path in self._walk(root, include_system):
                if self._sweep_cancel.is_set():
                    break
                st["pngs_found"] += 1
                st["current"] = clean(str(path), None)       # shown on the page: a folder name is evidence too
                try:
                    fh, fst, why = _open_regular(path, root)
                    if fh is None:
                        st["skipped_special"] += 1
                        if len(st["skipped"]) < SWEEP_SKIP_LIST:
                            st["skipped"].append({"path": clean(str(path), None), "reason": why})
                        continue
                    with fh:
                        if fst.st_size > MAX_BYTES:
                            continue
                        head = fh.read(32)
                        from netsteg.formats import sniff
                        if sniff(head) is None:
                            continue
                        fh.seek(0)
                        w, h = png_size(head) if head.startswith(PNG_SIG) else _other_size(fh)
                        if w is not None and min(w, h) < min_side:
                            st["skipped_small"] += 1
                            continue
                        fh.seek(0)
                        data = fh.read(MAX_BYTES + 1)
                    if len(data) > MAX_BYTES:
                        continue
                    origin = {"protocol": "disk", "src": _short(path.parent), "dst": "-", "discovered_by": "sweep",
                              "source_path": str(path),
                              "first_seen": datetime.fromtimestamp(fst.st_mtime, timezone.utc)
                              .isoformat(timespec="seconds")}
                    with self.lock:
                        r = self._add_image(data, path.name, origin, user, scan_type)
                        if _t.time() - last_render > 5:
                            self.render()
                            last_render = _t.time()
                    st["scanned"] += 1
                    st["new"] += r["status"] in ("new", "upgraded")
                    st["duplicates"] += r["status"] == "duplicate"
                except (OSError, ValueError):
                    st["errors"] += 1
        finally:
            with self.lock:
                self.render()
            st.update({"current": "", "cancelled": self._sweep_cancel.is_set(),
                       "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"), **self.counts})
            auth.audit(self.root, user, "sweep_done", folder=str(root), scan_type=scan_type,
                       pngs_found=st["pngs_found"], scanned=st["scanned"], high=self.counts["high"],
                       skipped_special=st["skipped_special"], cancelled=st["cancelled"])
            # Publish completion only after the final audit entry has been persisted.
            st["running"] = False

    def reset(self) -> None:
        with self.lock:
            (self.root / "decisions.json").unlink(missing_ok=True)
            shutil.rmtree(self.root / "artifacts", ignore_errors=True)
            (self.root / "artifacts").mkdir(parents=True)
            self.artifacts, self.detections = [], []
            self.render()

    # -- report
    def render(self) -> Path:
        from netsteg.pipeline import report_details
        from netsteg.reporter import TriageReporter
        from netsteg.scoring.fusion import fuse, write_triage

        from netsteg.extraction.provenance import add_stream_integrity

        triage = (add_stream_integrity(fuse(self.detections, self.artifacts, operating_points=self.op_model), self.artifacts)
                  if self.artifacts else [])
        self.counts = {t: sum(r["tier"] == t for r in triage) for t in ("high", "medium", "low")}
        self.triage = triage
        self._write("artifacts.jsonl", self.artifacts)
        self._write("detections.jsonl", self.detections)
        write_triage(triage, self.root / "triage.jsonl")
        details = report_details(self.artifacts, self.detections, triage, self.op_model, self.root)
        out = TriageReporter(triage).to_html(self.root / "report.html", title="NetSteg Scan",
                                              pcap_name=self.describe(), details=details, upload=True)
        TriageReporter(triage).to_csv(self.root / "report.csv")
        return out


_ROOT_FILES = ("report.csv", "triage.jsonl")


def static_file(root: Path, raw_path: str) -> Path | None:
    """The session file a raw request path names, or None.

    Only ``report.csv`` and ``triage.jsonl`` directly in the session folder, and files under
    ``artifacts/``. The path is checked as sent, before any decoding: a ``.``/``..``/empty segment, any
    percent-encoding (so %2e%2e, %2f, %5c and double encoding) or a backslash is refused outright, and the
    resolved file (symlinks followed) must still be inside the session folder."""
    if not raw_path.startswith("/") or "%" in raw_path or "\\" in raw_path or "\x00" in raw_path:
        return None
    parts = raw_path[1:].split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    base = Path(root).resolve()
    target = base.joinpath(*parts).resolve()
    if len(parts) == 1 and parts[0] in _ROOT_FILES:
        return target if target.parent == base and target.name in _ROOT_FILES else None
    if parts[0] != "artifacts" or len(parts) < 2 or (base / "artifacts").resolve() not in target.parents:
        return None
    return target


def _is_loopback(addr: str) -> bool:
    """127.0.0.0/8, ::1 and ::ffff:127.x.x.x."""
    import ipaddress
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
    except ValueError:
        return False
    return ip.is_loopback or bool(getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback)


LOCAL_NAMES = ("127.0.0.1", "localhost", "[::1]")
_HOST_ENTRY = re.compile(r"\.?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*")
_HOST_PORT = re.compile(r"([a-z0-9.-]+?)\.?(?::([0-9]{1,5}))?")


def allowed_hosts_from(value: str | None) -> tuple[str, ...]:
    """Parse NETSTEG_ALLOWED_HOST: comma-separated host names the portal may also be served under (behind a
    reverse proxy or tunnel). ``.example.com`` allows any subdomain of example.com (not example.com itself).
    Empty or unset: none, so the portal answers only to this computer's own names. A malformed entry stops
    the portal rather than being guessed at."""
    hosts = []
    for raw in (value or "").split(","):
        h = raw.strip().lower()
        if not h:
            continue
        h = h[:-1] if h.endswith(".") else h          # a fully qualified name's trailing dot
        if not _HOST_ENTRY.fullmatch(h) or h.count(".") < (2 if h.startswith(".") else 0):
            raise ValueError(f"NETSTEG_ALLOWED_HOST: {raw.strip()!r} is not a host name "
                             "(use e.g. myapp.ngrok-free.dev or .ngrok-free.dev)")
        hosts.append(h)
    return tuple(hosts)


def host_allowed(name: str, allowed: tuple[str, ...]) -> bool:
    """``name`` (lower case, no port) is one of ``allowed``, or a subdomain of a ``.suffix`` entry."""
    return any(name.endswith(a) and len(name) > len(a) if a.startswith(".") else name == a for a in allowed)


def _split_host(value: str) -> tuple[str, str | None] | None:
    """``name[:port]`` from a Host header or Origin, lower-cased; None if it is not a plain DNS name."""
    m = _HOST_PORT.fullmatch(value.strip().lower())
    return (m.group(1), m.group(2)) if m else None


def _forwarded_ip(value: str) -> str | None:
    """One X-Forwarded-For entry as a normalised IP (``1.2.3.4``, ``1.2.3.4:5678``, ``[::1]:80``), or None."""
    import ipaddress
    v = value.strip()
    if v.startswith("[") and "]" in v:
        v = v[1:v.index("]")]
    elif v.count(":") == 1:
        v = v.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return None


def content_security_policy(nonce: str | None) -> str:
    """Scripts only with this response's nonce; nothing may frame the portal or post it elsewhere.
    Inline style attributes stay allowed (the pages use many; styles cannot run code). connect-src is
    'self' only: no page may send anything off this computer (GitHub links open in a new tab instead)."""
    script = f"'nonce-{nonce}'" if nonce else "'none'"
    return ("default-src 'self'; script-src " + script + "; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


def make_handler(session: ScanSession, users=None, sessions=None, allow_signup: bool = False, ai=None,
                 allowed_hosts: tuple[str, ...] | None = None):
    """Request handler. With ``users`` (a non-empty UserStore) every page and API
    call needs a signed-in analyst; without it the page is open on this machine.

    ``allowed_hosts`` (default: from NETSTEG_ALLOWED_HOST) are extra names the portal answers to behind a
    local reverse proxy or tunnel. Only then, and only from a loopback peer (the proxy), are
    X-Forwarded-Proto and X-Forwarded-For believed."""
    from netsteg import auth

    sessions = sessions or auth.Sessions()
    if allowed_hosts is None:
        allowed_hosts = allowed_hosts_from(os.environ.get("NETSTEG_ALLOWED_HOST"))

    def login_required() -> bool:            # sign-in starts as soon as an account exists
        return bool(users)

    class Handler(BaseHTTPRequestHandler):
        server_version = "NetStegScan/1"
        timeout = REQUEST_TIMEOUT                # socket timeout: a stalled client cannot hold a thread
        _nonce = None

        def log_message(self, fmt, *args):      # keep the terminal quiet
            pass

        # -- every request: refuse names other than this computer's own (DNS rebinding)
        def parse_request(self):
            self._nonce = None
            if not super().parse_request():
                return False
            if not self._host_ok():
                self.close_connection = True
                self._json(421, {"error": "misdirected request: open the portal at "
                                          f"http://127.0.0.1:{self.server.server_address[1]}/"})
                return False
            return True

        def _host_ok(self) -> bool:
            # A page on evil.example can re-point its own name at 127.0.0.1 (DNS rebinding); the browser
            # then treats the portal as evil.example's, but still sends "Host: evil.example".
            # Names in NETSTEG_ALLOWED_HOST are also accepted, on any port (the proxy's, not ours).
            port = self.server.server_address[1]
            hosts = self.headers.get_all("Host") or []
            ok = {f"{n}:{port}" for n in LOCAL_NAMES} | (set(LOCAL_NAMES) if port == 80 else set())
            if len(hosts) != 1:
                return False
            if hosts[0].strip().lower() in ok:
                return True
            hp = _split_host(hosts[0]) if allowed_hosts else None
            return hp is not None and host_allowed(hp[0], allowed_hosts)

        # -- behind a local proxy: what the proxy says about the browser's connection
        def _proxied(self) -> bool:
            """Forwarded headers count only when we were deliberately put behind a proxy (allowed hosts set)
            and this connection comes from this computer (where the proxy runs). Otherwise anyone could write
            them."""
            return bool(allowed_hosts) and _is_loopback(self.client_address[0])

        def _forwarded_last(self, name: str) -> str | None:
            """The right-most value of a forwarded header: the one our own proxy added. Entries to its left
            were sent by the client (ngrok and nginx append to them) and could say anything."""
            if not self._proxied():
                return None
            values = [v.strip() for h in (self.headers.get_all(name) or []) for v in h.split(",")]
            values = [v for v in values if v]
            return values[-1] if values else None

        def _scheme(self) -> str:
            """``https`` when our proxy says the browser connected over TLS, else ``http``."""
            proto = (self._forwarded_last("X-Forwarded-Proto") or "").lower()
            return proto if proto in ("http", "https") else "http"

        def _client_ip(self) -> tuple[str, bool]:
            """(address for the sign-in throttle, forwarded?). Behind our proxy, the address it saw; a
            forwarded value that is not an IP still counts as remote, under a fixed key."""
            fwd = self._forwarded_last("X-Forwarded-For")
            if fwd is not None:
                return _forwarded_ip(fwd) or "unparseable-forwarded-for", True
            return self.client_address[0], False

        def _cookie_attrs(self) -> str:
            return "HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if self._scheme() == "https" else "")

        # -- every response: security headers (also on errors sent by the base class)
        def end_headers(self):
            self.send_header("Content-Security-Policy", content_security_policy(self._nonce))
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            super().end_headers()

        # -- helpers
        def _send(self, code, body: bytes, ctype: str, headers=None):
            if ctype.startswith("text/html"):    # fresh nonce for NetSteg's own inline scripts
                from netsteg.theme import NONCE_MARK
                self._nonce = secrets.token_urlsafe(18)
                body = body.replace(NONCE_MARK.encode(), self._nonce.encode())
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _body(self, limit: int) -> bytes | None:
            """The request body, exactly Content-Length bytes. Answers 400 (missing digits, negative,
            several lengths, chunked, or fewer bytes than announced), 413 (over ``limit``) or 408 (client
            stalled past the socket timeout) itself and returns None."""
            lengths = self.headers.get_all("Content-Length") or []
            if self.headers.get("Transfer-Encoding") or len(lengths) > 1 or \
                    (lengths and not re.fullmatch(r"[0-9]{1,15}", lengths[0].strip())):
                self.close_connection = True
                self._json(400, {"error": "bad Content-Length"})
                return None
            n = int(lengths[0]) if lengths else 0
            if n > limit:
                self.close_connection = True
                self._json(413, {"error": f"file larger than {MAX_BYTES // 2**20} MB" if limit == MAX_BYTES
                                 else f"request larger than {limit // 1024} KB"})
                return None
            try:
                data = self.rfile.read(n) if n else b""
            except OSError:                     # includes the socket timeout
                self.close_connection = True
                try:
                    self._json(408, {"error": "request body not received in time"})
                except OSError:
                    pass
                return None
            if len(data) != n:
                self.close_connection = True
                self._json(400, {"error": "request body shorter than Content-Length"})
                return None
            return data

        def _is_admin(self, user) -> bool:
            return not login_required() or users.is_admin(user)

        def _keys(self, name: str | None) -> tuple:
            """Throttle keys: the user name (lower-cased; unknown names count the same), plus the client
            address unless it is loopback. Every browser on this computer arrives from 127.0.0.1 or ::1, so
            an address counter there would be one global lockout: one storm against any name would lock
            out every analyst. The per-user counter still applies. Behind a proxy every connection is
            loopback, so the address the proxy forwarded is used instead and is never exempt."""
            keys = (f"user:{(name or '').strip().lower()[:64]}",)
            ip, forwarded = self._client_ip()
            return keys if not forwarded and _is_loopback(ip) else keys + (f"addr:{ip}",)

        def _too_many(self, wait: int, page=None):
            return self._login_page(f"Too many attempts. Wait {wait} second{'s' if wait != 1 else ''} and try again.",
                                    page, status=429, headers={"Retry-After": str(wait)})

        def _json(self, code, obj, headers=None):
            self._send(code, json.dumps(obj).encode(), "application/json", headers)

        def _redirect(self, where, headers=None):
            self._send(303, b"", "text/plain", {"Location": where, **(headers or {})})

        def _cookie(self, name):
            from http.cookies import SimpleCookie
            try:
                c = SimpleCookie(self.headers.get("Cookie") or "")
            except Exception:
                return None
            return c[name].value if name in c else None

        def _token(self):
            return self._cookie("netsteg_session")

        def _account(self, user, msg="", err="", codes=None, enrol=None, status=200, headers=None):
            from netsteg import __version__
            from netsteg import web_pages as wp
            p = session.root / "audit.jsonl"
            mine = []
            if p.exists():
                for line in reversed(p.read_text(encoding="utf-8").splitlines()):
                    try:
                        r = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if r.get("user") == user:
                        mine.append(r)
                        if len(mine) == 12:
                            break
            setup = None
            if enrol:
                setup = {"secret": enrol, "uri": auth.otpauth_uri(enrol, user), "qr": auth.qr_svg(auth.otpauth_uri(enrol, user)),
                         "grouped": " ".join(enrol[i:i + 4] for i in range(0, len(enrol), 4))}
            body = wp.render(wp.ACCOUNT, active="account", user=user, can_setup=False, me=users.get(user), user_mfa=users.has_mfa(user),
                             msg=msg, err=err, codes=codes, setup=setup, activity=mine, version=__version__,
                             describe=session.describe(), n_users=len(users.users), is_admin=self._is_admin(user),
                             audit_head=auth.audit_head(session.root))
            return self._send(status, body.encode(), "text/html; charset=utf-8", headers)

        def _account_post(self, path, body):
            from urllib.parse import parse_qs
            ok, user = self._user()
            if not ok:
                return self._redirect("/login")
            form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}
            keys = self._keys(user)
            if path in ("/account/password", "/account/mfa/enable", "/account/mfa/recovery", "/account/mfa/disable"):
                wait = sessions.throttle.wait(*keys)       # these check a password or a code
                if wait:
                    return self._account(user, err=f"Too many attempts. Wait {wait} second{'s' if wait != 1 else ''} "
                                                   "and try again.", status=429, headers={"Retry-After": str(wait)})

            def failed():
                lock = sessions.throttle.fail(*keys)
                auth.audit(session.root, user, "account_check_failed", request=path, locked_for=lock)

            if path == "/account/password":
                if form.get("new") != form.get("new2"):
                    return self._account(user, err="The two new passwords do not match.", status=400)
                if users.has_mfa(user) and users.mfa_check(user, form.get("code", "")) is None:
                    failed()
                    return self._account(user, err="Enter a valid authentication code to change your password.", status=400)
                try:
                    users.set_password(user, form.get("current", ""), form.get("new", ""))
                except ValueError as exc:
                    failed()
                    return self._account(user, err=str(exc).capitalize() + ".", status=400)
                ended = sessions.end_user(user, keep=self._token())
                auth.audit(session.root, user, "password_changed", other_sessions_ended=ended)
                return self._account(user, msg="Password changed." + (f" Signed out {ended} other session(s)." if ended else ""))
            if path == "/account/mfa/start":
                if users.has_mfa(user):
                    return self._redirect("/account#mfa")
                return self._account(user, enrol=users.mfa_begin(user))
            if path == "/account/mfa/enable":
                codes = users.mfa_enable(user, form.get("code", ""))
                if codes is None:
                    failed()
                    pend = users.mfa_pending(user)
                    return self._account(user, err="That code did not match. Make sure you scanned the code below and enter the newest 6 digits.",
                                         enrol=pend, status=400)
                auth.audit(session.root, user, "mfa_enabled")
                return self._account(user, msg="Two-factor sign-in is on. Save your recovery codes now: they are shown only once.", codes=codes)
            if path == "/account/mfa/recovery":
                codes = users.mfa_regenerate(user, form.get("code", ""))
                if codes is None:
                    failed()
                    return self._account(user, err="That code is not valid.", status=400)
                auth.audit(session.root, user, "mfa_recovery_regenerated")
                return self._account(user, msg="New recovery codes made. The old ones no longer work.", codes=codes)
            if path == "/account/mfa/disable":
                if not users.check(user, form.get("password", "")) or users.mfa_check(user, form.get("code", "")) is None:
                    failed()
                    return self._account(user, err="To turn off two-factor sign-in, enter your password and a valid code.", status=400)
                users.mfa_disable(user)
                auth.audit(session.root, user, "mfa_disabled")
                return self._account(user, msg="Two-factor sign-in is off. Your account is protected by your password only.")
            return self._json(404, {"error": "not found"})

        def _user(self):
            """(allowed, user). Open mode: allowed with no user."""
            if not login_required():
                return True, None
            u = sessions.user(self._token())
            return u is not None, u

        def _local_origin(self) -> bool:
            # Refuse requests a web page on another site (or another port on this machine) could make.
            # With Referrer-Policy: no-referrer, browsers send "Origin: null" even on the portal's own
            # POSTs, so "null" is accepted only with Sec-Fetch-Site: same-origin, a header pages cannot
            # set (a sandboxed iframe on another site also sends "null", but with cross-site).
            origin, site = self.headers.get("Origin"), self.headers.get("Sec-Fetch-Site")
            if site is not None and site not in ("same-origin", "none"):
                return False
            if origin is None:
                return True
            if origin == "null":
                return site == "same-origin"
            port = self.server.server_address[1]
            origin = origin.lower()
            if origin in {f"http://{h}:{port}" for h in LOCAL_NAMES}:
                return True
            # An allowed proxied name, over http or https on any port, and the same name the request
            # was sent to (one allowed host may not post to another). When our proxy says which scheme
            # the browser used, the Origin must use it too.
            scheme, sep, rest = origin.partition("://")
            if not allowed_hosts or not sep or scheme not in ("http", "https"):
                return False
            if self._forwarded_last("X-Forwarded-Proto") is not None and scheme != self._scheme():
                return False
            hp, own = _split_host(rest), _split_host((self.headers.get("Host") or ""))
            return hp is not None and own is not None and hp[0] == own[0] and host_allowed(hp[0], allowed_hosts)

        def _login_page(self, error="", page=None, status=None, headers=None):
            import html
            default = auth.LOGIN_PAGE if allow_signup else auth.LOGIN_PAGE_NO_SIGNUP
            body = (page or default).replace("__ERROR__", html.escape(error)).encode()
            self._send(status or (200 if not error else 401), body, "text/html; charset=utf-8", headers)

        def _start_session(self, name, action, **fields):
            token = sessions.create(name)
            users.touch(name)
            auth.audit(session.root, name, action, **fields)
            return self._redirect("/", {"Set-Cookie": f"netsteg_session={token}; {self._cookie_attrs()}; "
                                                      f"Max-Age={auth.SESSION_HOURS * 3600}"})

        # -- GET
        def do_GET(self):
            path = unquote(urlparse(self.path).path)
            if path == "/login":
                return self._login_page() if login_required() else self._redirect("/setup")
            if path == "/setup":
                if users is None or login_required():
                    return self._redirect("/")
                return self._login_page(page=auth.SETUP_PAGE)
            if path == "/login/mfa":
                if not login_required() or sessions.pending_user(self._cookie("netsteg_mfa")) is None:
                    return self._redirect("/login")
                return self._login_page(page=auth.MFA_PAGE)
            if path == "/signup":
                if users is None or not allow_signup:
                    return self._redirect("/login")
                if not login_required():
                    return self._redirect("/setup")
                return self._login_page(page=auth.SIGNUP_PAGE)
            if path == "/favicon.svg":
                from netsteg.theme import LOGO_SVG
                return self._send(200, LOGO_SVG.encode(), "image/svg+xml")
            if path == "/support":
                import platform

                from netsteg import __version__
                from netsteg import web_pages as wp
                ok, user = self._user()
                info = "\n".join([f"NetSteg-Triage {__version__}", f"Python {platform.python_version()} on {platform.system()} {platform.machine()}",
                                  session.describe(), f"Scan types: {', '.join(session.available_types())}",
                                  f"Files scanned: {len(session.artifacts)}", f"Sign-in: {'on' if login_required() else 'off'}"
                                  + (", sign-up allowed" if login_required() and allow_signup else "")])
                return self._send(200, wp.render(wp.SUPPORT, active="support", user=user if ok else None,
                                                 is_admin=bool(ok and self._is_admin(user)),
                                                 user_mfa=bool(ok and user and users is not None and users.has_mfa(user)),
                                                 can_setup=users is not None and not login_required(),
                                                 repo=wp.REPO_URL, sysinfo=info, version=__version__,
                                                 work=str(session.root)).encode(), "text/html; charset=utf-8")
            ok, user = self._user()
            if not ok:
                return self._json(401, {"error": "sign in first"}) if path.startswith("/api/") else self._redirect("/login")
            if path == "/account":
                if not login_required() or not user:
                    return self._redirect("/setup" if users is not None else "/")
                return self._account(user)
            if path == "/api/assistant":
                return self._json(200, {"ai": ai.info() if ai is not None else None})
            if path == "/api/state":
                return self._json(200, {"user": user, "login": login_required(), "can_setup": users is not None,
                                        "role": users.role(user) if login_required() else None,
                                        "admin": self._is_admin(user),
                                        "mfa": bool(users is not None and user and users.has_mfa(user)),
                                        "scan_types": session.available_types(),
                                        "home": str(Path.home()), "sweep": session.sweep_state,
                                        "decisions": session.decisions()})
            if path == "/api/sweep":
                return self._json(200, {**session.sweep_state, "counts": session.counts})
            from netsteg import web_pages as wp
            page_ctx = {"user": user, "can_setup": users is not None and not login_required(),
                        "user_mfa": bool(users is not None and user and users.has_mfa(user)),
                        "is_admin": self._is_admin(user), "audit_head": auth.audit_head(session.root)}
            html_type = "text/html; charset=utf-8"
            if path in ("/", "/index.html"):
                return self._send(200, wp.render(wp.HOME, active="home", home=str(Path.home()),
                                                 scan_types=session.available_types(), recent=session.recent(),
                                                 total=len(session.artifacts), describe=session.describe(),
                                                 high=session.counts.get("high", 0),
                                                 decided=sum(1 for d in session.decisions().values() if d.get("decision")),
                                                 **page_ctx).encode(), html_type)
            if path == "/search":
                from urllib.parse import parse_qs
                q = (parse_qs(urlparse(self.path).query).get("q") or [""])[0].strip()
                hits = session.find(q)
                if len(hits) == 1 and q.lower() in (hits[0]["sha256"], hits[0]["artifact_id"].lower()) or \
                        len(hits) == 1 and len(q) in (32, 40, 64):
                    return self._redirect("/file/" + hits[0]["sha256"])
                return self._send(200, wp.render(wp.NOT_FOUND, results=hits, q=q, active="", **page_ctx).encode(), html_type)
            if path.startswith("/file/") and path.count("/") >= 3:
                from urllib.parse import parse_qs
                from netsteg import forensics as fx
                parts = path.split("/")            # ['', 'file', sha, view, ...]
                a = session.by_sha(parts[2])
                q = parse_qs(urlparse(self.path).query)
                if a is None:
                    return self._json(404, {"error": "not found"})
                try:
                    if parts[3] == "plane":
                        c = int((q.get("c") or ["0"])[0]); b = int((q.get("b") or ["0"])[0])
                        if not (0 <= c <= 2 and 0 <= b <= 7):
                            return self._json(400, {"error": "channel 0-2, bit 0-7"})
                        return self._send(200, fx.bit_plane_png(a["path"], c, b), "image/png")
                    if parts[3] == "limits":
                        return self._json(200, session.limits(a))
                    if parts[3] == "histogram":
                        return self._json(200, fx.pair_histogram(a["path"], int((q.get("c") or ["0"])[0])))
                    if parts[3] == "payload" and len(parts) == 5:
                        name, blob = session.payload_bytes(a, int(parts[4].split(".")[0]))
                        auth.audit(session.root, user, "payload_export", artifact_id=a["artifact_id"],
                                   sha256=a["sha256"], file=name, bytes=len(blob))
                        return self._send(200, blob, "application/octet-stream",
                                          {"Content-Disposition": f'attachment; filename="{name}"'})
                except (ValueError, IndexError, OSError) as exc:
                    return self._json(400, {"error": str(exc)})
                return self._json(404, {"error": "not found"})
            if path.startswith("/file/"):
                key = path[len("/file/"):]
                as_json = key.endswith(".json")
                a = session.by_sha(key[:-5] if as_json else key)
                if a is None:
                    return self._send(404, wp.render(wp.NOT_FOUND, results=[], q=key, active="", **page_ctx).encode(), html_type)
                if as_json:
                    ctx = session.file_context(a)
                    return self._json(200, {"artifact": a, "triage": ctx["t"], "verdict": ctx["verdict"],
                                            "anatomy": ctx["anatomy"], "payloads": ctx["payloads"],
                                            "hashes": ctx["hashes"], "layers": ctx["layers"],
                                            "decision": ctx["decision"], "history": ctx["history"]})
                return self._send(200, wp.render(wp.FILE, active="", **session.file_context(a), **page_ctx).encode(), html_type)
            if path == "/downloads":
                from netsteg import releases as rel
                root = rel.source_root()
                src = None
                if root is not None:
                    data, digest, nfiles = rel.build_source_zip(root)
                    src = {"sha256": digest, "files": nfiles, "size": f"{len(data) / 2**20:.1f} MB" if len(data) > 2**20 else f"{len(data) // 1024} KB"}
                rows = [{**r, "urls": rel.archive_urls(r["tag"]) if r["tag"] else None} for r in rel.RELEASES]
                latest = next(({**r, "urls": rel.archive_urls(r["tag"])} for r in rel.RELEASES if r["status"] == "released"), None)
                return self._send(200, wp.render(wp.DOWNLOADS, active="downloads", releases=rows, latest=latest, src=src,
                                                 known_tags=[r["tag"] for r in rel.RELEASES if r["tag"]],
                                                 **page_ctx).encode(), html_type)
            if path == "/downloads/source.zip":
                from netsteg import __version__
                from netsteg import releases as rel
                root = rel.source_root()
                if root is None:
                    return self._json(404, {"error": "this copy was installed as a package; download it from GitHub"})
                data, digest, nfiles = rel.build_source_zip(root)
                auth.audit(session.root, user, "source_download", version=__version__, sha256=digest, files=nfiles)
                return self._send(200, data, "application/zip",
                                  {"Content-Disposition": f'attachment; filename="NetSteg-Triage-{__version__}.zip"'})
            if path == "/evaluation":
                return self._send(200, wp.render(wp.EVALUATION, active="eval", **session.evaluation_context(), **page_ctx).encode(), html_type)
            if path.startswith("/results/") and path.endswith("/roc.png"):
                from netsteg.experiment import find_results
                from netsteg.releases import source_root
                name = path.split("/")[2]
                hit = next((r for r in find_results(source_root(), Path.cwd(), session.root.parent) if Path(r["_path"]).name == name), None)
                png = Path(hit["_path"]) / "roc.png" if hit else None
                if png is None or not png.exists():
                    return self._json(404, {"error": "not found"})
                return self._send(200, png.read_bytes(), "image/png")
            if path == "/network":
                return self._send(200, wp.render(wp.NETWORK, active="net", **session.network_context(), **page_ctx).encode(), html_type)
            if path == "/case":
                from netsteg import __version__
                auth.audit(session.root, user, "case_report")
                return self._send(200, wp.render(wp.CASE, active="case", version=__version__, prepared_by=user,
                                                 generated=auth.now_iso(), repo=wp.REPO_URL,
                                                 **session.case_context(), **page_ctx).encode(), html_type)
            if path == "/api/audit/verify":
                return self._json(200, auth.verify_audit(session.root))
            if path == "/api/audit":
                p = session.root / "audit.jsonl"
                rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []
                from netsteg.safe_text import deep_clean
                # for the audit viewer: evidence names lose control and bidi characters (audit.jsonl keeps them)
                return self._json(200, {"entries": deep_clean(rows[-1000:][::-1])})
            if path in ("/dashboard", "/report.html"):
                target = session.root / "report.html"
            else:                                  # checked as sent: urlparse/unquote would hide "..", %2e%2e, %2f
                target = static_file(session.root, self.path.split("?", 1)[0].split("#", 1)[0])
                if target is None:
                    return self._json(404, {"error": "not found"})
            if not target.is_file():
                return self._json(404, {"error": "not found"})
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if ctype.startswith("text/"):         # case files are written as UTF-8; say so, or browsers guess
                ctype += "; charset=utf-8"
            self._send(200, target.read_bytes(), ctype)

        # -- POST
        def do_POST(self):
            if not self._local_origin():
                return self._json(403, {"error": "cross-site request refused"})
            path = urlparse(self.path).path
            raw = self._body(MAX_BYTES if path == "/api/scan" else SMALL_BODY)
            if raw is None:                       # 400 / 408 / 413 already sent
                return None
            from urllib.parse import parse_qs

            if path == "/setup" and users is not None and not login_required():
                form = parse_qs(raw.decode("utf-8", "replace"))
                name = (form.get("user") or [""])[0].strip()
                pw, pw2 = (form.get("password") or [""])[0], (form.get("password2") or [""])[0]
                if pw != pw2:
                    return self._login_page("The two passwords do not match.", auth.SETUP_PAGE)
                try:
                    users.add(name, pw, role="admin", first=True)     # refused if another setup won the race
                except auth.AccountExists:
                    return self._redirect("/login")
                except ValueError as exc:
                    return self._login_page(str(exc).capitalize() + ".", auth.SETUP_PAGE)
                return self._start_session(name, "account_created")
            if path == "/signup" and users is not None and allow_signup and login_required():
                form = parse_qs(raw.decode("utf-8", "replace"))
                name = (form.get("user") or [""])[0].strip()
                pw, pw2 = (form.get("password") or [""])[0], (form.get("password2") or [""])[0]
                keys = self._keys(name)
                wait = sessions.throttle.wait(*keys)
                if wait:
                    return self._too_many(wait, auth.SIGNUP_PAGE)
                if pw != pw2:
                    return self._login_page("The two passwords do not match.", auth.SIGNUP_PAGE)
                if name in users.users:          # a probe for names: slowed like a wrong password
                    sessions.throttle.fail(*keys)
                    return self._login_page("That user name is taken. Choose another or sign in.", auth.SIGNUP_PAGE)
                try:
                    users.add(name, pw, role="analyst", new=True)     # re-checked under the lock: never resets a password
                except auth.AccountExists:
                    sessions.throttle.fail(*keys)
                    return self._login_page("That user name is taken. Choose another or sign in.", auth.SIGNUP_PAGE)
                except ValueError as exc:
                    return self._login_page(str(exc).capitalize() + ".", auth.SIGNUP_PAGE)
                return self._start_session(name, "account_created")
            if path == "/login" and login_required():
                form = parse_qs(raw.decode("utf-8", "replace"))
                name, pw = (form.get("user") or [""])[0].strip(), (form.get("password") or [""])[0]
                keys = self._keys(name)
                wait = sessions.throttle.wait(*keys)      # before the password hash: a refusal costs nothing
                if wait:
                    return self._too_many(wait)
                if users.check(name, pw):             # unknown names pay for the same hash (no timing hint)
                    if users.has_mfa(name):
                        tok = sessions.create_pending(name)
                        auth.audit(session.root, name, "sign_in_password_ok", mfa="required")
                        return self._redirect("/login/mfa", {"Set-Cookie": f"netsteg_mfa={tok}; {self._cookie_attrs()}; Max-Age=300"})
                    sessions.throttle.clear(keys[0])
                    return self._start_session(name, "sign_in")
                lock = sessions.throttle.fail(*keys)
                auth.audit(session.root, None, "sign_in_failed", attempted_user=name[:64], locked_for=lock)
                return self._login_page("Wrong user name or password.")
            if path == "/login/mfa" and login_required():
                form = parse_qs(raw.decode("utf-8", "replace"))
                tok = self._cookie("netsteg_mfa")
                name = sessions.pending_user(tok)
                if name is None:
                    return self._login_page("That sign-in took too long. Enter your password again.")
                keys = self._keys(name)
                wait = sessions.throttle.wait(*keys)
                if wait:
                    return self._too_many(wait, auth.MFA_PAGE)
                how = users.mfa_check(name, (form.get("code") or [""])[0])     # one-time or recovery code
                if how is None:
                    lock = sessions.throttle.fail(*keys)
                    tries = sessions.pending_failed(tok)
                    auth.audit(session.root, name, "mfa_failed", attempt=tries, locked_for=lock)
                    if tries >= auth.MFA_TRIES:
                        return self._login_page(f"{auth.MFA_TRIES} wrong codes. Enter your password again.", status=401,
                                                headers={"Set-Cookie": f"netsteg_mfa=; {self._cookie_attrs()}; Max-Age=0"})
                    return self._login_page("That code is not valid. Check the time on your phone and try the newest code.", auth.MFA_PAGE)
                sessions.pending_user(tok, consume=True)
                sessions.throttle.clear(keys[0])
                if how == "recovery":
                    left = users.get(name)["recovery_left"]
                    return self._start_session(name, "sign_in", mfa="recovery_code", recovery_left=left)
                return self._start_session(name, "sign_in", mfa="totp")
            if path.startswith("/account/") and login_required():
                return self._account_post(path, raw)
            if path == "/logout":
                _, user = self._user()
                sessions.end(self._token())
                if user:
                    auth.audit(session.root, user, "sign_out")
                return self._redirect("/login" if login_required() else "/",
                                      {"Set-Cookie": f"netsteg_session=; {self._cookie_attrs()}; Max-Age=0"})

            ok, user = self._user()
            if not ok:
                return self._json(401, {"error": "sign in first"})
            if path in ADMIN_ONLY and not self._is_admin(user):
                auth.audit(session.root, user, "denied", request=path, role=users.role(user))
                return self._json(403, {"error": f"Only an administrator can {ADMIN_ONLY[path]}. An administrator can "
                                                 f"give you the role with: netsteg users role {user} admin"})
            if path == "/api/assistant":
                from netsteg.assistant import Assistant
                try:
                    body = json.loads(raw or b"{}")
                except json.JSONDecodeError:
                    return self._json(400, {"error": "bad request"})
                sha = str(body.get("sha") or "")[:64] or None
                use_ai = ai is not None and bool(body.get("ai"))
                hist = body.get("history") if isinstance(body.get("history"), list) else None
                r = Assistant(session).ask(str(body.get("q") or ""), sha, ai=ai if use_ai else None, history=hist,
                                           lock=session.lock)
                auth.audit(session.root, user, "assistant_query", intent=r["intent"], mode=r["mode"],
                           **({"ai_host": ai.host} if use_ai else {}))
                return self._json(200, r)
            if path == "/api/reset":
                if session.sweep_state.get("running"):
                    return self._json(409, {"error": "stop the sweep first"})
                session.reset()
                auth.audit(session.root, user, "reset")
                return self._json(200, {"message": "cleared"})
            if path == "/api/sweep":
                try:
                    body = json.loads(raw or b"{}")
                    st = session.sweep_start(str(body.get("path") or "~"),
                                             str(body.get("scan_type") or "standard").lower(), user,
                                             bool(body.get("include_system")), int(body.get("min_side", 64)))
                except (ValueError, json.JSONDecodeError) as exc:
                    return self._json(400, {"error": str(exc)})
                return self._json(200, st)
            if path == "/api/sweep/cancel":
                session.sweep_cancel()
                return self._json(200, {"message": "cancelling"})
            if path == "/api/rescan":
                try:
                    body = json.loads(raw or b"{}")
                    msg = session.rescan(str(body.get("id", "")), str(body.get("scan_type", "deep")).lower(), user)
                except (ValueError, json.JSONDecodeError, OSError) as exc:
                    return self._json(400, {"error": str(exc)})
                auth.audit(session.root, user, "rescan", artifact_id=body.get("id"), scan_type=body.get("scan_type"), result=msg)
                return self._json(200, {"message": msg})
            if path == "/api/decision":
                try:
                    body = json.loads(raw or b"{}")
                    rec = session.decide(str(body.get("id", "")), str(body.get("decision", "")),
                                         str(body.get("note", "")), user)
                except (ValueError, json.JSONDecodeError) as exc:
                    return self._json(400, {"error": str(exc)})
                if not body.get("note_only"):
                    auth.audit(session.root, user, "decision", artifact_id=body.get("id"), decision=rec["decision"])
                return self._json(200, rec)
            if path != "/api/scan":
                return self._json(404, {"error": "not found"})
            if not raw:
                return self._json(400, {"error": "empty file"})
            data = raw
            name = Path(unquote(self.headers.get("X-Filename") or "upload")).name[:200] or "upload"
            try:
                msg = session.scan(name, data, user, (self.headers.get("X-Scan-Type") or "standard").lower())
            except ValueError as exc:
                return self._json(415, {"error": str(exc)})
            except Exception as exc:                     # keep the server up; report the failure
                return self._json(500, {"error": f"scan failed: {exc}"})
            import hashlib
            auth.audit(session.root, user, "scan", filename=name, sha256=hashlib.sha256(data).hexdigest(),
                       bytes=len(data), scan_type=(self.headers.get("X-Scan-Type") or "standard").lower(), result=msg)
            sha = hashlib.sha256(data).hexdigest()
            report = "/dashboard" if data[:4] in PCAP_MAGIC else f"/file/{sha}"
            return self._json(200, {"message": msg, "sha256": sha, "report": report})

    return Handler


def default_model_files(work_dirs=("demo_run",)) -> tuple[str | None, str | None]:
    """Use the model and thresholds from a previous ``netsteg demo`` if present."""
    for d in work_dirs:
        m, t = Path(d) / "model" / "layer3.joblib", Path(d) / "model" / "thresholds.json"
        if m.exists() and t.exists():
            return str(m), str(t)
    return None, None


def serve(work="scan_session", model=None, thresholds=None, port=8765, open_browser=True,
          allow_signup: bool = False, ai=None) -> None:
    from netsteg.auth import UserStore

    if model is None and thresholds is None:
        model, thresholds = default_model_files()
    session = ScanSession(work, model=model, thresholds=thresholds)
    users = UserStore(Path(work) / "users.json")
    allowed = allowed_hosts_from(os.environ.get("NETSTEG_ALLOWED_HOST"))
    # Always this computer only: a reverse proxy or tunnel for the names above connects here locally.
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(session, users, allow_signup=allow_signup, ai=ai,
                                                                  allowed_hosts=allowed))
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"NetSteg scan page: {url}")
    if allowed:
        print(f"  Also answering, through a local reverse proxy, to: {', '.join(allowed)} (NETSTEG_ALLOWED_HOST)."
              + ("" if users else " No account exists yet: set up sign-in before sharing the address."))
    print(f"  {session.describe()}")
    if users:
        print(f"  Sign-in required ({len(users.users)} account(s)). Manage with `netsteg users`."
              + (" New analysts can create an account on the sign-in page (--allow-signup)." if allow_signup else
                 f" Self sign-up is off: add analysts with `netsteg users add <name> --work {work}`"
                 " (or start with --allow-signup)."))
    else:
        print("  Sign-in is not set up yet: click \"Set up sign-in\" on the page "
              f"(or run: netsteg users add <name> --work {work})")
    if ai is not None:
        where = "on this computer" if ai.local else f"online at {ai.host}"
        print(f"  Assistant AI mode available: {ai.model} {where}"
              + (" (IPs and file names masked)" if ai.redact else "") + ". Analysts switch it on in the assistant.")
    if session.ml_note:
        print(f"  {session.ml_note}  (run `netsteg demo` once to train a model)")
    if not session.op_model:
        print("  No thresholds file: using built-in fire points. Run `netsteg demo` once for fitted thresholds.")
    print(f"  Scanned files are kept in {Path(work).resolve()}. Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        httpd.server_close()
