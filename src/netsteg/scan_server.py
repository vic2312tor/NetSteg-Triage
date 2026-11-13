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
import shutil
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

MAX_BYTES = 200 * 1024 * 1024
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")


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
        layers = ["structural", "chi-square", "RS", "SPA"] + (["ML"] if self.ml is not None else [])
        txt = "Local scan · layers: " + ", ".join(layers)
        txt += " · thresholds: " + (Path(self.thresholds_path).name if self.op_model else "built-in")
        return txt

    # -- scanning
    def _add_png(self, data: bytes, filename: str, origin: dict) -> dict | None:
        import hashlib

        from netsteg.extraction.artifacts import png_size
        from netsteg.extraction.carver import validate_png
        from netsteg.pipeline import detect_one

        sha = hashlib.sha256(data).hexdigest()
        dup = next((a for a in self.artifacts if a["sha256"] == sha), None)
        if dup is not None:
            return None
        aid = self._next_id()
        path = self.root / "artifacts" / f"{aid}.png"
        path.write_bytes(data)
        w, h = png_size(data)
        v = validate_png(data)
        rec = {"artifact_id": aid, "sha256": sha, "path": str(path), "filename": filename,
               "size_bytes": len(data), "width": w, "height": h, "status": v.status,
               "validation": v.as_dict(), "pcap_sha256": None, "stream_id": None,
               "first_seen": datetime.now(timezone.utc).isoformat(timespec="seconds"), **origin}
        dets, errs = detect_one(path, aid, self.ml)
        self.artifacts.append(rec)
        self.detections.extend(dets)
        return {"artifact_id": aid, "errors": errs}

    def scan(self, name: str, data: bytes) -> str:
        """Scan one uploaded file; returns a one-line summary for the page."""
        with self.lock:
            if data.startswith(PNG_SIG):
                r = self._add_png(data, name, {"protocol": "upload", "src": "local file", "dst": "-",
                                               "discovered_by": "upload"})
                msg = "already scanned (same SHA-256)" if r is None else f"scanned as {r['artifact_id']}"
            elif data[:4] in PCAP_MAGIC:
                msg = self._scan_pcap(name, data)
            else:
                raise ValueError("not a PNG or a pcap/pcapng capture (JPEG and other formats are not analysed)")
            self.render()
            return msg

    def _scan_pcap(self, name: str, data: bytes) -> str:
        from netsteg.extraction.artifacts import extract_pngs

        tmp = self.root / "_pcap"
        if tmp.exists():
            shutil.rmtree(tmp)
        tmp.mkdir()
        cap = tmp / "upload.pcap"
        cap.write_bytes(data)
        try:
            found = extract_pngs(cap, tmp / "out")
            new = 0
            for a in found:
                body = Path(a["path"]).read_bytes()
                origin = {k: a.get(k) for k in ("protocol", "src", "dst", "discovered_by", "also_found_by",
                                                "stream_id", "pcap_sha256", "first_seen", "uri")}
                origin["capture"] = name
                if self._add_png(body, a.get("filename") or a.get("uri") or f"{name}:{a['artifact_id']}",
                                 origin) is not None:
                    new += 1
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return f"{len(found)} PNG(s) carved from the capture, {new} new"

    def reset(self) -> None:
        with self.lock:
            shutil.rmtree(self.root / "artifacts", ignore_errors=True)
            (self.root / "artifacts").mkdir(parents=True)
            self.artifacts, self.detections = [], []
            self.render()

    # -- report
    def render(self) -> Path:
        from netsteg.pipeline import report_details
        from netsteg.reporter import TriageReporter
        from netsteg.scoring.fusion import fuse, write_triage

        triage = fuse(self.detections, self.artifacts, operating_points=self.op_model) if self.artifacts else []
        self._write("artifacts.jsonl", self.artifacts)
        self._write("detections.jsonl", self.detections)
        write_triage(triage, self.root / "triage.jsonl")
        details = report_details(self.artifacts, self.detections, triage, self.op_model, self.root)
        out = TriageReporter(triage).to_html(self.root / "report.html", title="NetSteg Scan",
                                              pcap_name=self.describe(), details=details, upload=True)
        TriageReporter(triage).to_csv(self.root / "report.csv")
        return out


def make_handler(session: ScanSession):
    class Handler(BaseHTTPRequestHandler):
        server_version = "NetStegScan/1"

        def log_message(self, fmt, *args):      # keep the terminal quiet
            pass

        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _local_origin(self) -> bool:
            # Refuse requests a web page on another site could make on this machine.
            origin = self.headers.get("Origin")
            return origin is None or urlparse(origin).hostname in ("127.0.0.1", "localhost")

        def do_GET(self):
            path = unquote(urlparse(self.path).path)
            if path in ("/", "/index.html", "/report.html"):
                target = session.root / "report.html"
            else:
                target = (session.root / path.lstrip("/")).resolve()
                allowed = (session.root / "artifacts").resolve()
                if allowed not in target.parents and target.name not in ("report.csv", "triage.jsonl"):
                    return self._json(404, {"error": "not found"})
            if not target.is_file():
                return self._json(404, {"error": "not found"})
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mimetypes.guess_type(target.name)[0] or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if not self._local_origin():
                return self._json(403, {"error": "cross-site request refused"})
            path = urlparse(self.path).path
            if path == "/api/reset":
                session.reset()
                return self._json(200, {"message": "cleared"})
            if path != "/api/scan":
                return self._json(404, {"error": "not found"})
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0:
                return self._json(400, {"error": "empty file"})
            if n > MAX_BYTES:
                return self._json(413, {"error": f"file larger than {MAX_BYTES // 2**20} MB"})
            data = self.rfile.read(n)
            name = Path(unquote(self.headers.get("X-Filename") or "upload")).name[:200] or "upload"
            try:
                return self._json(200, {"message": session.scan(name, data)})
            except ValueError as exc:
                return self._json(415, {"error": str(exc)})
            except Exception as exc:                     # keep the server up; report the failure
                return self._json(500, {"error": f"scan failed: {exc}"})

    return Handler


def default_model_files(work_dirs=("demo_run",)) -> tuple[str | None, str | None]:
    """Use the model and thresholds from a previous ``netsteg demo`` if present."""
    for d in work_dirs:
        m, t = Path(d) / "model" / "layer3.joblib", Path(d) / "model" / "thresholds.json"
        if m.exists() and t.exists():
            return str(m), str(t)
    return None, None


def serve(work="scan_session", model=None, thresholds=None, port=8765, open_browser=True) -> None:
    if model is None and thresholds is None:
        model, thresholds = default_model_files()
    session = ScanSession(work, model=model, thresholds=thresholds)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(session))
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"NetSteg scan page: {url}")
    print(f"  {session.describe()}")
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
