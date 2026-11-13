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
import shutil
import threading
import time
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

MAX_BYTES = 200 * 1024 * 1024
PNG_SIG = b"\x89PNG\r\n\x1a\n"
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
                 scan_type: str = "standard") -> dict:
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
            dets, errs = detect_one(dup["path"], dup["artifact_id"], self.ml, missing)
            self.detections.extend(dets)
            dup["scan_type"] = scan_type
            dup.setdefault("rescanned", []).append({"by": user, "scan_type": scan_type,
                                                    "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            return {"artifact_id": dup["artifact_id"], "status": "upgraded", "errors": errs}
        aid = self._next_id()
        path = self.root / "artifacts" / f"{aid}.png"
        path.write_bytes(data)
        w, h = png_size(data)
        v = validate_png(data)
        rec = {"artifact_id": aid, "sha256": sha, "path": str(path), "filename": filename,
               "size_bytes": len(data), "width": w, "height": h, "status": v.status,
               "validation": v.as_dict(), "pcap_sha256": None, "stream_id": None,
               "first_seen": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "scanned_by": user, "scan_type": scan_type, **origin}
        dets, errs = detect_one(path, aid, self.ml, groups)
        self.artifacts.append(rec)
        self.detections.extend(dets)
        return {"artifact_id": aid, "status": "new", "errors": errs}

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
            if data.startswith(PNG_SIG):
                r = self._add_png(data, name, {"protocol": "upload", "src": "local file", "dst": "-",
                                               "discovered_by": "upload"}, user, scan_type)
                msg = {"new": f"{label} scan as {r['artifact_id']}",
                       "upgraded": f"{r['artifact_id']} upgraded to a {label} scan",
                       "duplicate": f"already scanned as {r['artifact_id']} (same SHA-256)"}[r["status"]]
            elif data[:4] in PCAP_MAGIC:
                msg = self._scan_pcap(name, data, user, scan_type)
            else:
                raise ValueError("not a PNG or a pcap/pcapng capture (JPEG and other formats are not analysed)")
            self.render()
            return f"{msg} ({_t.time() - t0:.1f} s)"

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
            new = upgraded = 0
            for a in found:
                body = Path(a["path"]).read_bytes()
                origin = {k: a.get(k) for k in ("protocol", "src", "dst", "discovered_by", "also_found_by",
                                                "stream_id", "pcap_sha256", "first_seen", "uri")}
                origin["capture"] = name
                r = self._add_png(body, a.get("filename") or a.get("uri") or f"{name}:{a['artifact_id']}",
                                  origin, user, scan_type)
                new += r["status"] == "new"
                upgraded += r["status"] == "upgraded"
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        extra = f", {upgraded} upgraded" if upgraded else ""
        return f"{SCAN_LABELS[scan_type]} scan: {len(found)} PNG(s) carved from the capture, {new} new{extra}"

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
                            "min_side": min_side}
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
                if os.path.islink(full):
                    continue
                keep.append(d)
            dirnames[:] = sorted(keep)
            self.sweep_state["folders"] += 1
            for f in sorted(filenames):
                if f.lower().endswith(".png"):
                    yield here / f
            if self._sweep_cancel.is_set():
                return

    def _sweep(self, root: Path, scan_type: str, user, include_system: bool, min_side: int) -> None:
        import time as _t

        from netsteg import auth
        from netsteg.extraction.artifacts import png_size

        st = self.sweep_state
        auth.audit(self.root, user, "sweep_start", folder=str(root), scan_type=scan_type,
                   include_system=include_system, min_side=min_side)
        last_render = _t.time()
        try:
            for path in self._walk(root, include_system):
                if self._sweep_cancel.is_set():
                    break
                st["pngs_found"] += 1
                st["current"] = str(path)
                try:
                    if path.stat().st_size > MAX_BYTES:
                        continue
                    with open(path, "rb") as fh:
                        head = fh.read(32)
                    if not head.startswith(PNG_SIG):
                        continue
                    w, h = png_size(head)
                    if w is not None and min(w, h) < min_side:
                        st["skipped_small"] += 1
                        continue
                    data = path.read_bytes()
                    origin = {"protocol": "disk", "src": _short(path.parent), "dst": "-", "discovered_by": "sweep",
                              "source_path": str(path),
                              "first_seen": datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
                              .isoformat(timespec="seconds")}
                    with self.lock:
                        r = self._add_png(data, path.name, origin, user, scan_type)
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
            st.update({"running": False, "current": "", "cancelled": self._sweep_cancel.is_set(),
                       "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"), **self.counts})
            auth.audit(self.root, user, "sweep_done", folder=str(root), scan_type=scan_type,
                       pngs_found=st["pngs_found"], scanned=st["scanned"], high=self.counts["high"],
                       cancelled=st["cancelled"])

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

        triage = fuse(self.detections, self.artifacts, operating_points=self.op_model) if self.artifacts else []
        self.counts = {t: sum(r["tier"] == t for r in triage) for t in ("high", "medium", "low")}
        self._write("artifacts.jsonl", self.artifacts)
        self._write("detections.jsonl", self.detections)
        write_triage(triage, self.root / "triage.jsonl")
        details = report_details(self.artifacts, self.detections, triage, self.op_model, self.root)
        out = TriageReporter(triage).to_html(self.root / "report.html", title="NetSteg Scan",
                                              pcap_name=self.describe(), details=details, upload=True)
        TriageReporter(triage).to_csv(self.root / "report.csv")
        return out


def make_handler(session: ScanSession, users=None, sessions=None):
    """Request handler. With ``users`` (a non-empty UserStore) every page and API
    call needs a signed-in analyst; without it the page is open on this machine."""
    from netsteg import auth

    sessions = sessions or auth.Sessions()

    def login_required() -> bool:            # sign-in starts as soon as an account exists
        return bool(users)

    class Handler(BaseHTTPRequestHandler):
        server_version = "NetStegScan/1"

        def log_message(self, fmt, *args):      # keep the terminal quiet
            pass

        # -- helpers
        def _send(self, code, body: bytes, ctype: str, headers=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj, headers=None):
            self._send(code, json.dumps(obj).encode(), "application/json", headers)

        def _redirect(self, where, headers=None):
            self._send(303, b"", "text/plain", {"Location": where, **(headers or {})})

        def _token(self):
            from http.cookies import SimpleCookie
            c = SimpleCookie(self.headers.get("Cookie") or "")
            return c["netsteg_session"].value if "netsteg_session" in c else None

        def _user(self):
            """(allowed, user). Open mode: allowed with no user."""
            if not login_required():
                return True, None
            u = sessions.user(self._token())
            return u is not None, u

        def _local_origin(self) -> bool:
            # Refuse requests a web page on another site could make on this machine.
            origin = self.headers.get("Origin")
            return origin is None or urlparse(origin).hostname in ("127.0.0.1", "localhost")

        def _login_page(self, error="", page=None):
            import html
            body = (page or auth.LOGIN_PAGE).replace("__ERROR__", html.escape(error)).encode()
            self._send(200 if not error else 401, body, "text/html; charset=utf-8")

        def _start_session(self, name, action):
            token = sessions.create(name)
            auth.audit(session.root, name, action)
            return self._redirect("/", {"Set-Cookie": f"netsteg_session={token}; HttpOnly; "
                                                      f"SameSite=Strict; Path=/; Max-Age={auth.SESSION_HOURS * 3600}"})

        # -- GET
        def do_GET(self):
            path = unquote(urlparse(self.path).path)
            if path == "/login":
                return self._login_page() if login_required() else self._redirect("/setup")
            if path == "/setup":
                if users is None or login_required():
                    return self._redirect("/")
                return self._login_page(page=auth.SETUP_PAGE)
            ok, user = self._user()
            if not ok:
                return self._json(401, {"error": "sign in first"}) if path.startswith("/api/") else self._redirect("/login")
            if path == "/api/state":
                return self._json(200, {"user": user, "login": login_required(), "can_setup": users is not None,
                                        "scan_types": session.available_types(),
                                        "home": str(Path.home()), "sweep": session.sweep_state,
                                        "decisions": session.decisions()})
            if path == "/api/sweep":
                return self._json(200, {**session.sweep_state, "counts": session.counts})
            if path == "/api/audit":
                p = session.root / "audit.jsonl"
                rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []
                return self._json(200, {"entries": rows[-1000:][::-1]})
            if path in ("/", "/index.html", "/report.html"):
                target = session.root / "report.html"
            else:
                target = (session.root / path.lstrip("/")).resolve()
                allowed = (session.root / "artifacts").resolve()
                if allowed not in target.parents and target.name not in ("report.csv", "triage.jsonl"):
                    return self._json(404, {"error": "not found"})
            if not target.is_file():
                return self._json(404, {"error": "not found"})
            self._send(200, target.read_bytes(), mimetypes.guess_type(target.name)[0] or "application/octet-stream")

        # -- POST
        def do_POST(self):
            if not self._local_origin():
                return self._json(403, {"error": "cross-site request refused"})
            path = urlparse(self.path).path
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BYTES:
                return self._json(413, {"error": f"file larger than {MAX_BYTES // 2**20} MB"})

            if path == "/setup" and users is not None and not login_required():
                from urllib.parse import parse_qs
                form = parse_qs(self.rfile.read(min(n, 4096)).decode("utf-8", "replace"))
                name = (form.get("user") or [""])[0].strip()
                pw, pw2 = (form.get("password") or [""])[0], (form.get("password2") or [""])[0]
                if pw != pw2:
                    return self._login_page("The two passwords do not match.", auth.SETUP_PAGE)
                try:
                    users.add(name, pw, role="admin")
                except ValueError as exc:
                    return self._login_page(str(exc).capitalize() + ".", auth.SETUP_PAGE)
                return self._start_session(name, "account_created")
            if path == "/login" and login_required():
                from urllib.parse import parse_qs
                form = parse_qs(self.rfile.read(min(n, 4096)).decode("utf-8", "replace"))
                name, pw = (form.get("user") or [""])[0].strip(), (form.get("password") or [""])[0]
                addr = self.client_address[0]
                time.sleep(sessions.failure_delay(addr))
                if users.check(name, pw):
                    return self._start_session(name, "sign_in")
                sessions.failed(addr)
                auth.audit(session.root, None, "sign_in_failed", attempted_user=name[:64])
                return self._login_page("Wrong user name or password.")
            if path == "/logout":
                _, user = self._user()
                sessions.end(self._token())
                if user:
                    auth.audit(session.root, user, "sign_out")
                return self._redirect("/login" if login_required() else "/",
                                      {"Set-Cookie": "netsteg_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})

            ok, user = self._user()
            if not ok:
                return self._json(401, {"error": "sign in first"})
            if path == "/api/reset":
                if session.sweep_state.get("running"):
                    return self._json(409, {"error": "stop the sweep first"})
                session.reset()
                auth.audit(session.root, user, "reset")
                return self._json(200, {"message": "cleared"})
            if path == "/api/sweep":
                try:
                    body = json.loads(self.rfile.read(min(n, 65536)) or b"{}")
                    st = session.sweep_start(str(body.get("path") or "~"),
                                             str(body.get("scan_type") or "standard").lower(), user,
                                             bool(body.get("include_system")), int(body.get("min_side", 64)))
                except (ValueError, json.JSONDecodeError) as exc:
                    return self._json(400, {"error": str(exc)})
                return self._json(200, st)
            if path == "/api/sweep/cancel":
                session.sweep_cancel()
                return self._json(200, {"message": "cancelling"})
            if path == "/api/decision":
                try:
                    body = json.loads(self.rfile.read(min(n, 65536)) or b"{}")
                    rec = session.decide(str(body.get("id", "")), str(body.get("decision", "")),
                                         str(body.get("note", "")), user)
                except (ValueError, json.JSONDecodeError) as exc:
                    return self._json(400, {"error": str(exc)})
                if not body.get("note_only"):
                    auth.audit(session.root, user, "decision", artifact_id=body.get("id"), decision=rec["decision"])
                return self._json(200, rec)
            if path != "/api/scan":
                return self._json(404, {"error": "not found"})
            if n <= 0:
                return self._json(400, {"error": "empty file"})
            data = self.rfile.read(n)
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
            return self._json(200, {"message": msg})

    return Handler


def default_model_files(work_dirs=("demo_run",)) -> tuple[str | None, str | None]:
    """Use the model and thresholds from a previous ``netsteg demo`` if present."""
    for d in work_dirs:
        m, t = Path(d) / "model" / "layer3.joblib", Path(d) / "model" / "thresholds.json"
        if m.exists() and t.exists():
            return str(m), str(t)
    return None, None


def serve(work="scan_session", model=None, thresholds=None, port=8765, open_browser=True) -> None:
    from netsteg.auth import UserStore

    if model is None and thresholds is None:
        model, thresholds = default_model_files()
    session = ScanSession(work, model=model, thresholds=thresholds)
    users = UserStore(Path(work) / "users.json")
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(session, users))
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"NetSteg scan page: {url}")
    print(f"  {session.describe()}")
    if users:
        print(f"  Sign-in required ({len(users.users)} account(s)). Manage with `netsteg users`.")
    else:
        print("  Sign-in is not set up yet: click \"Set up sign-in\" on the page "
              f"(or run: netsteg users add <name> --work {work})")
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
