"""Versions of NetSteg-Triage, for the Downloads page and CHANGELOG.md (keep the two in step).

``status``: "planned" (not built yet), "unreleased" (on a branch or main, no tag yet),
"released" (tagged). ``tag`` is the git tag to download; None until one exists.
"""
from __future__ import annotations

import hashlib
import io
import subprocess
import zipfile
from pathlib import Path

from netsteg import __version__

REPO = "vic2312tor/NetSteg-Triage"

RELEASES = [
    {"version": "1.0.4", "tag": "v1.0.4", "date": "2026-12-19", "status": "released", "name": "Proxy mode and submission polish",
     "highlights": ["Portal: opt-in reverse-proxy / tunnel mode via NETSTEG_ALLOWED_HOST (loopback-only trusted forwarding, per-client throttling, Secure cookies)",
                    "Committed RQ1 carving summary (results/carving/) and formal APA 7th references in docs/accuracy.md",
                    "Finalised team charter, refreshed VS Code CodeTour line anchors, and reconciled documentation across user guide and interface contracts"]},
    {"version": "1.0.3", "tag": "v1.0.3", "date": "2026-11-21", "status": "released", "name": "Display encoding",
     "highlights": ["Portal text shows \u00b7 and \u00b1 correctly (they were stored double-encoded)",
                    "Text files served by the portal (report.csv) are labelled UTF-8"]},
    {"version": "1.0.2", "tag": "v1.0.2", "date": "2026-11-21", "status": "released", "name": "Overlaps and filters",
     "highlights": ["TCP overlaps: the \"last copy wins\" version of an image is recovered too, when it is a valid image",
                    "Files one byte apart are always analysed separately (test)",
                    "netsteg filters: opt-in check of PNG row filter bytes (not scored; off by default, see docs)"]},
    {"version": "1.0.1", "tag": "v1.0.1", "date": "2026-11-20", "status": "released", "name": "Speed and alpha",
     "highlights": ["netsteg bench: time per detection stage and per capture (results/bench-<version>.json)",
                    "Identical copies in one run are analysed once; each keeps its own record and provenance",
                    "Alpha-channel note: transparency values whose lowest bits look like embedded data (no score change)"]},
    {"version": "1.0.0", "tag": "v1.0.0", "date": "2026-11-20", "status": "released", "name": "Capstone submission",
     "highlights": ["Final evaluation on BOSSbase and RAISE for RQ1–RQ5, with confidence intervals",
                    "Single-layer vs fused comparison at 1% false alarms (RQ3)",
                    "Review-effort simulation at 1:100 and 1:1,000 prevalence (RQ5)",
                    "Scan JPEG, BMP, GIF, TIFF and WebP as well as PNG",
                    "Hardened against hostile captures, files and web pages (findings and fixes in SECURITY.md)",
                    "MIT licence"]},
    {"version": "0.10.0", "tag": "v0.10.0", "date": "2026-11-15", "status": "released", "name": "Investigation suite",
     "highlights": ["Verdict tab: one explained decision from all layers, with MITRE ATT&CK mapping",
                    "Visual and Payload tabs: file anatomy, bit planes, carved hidden files with hex view and download",
                    "Network view, per-file detection limits, Evaluation page, printable case report",
                    "Accuracy: rule 2b cut clean images flagged High from 10% to 0.8%",
                    "Tamper-evident (hash-chained) audit log",
                    "App and account menus, Manage account, two-factor sign-in (TOTP) with recovery codes",
                    "NetSteg Assistant: offline by default, optional open-weight AI model",
                    "VS Code code tour and debug configurations; this Downloads page",
                    "netsteg experiment and carving-eval: measured results for RQ1-RQ5 on BOSSbase and RAISE"]},
    {"version": "0.9-demo", "tag": "v0.9-demo", "date": "2026-11-14", "status": "released", "name": "Demo build",
     "highlights": ["netsteg demo: one command builds a capture, trains, fits thresholds and scores",
                    "netsteg scan: local web portal to scan PNGs, captures or a whole folder (Quick, Standard, Deep)",
                    "Interactive triage report with per-layer evidence and decisions",
                    "Analyst sign-in, sign-up, audit log, themes and support page",
                    "Per-layer thresholds at 1% false alarms, colour ML features, HTTP upload carving"]},
    {"version": "0.1.0", "tag": None, "date": "2026-11-11", "status": "milestone", "name": "Core pipeline",
     "highlights": ["TCP reassembly and PNG carving from HTTP, SMTP, FTP and SMB2",
                    "Layer 1 structural, Layer 2 chi-square/RS/SPA, Layer 3 ML; noisy-OR fusion",
                    "Evaluation harness (ROC, detection at 1% FPR, bootstrap CIs, McNemar), score calibration"]},
]


def current() -> dict:
    return next((r for r in RELEASES if r["version"] == __version__), {"version": __version__, "status": "local"})


def latest_release() -> dict | None:
    return next((r for r in RELEASES if r["status"] == "released"), None)


def archive_urls(tag: str) -> dict:
    base = f"https://github.com/{REPO}"
    return {"zip": f"{base}/archive/refs/tags/{tag}.zip", "tar": f"{base}/archive/refs/tags/{tag}.tar.gz",
            "page": f"{base}/tree/{tag}", "pip": f"pip install \"git+{base}.git@{tag}\""}


def source_root() -> Path | None:
    """The project folder this copy runs from (an editable install or a checkout), if any."""
    root = Path(__file__).resolve().parents[2]
    return root if (root / "pyproject.toml").exists() and (root / "src" / "netsteg").is_dir() else None


_SKIP_SUFFIX = {".pcap", ".pcapng", ".cap", ".joblib", ".pkl", ".pyc", ".npz", ".npy"}
_SKIP_DIRS = {"data", "results", "reports", "models", "__pycache__", ".git", ".venv", "venv", "scan_session", "demo_run",
              ".pytest_cache", "build", "dist", "htmlcov"}


def source_files(root: Path) -> list[Path]:
    """Files to ship: what git tracks (never datasets, captures or models); without git, a filtered walk."""
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, timeout=15, check=True).stdout
        files = [root / p for p in out.decode().split("\0") if p]
    except (OSError, subprocess.SubprocessError):
        files = [p for p in root.rglob("*") if p.is_file() and not (set(p.relative_to(root).parts[:-1]) & _SKIP_DIRS)
                 and not any(part.endswith(".egg-info") for part in p.relative_to(root).parts)]
    return sorted(p for p in files if p.is_file() and p.suffix.lower() not in _SKIP_SUFFIX and "users.json" != p.name
                  and "audit.jsonl" != p.name)


def build_source_zip(root: Path) -> tuple[bytes, str, int]:
    """A zip of this exact copy's source; returns (bytes, sha256, number of files)."""
    files = source_files(root)
    buf = io.BytesIO()
    prefix = f"NetSteg-Triage-{__version__}/"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            info = zipfile.ZipInfo(prefix + p.relative_to(root).as_posix(), date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, p.read_bytes())
    data = buf.getvalue()
    return data, hashlib.sha256(data).hexdigest(), len(files)
