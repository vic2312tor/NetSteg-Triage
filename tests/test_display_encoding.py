"""Display encoding: the portal shows "·" and "±", never their double-encoded forms "Â·" and "Â±",
and every text file it serves says it is UTF-8 (a browser guesses a legacy encoding otherwise)."""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "netsteg"
# UTF-8 bytes of a non-ASCII character read back as Latin-1/cp1252: "Â·", "Â±", "Ã©", "â€”" ...
MOJIBAKE = re.compile("[ÂÃ][\u0080-¿]|â€")


def test_no_double_encoded_text_in_the_source():
    hits = []
    for p in sorted(SRC.rglob("*.py")):
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if MOJIBAKE.search(line):
                hits.append(f"{p.relative_to(SRC)}:{n}: {line.strip()[:80]}")
    assert not hits, "double-encoded text:\n" + "\n".join(hits)


@pytest.fixture
def server(tmp_path):
    from netsteg.scan_server import ScanSession, make_handler
    session = ScanSession(tmp_path / "case")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(session, None, None))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}", session
    finally:
        httpd.shutdown()
        httpd.server_close()


def _get(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return r.headers.get("Content-Type", ""), r.read().decode("utf-8")


def test_portal_subtitle_uses_a_real_middle_dot(server):
    base, _session = server
    ctype, body = _get(base + "/")
    assert "charset=utf-8" in ctype.lower()
    assert "Local scan · model:" in body
    assert "Â" not in body


def test_served_text_files_declare_utf8(server):
    base, session = server
    (session.root / "report.csv").write_text("rank,filename\n1,café.png\n", encoding="utf-8")
    ctype, body = _get(base + "/report.csv")
    assert ctype.lower().startswith("text/csv") and "charset=utf-8" in ctype.lower(), ctype
    assert "café.png" in body
