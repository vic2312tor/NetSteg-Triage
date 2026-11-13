"""`netsteg scan`: the local upload-and-scan page."""
import io
import json
import threading
import urllib.error
import urllib.request

import numpy as np
import pytest
from PIL import Image

from netsteg.dataset.embed import embed
from netsteg.scan_server import ScanSession, make_handler


def photo_png(seed, n=96):
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:n, 0:n]
    a = np.clip((x * 1.3 + y * 0.7)[..., None] + rng.normal(0, 3, (n, n, 3)) + [0, 25, 50], 0, 255)
    b = io.BytesIO()
    Image.fromarray(a.astype(np.uint8)).save(b, "PNG")
    return b.getvalue()


def test_session_scans_ranks_dedupes_and_rejects(tmp_path):
    s = ScanSession(tmp_path / "s")
    cover = photo_png(1)
    assert "U-000001" in s.scan("clean.png", cover)
    s.scan("hidden.png", embed(photo_png(2), "lsb_replacement", 0.8, seed=3))
    assert "already scanned" in s.scan("again.png", cover)
    with pytest.raises(ValueError):
        s.scan("photo.jpg", b"\xff\xd8\xff\xe0 not a png")
    triage = [json.loads(x) for x in (tmp_path / "s" / "triage.jsonl").read_text().splitlines()]
    assert len(triage) == 2
    html = (tmp_path / "s" / "report.html").read_text()
    assert 'id="drop"' in html and "hidden.png" in html
    # The session survives a restart.
    assert len(ScanSession(tmp_path / "s").artifacts) == 2
    s.reset()
    assert s.artifacts == [] and not list((tmp_path / "s" / "artifacts").iterdir())


def test_http_upload_and_cross_site_refusal(tmp_path):
    from http.server import ThreadingHTTPServer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ScanSession(tmp_path / "s")))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        req = urllib.request.Request(base + "/api/scan", data=photo_png(4), method="POST",
                                     headers={"X-Filename": "a%20b.png"})
        assert "scanned" in json.loads(urllib.request.urlopen(req).read())["message"]
        page = urllib.request.urlopen(base + "/").read().decode()
        assert "a b.png" in page
        assert urllib.request.urlopen(base + "/artifacts/U-000001.png").read().startswith(b"\x89PNG")
        with pytest.raises(urllib.error.HTTPError) as e:          # path traversal
            urllib.request.urlopen(base + "/../../etc/passwd")
        assert e.value.code == 404
        bad = urllib.request.Request(base + "/api/reset", data=b"", method="POST",
                                     headers={"Origin": "https://evil.example"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(bad)
        assert e.value.code == 403
    finally:
        httpd.shutdown()
        httpd.server_close()
