"""Shared fixtures for the NetSteg test suite.

* ``photo_png(seed)``: a small photo-like PNG (gradient plus sensor noise), no downloads.
* ``serve(handler)``: start a scan-portal handler on a free localhost port; closed after the test.
* ``small_capture``: a five-protocol demo capture of 10 synthetic photos (4 with hidden data)
  and its ground-truth CSV, built once per test session. No scikit-image needed.

Tests marked ``slow`` (model training, the full demo) are skipped by ``pytest -m "not slow"``.
"""
from __future__ import annotations

import io
import threading
from http.server import ThreadingHTTPServer

import numpy as np
import pytest
from PIL import Image


def make_photo_png(seed: int, n: int = 96, mode: str = "RGB") -> bytes:
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:n, 0:n]
    base = (x * 1.3 + y * 0.7 + rng.uniform(0, 60))[..., None] + rng.normal(0, 3, (n, n, 3))
    a = np.clip(base + np.array([0, 25, 50]), 0, 255).astype(np.uint8)
    b = io.BytesIO()
    Image.fromarray(a if mode == "RGB" else a[..., 0]).save(b, "PNG")
    return b.getvalue()


@pytest.fixture
def photo_png():
    return make_photo_png


@pytest.fixture
def serve():
    """``base = serve(make_handler(...))`` returns ``http://127.0.0.1:<port>``."""
    servers = []

    def start(handler) -> str:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture(scope="session")
def small_capture(tmp_path_factory):
    """(pcap, truth_csv): HTTP, upload, SMTP, FTP and SMB carrying 10 PNGs, 4 hiding data."""
    from netsteg.dataset.embed import embed
    from netsteg.demo.capture import DemoImage, write_capture
    from netsteg.structural_variants import make_variant

    out = tmp_path_factory.mktemp("capture")
    plan = [("a.png", "http", "download", "cover", 0.0), ("b.png", "http", "download", "lsb_replacement", 0.4),
            ("c.png", "http-upload", "upload", "post_iend", 0.0), ("d.png", "smtp", "outbound-mail", "cover", 0.0),
            ("e.png", "smtp", "outbound-mail", "lsb_replacement", 0.8), ("f.png", "ftp", "upload", "cover", 0.0),
            ("g.png", "ftp", "upload", "private_chunk", 0.0), ("h.png", "smb", "read", "cover", 0.0),
            ("i.png", "smb", "read", "cover", 0.0), ("j.png", "http", "download", "cover", 0.0)]
    images = []
    for i, (name, proto, direction, method, bpp) in enumerate(plan):
        cover = make_photo_png(200 + i, n=128)
        data = (cover if method == "cover" else embed(cover, method, bpp, seed=i) if bpp
                else make_variant(cover, method, seed=i))
        images.append(DemoImage(f"t-{i:02d}", name, proto, direction, method, bpp, data))
    pcap = write_capture(images, out / "small.pcap", out / "truth.csv")
    return pcap, out / "truth.csv"
