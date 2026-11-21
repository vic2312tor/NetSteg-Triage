"""Alpha-channel LSB note: data hidden in transparency bits is reported, scores are not changed."""
import io
import json

import numpy as np

from netsteg import pipeline
from netsteg.demo.capture import Capture, http_get
from netsteg.detection import alpha


def _rgba(alpha_plane: np.ndarray, seed: int = 0) -> bytes:
    from PIL import Image
    h, w = alpha_plane.shape
    rgb = np.random.default_rng(seed).integers(40, 200, (h, w, 3)).astype(np.uint8)
    b = io.BytesIO()
    Image.fromarray(np.dstack([rgb, alpha_plane])).save(b, "PNG")
    return b.getvalue()


def _soft_mask(n: int = 128) -> np.ndarray:
    """A natural-looking alpha: opaque disc, transparent outside, soft edge."""
    y, x = np.mgrid[:n, :n]
    r = np.hypot(x - n / 2, y - n / 2)
    return np.clip((n * 0.4 - r) * 32, 0, 255).astype(np.uint8)


def _hide(a: np.ndarray, frac: float = 1.0, seed: int = 1) -> np.ndarray:
    f = a.ravel().copy()
    k = int(f.size * frac)
    f[:k] = (f[:k] & 0xFE) | np.random.default_rng(seed).integers(0, 2, k, dtype=np.uint8)
    return f.reshape(a.shape)


def test_no_alpha_or_constant_alpha_is_not_checked():
    assert alpha.check_plane(np.full((128, 128), 255, np.uint8)) is None
    assert alpha.check_plane(np.zeros((10, 10), np.uint8)) is None      # too small to judge


def test_natural_alpha_is_quiet_and_hidden_bits_are_found():
    clean = alpha.check_plane(_soft_mask())
    assert clean is not None and not clean["suspicious"] and alpha.note(clean) is None
    full = alpha.check_plane(_hide(_soft_mask()))
    assert full["suspicious"] and full["random_share"] == 1.0
    part = alpha.check_plane(_hide(np.full((256, 256), 255, np.uint8), 0.25))
    assert part["suspicious"] and 0 < part["random_share"] < 0.5
    assert "Alpha channel" in alpha.note(full)


def test_check_reads_files(tmp_path):
    p = tmp_path / "a.png"
    p.write_bytes(_rgba(_hide(_soft_mask())))
    assert alpha.check(p)["suspicious"]
    from PIL import Image
    Image.new("RGB", (80, 80)).save(tmp_path / "rgb.png")
    assert alpha.check(tmp_path / "rgb.png") is None
    (tmp_path / "bad.png").write_bytes(b"not a png")
    assert alpha.check(tmp_path / "bad.png") is None


def _run(tmp_path, name, bodies):
    cap = Capture()
    for i, body in enumerate(bodies):
        http_get(cap, "10.20.0.114", "203.0.113.10", "cdn.example", f"/img/{i}.png", body)
    pcap = cap.write(tmp_path / f"{name}.pcap")
    s = pipeline.run_triage(pcap, tmp_path / name)
    rd = lambda f: [json.loads(x) for x in (tmp_path / name / f).read_text().splitlines()]  # noqa: E731
    return s, rd("artifacts.jsonl"), rd("triage.jsonl")


def test_pipeline_notes_alpha_without_changing_scores(tmp_path, monkeypatch):
    hidden, clean = _rgba(_hide(_soft_mask()), 3), _rgba(_soft_mask(), 4)
    s, arts, triage = _run(tmp_path, "on", [hidden, clean, hidden])
    assert [bool(a.get("alpha_note")) for a in arts] == [True, False, True]   # the copy keeps the note
    assert sum("Alpha channel" in n for n in s["notes"]) == 1
    assert "Alpha channel" in (tmp_path / "on" / "report.html").read_text(encoding="utf-8")
    monkeypatch.setattr(alpha, "check", lambda path: None)                    # same run without the check
    _, _, without = _run(tmp_path, "off", [hidden, clean, hidden])
    key = lambda rows: [(t["artifact_id"], t["tier"], t["suspicion"], t["rank"]) for t in rows]  # noqa: E731
    assert key(triage) == key(without)


def test_portal_file_page_shows_alpha_note(tmp_path):
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from netsteg.scan_server import ScanSession, make_handler

    s = ScanSession(tmp_path / "s")
    s.scan("icon.png", _rgba(_hide(_soft_mask())), scan_type="quick")
    a = s.artifacts[0]
    assert "Alpha channel" in a["alpha_note"]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{httpd.server_address[1]}/file/{a['sha256']}").read().decode()
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert 'id="alphaNote"' in page and "Alpha channel" in page


def test_image_over_the_pixel_limit_is_not_decoded(tmp_path, monkeypatch):
    from PIL import Image
    p = tmp_path / "big.png"
    Image.fromarray(np.dstack([np.zeros((100, 120, 3), np.uint8), _hide(np.full((100, 120), 255, np.uint8))])).save(p)
    assert alpha.check(p)["suspicious"]
    monkeypatch.setattr(alpha, "MAX_PIXELS", 100 * 120 - 1)
    monkeypatch.setattr(Image.Image, "load", lambda self: (_ for _ in ()).throw(AssertionError("decoded")))
    assert alpha.check(p) is None
