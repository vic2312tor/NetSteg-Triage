"""Forensic views: file anatomy, bit planes, payload carving, ATT&CK mapping and the case report."""
import io
import json
import threading
import urllib.request
import zipfile

import numpy as np
from PIL import Image

from netsteg import forensics as fx
from netsteg.dataset.embed import embed
from netsteg.scan_server import ScanSession, make_handler


def photo(seed=1, n=96):
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:n, 0:n]
    a = np.clip((x * 1.3 + y * 0.7)[..., None] + rng.normal(0, 3, (n, n, 3)) + [0, 25, 50], 0, 255)
    b = io.BytesIO()
    Image.fromarray(a.astype(np.uint8)).save(b, "PNG")
    return b.getvalue()


def zip_after_iend():
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("secret_plan.txt", "meet at dawn " * 40)
    return photo(2) + z.getvalue()


def test_anatomy_marks_trailing_bytes():
    data = zip_after_iend()
    an = fx.anatomy(data)
    assert an["trailing"] > 0 and an["trailing_offset"] + an["trailing"] == len(data)
    assert [c["type"] for c in an["chunks"]][0] == "IHDR" and an["chunks"][-1]["type"] == "IEND"
    assert {c["kind"] for c in an["chunks"]} <= {"critical", "standard", "vendor", "suspicious", "broken"}


def test_describe_identifies_zip_base64_and_noise():
    d = fx.describe(zip_after_iend()[len(photo(2)):])
    assert d["type"] == "zip" and "secret_plan.txt" in d["contents"]
    import base64
    b = fx.describe(base64.b64encode(b"%PDF-1.7 hello " * 30))
    assert b.get("decoded", {}).get("type") == "pdf"
    r = fx.describe(np.random.default_rng(0).integers(0, 256, 4000, dtype=np.uint8).tobytes())
    assert r["entropy"] > 7.5


def test_payloads_carve_trailing_zip(tmp_path):
    p = tmp_path / "x.png"
    p.write_bytes(zip_after_iend())
    pl = fx.payloads(p.read_bytes(), p)
    top = next(x for x in pl if x["flagged"])
    assert top["identity"]["type"] == "zip" and top["hex"]


def test_bit_planes_separate_clean_from_stego(tmp_path):
    clean, stego = tmp_path / "c.png", tmp_path / "s.png"
    clean.write_bytes(photo(3, 160))
    stego.write_bytes(embed(photo(3, 160), "lsb_replacement", 1.0, seed=1))
    nc = [p["neighbour_change"] for p in fx.plane_randomness(clean)]
    ns = [p["neighbour_change"] for p in fx.plane_randomness(stego)]
    assert all(abs(v - 0.5) < 0.02 for v in ns) and min(nc) < min(ns)
    assert fx.bit_plane_png(stego, 0, 0).startswith(b"\x89PNG")
    h = fx.pair_histogram(stego, 1)
    assert len(h["counts"]) == 256 and 0 <= h["pair_imbalance"] <= 1


def test_attack_mapping_follows_direction():
    from netsteg import verdict as vd
    up = [t["id"] for t in vd.attack({"protocol": "ftp", "direction": "upload"}, "high", True, False)]
    assert "T1027.003" in up
    assert vd.attack({"protocol": "upload"}, "low", False, False) == []


def test_routes_visual_payload_and_case_report(tmp_path):
    from http.server import ThreadingHTTPServer
    s = ScanSession(tmp_path / "s")
    s.scan("zip.png", zip_after_iend())
    s.scan("clean.png", photo(9))
    sha = s.artifacts[0]["sha256"]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        page = urllib.request.urlopen(f"{base}/file/{sha}").read().decode()
        for marker in ('data-tab="visual"', 'data-tab="payload"', "Bit-plane viewer", "File anatomy", "secret_plan.txt", "T1027.003"):
            assert marker in page, marker
        assert urllib.request.urlopen(f"{base}/file/{sha}/plane?c=1&b=0").read().startswith(b"\x89PNG")
        assert len(json.loads(urllib.request.urlopen(f"{base}/file/{sha}/histogram?c=0").read())["counts"]) == 256
        idx = next(p["id"] for p in s.forensic_context(s.artifacts[0])["payloads"] if p["flagged"])
        r = urllib.request.urlopen(f"{base}/file/{sha}/payload/{idx}.bin")
        assert r.read().startswith(b"PK") and "attachment" in r.headers["Content-Disposition"]
        case = urllib.request.urlopen(base + "/case").read().decode()
        assert "Steganalysis case report" in case and "zip.png" in case and "Audit trail" in case
        js = json.loads(urllib.request.urlopen(f"{base}/file/{sha}.json").read())
        assert js["anatomy"]["trailing"] > 0 and js["payloads"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_attack_infers_direction_from_addresses():
    from netsteg import verdict as vd
    out = [t["id"] for t in vd.attack({"protocol": "ftp", "src": "10.20.0.87:49271", "dst": "198.51.100.21:21"}, "high", False, True)]
    inn = [t["id"] for t in vd.attack({"protocol": "http", "src": "203.0.113.44:80", "dst": "10.20.0.87:49173"}, "high", False, True)]
    assert "T1048.003" in out and "T1001.002" in inn


def test_pages_survive_a_scanned_file_that_was_deleted(tmp_path):
    from http.server import ThreadingHTTPServer
    s = ScanSession(tmp_path / "s")
    s.scan("zip.png", zip_after_iend())
    from pathlib import Path
    Path(s.artifacts[0]["path"]).unlink()                     # moved or deleted after the scan
    sha = s.artifacts[0]["sha256"]
    assert s.forensic_context(s.artifacts[0])["n_flagged_payloads"] == 0
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        assert "Steganalysis case report" in urllib.request.urlopen(base + "/case").read().decode()
        assert urllib.request.urlopen(f"{base}/file/{sha}").status == 200
    finally:
        httpd.shutdown()
        httpd.server_close()


def _with_chunk(png: bytes, ctype: bytes, body: bytes) -> bytes:
    import struct
    import zlib
    chunk = struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)
    return png[:33] + chunk + png[33:]                       # right after IHDR


def test_c2pa_content_credentials_are_not_flagged_but_a_fake_cabx_is(tmp_path):
    from netsteg.detection.structural import validate_png

    def structural(b):
        p = tmp_path / "x.png"
        p.write_bytes(b)
        return validate_png(str(p))
    from netsteg.forensics import anatomy
    import io
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), (90, 120, 150)).save(buf, "PNG")
    png = buf.getvalue()
    # A manifest signed by c2pa-python (tests/data, tools/make_c2pa_fixture.py); a copied header padded with zeros,
    # which the old check accepted, is now a fake (see tests/adversarial/test_c2pa_strict.py).
    import struct
    from pathlib import Path
    shot = (Path(__file__).parent / "data" / "c2pa_fixture.png").read_bytes()
    assert shot[37:41] == b"caBX"
    (n,) = struct.unpack(">I", shot[33:37])
    real = _with_chunk(png, b"caBX", shot[41:41 + n])
    padded = shot[41:41 + 40] + b"\x00" * 216
    fake = _with_chunk(png, b"caBX", b"SECRET" * 100)
    assert "private_chunk" in structural(_with_chunk(png, b"caBX", padded))["flags"]
    assert not structural(real)["flags"]
    assert "private_chunk" in structural(fake)["flags"]
    assert any(c["type"] == "caBX" and c["kind"] == "vendor" for c in anatomy(real)["chunks"])
