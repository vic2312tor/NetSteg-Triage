"""The demo capture builder, HTTP upload extraction, colour features and `netsteg demo`."""
import csv
import hashlib
import io

import numpy as np
import pytest
from PIL import Image

from netsteg.dataset.embed import embed
from netsteg.demo.capture import DemoImage, write_capture
from netsteg.extraction.artifacts import extract_pngs
from netsteg.structural_variants import make_variant


def photo_png(seed, n=96, mode="RGB"):
    """A smooth gradient with mild sensor-like noise, closer to a photo than pure noise."""
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:n, 0:n]
    base = (x * 1.3 + y * 0.7 + rng.uniform(0, 60))[..., None] + rng.normal(0, 3, (n, n, 3))
    a = np.clip(base + np.array([0, 25, 50]), 0, 255).astype(np.uint8)
    im = Image.fromarray(a if mode == "RGB" else a[..., 0])
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def test_capture_carries_every_protocol_and_recovers_byte_exact(tmp_path):
    kinds = [("http", "download"), ("http-upload", "upload"), ("smtp", "outbound-mail"),
             ("smtp", "outbound-mail"), ("ftp", "upload"), ("ftp", "download"), ("smb", "read")]
    images = []
    for i, (proto, direction) in enumerate(kinds):
        data = photo_png(i, 64 + 16 * i)
        method = "cover"
        if proto == "http-upload":
            data, method = make_variant(data, "post_iend"), "post_iend"
        images.append(DemoImage(f"d{i}", f"f{i}.png", proto, direction, method, 0.0, data))
    pcap = write_capture(images, tmp_path / "c.pcap", tmp_path / "truth.csv")
    arts = extract_pngs(pcap, tmp_path / "out")
    found = {sha((tmp_path / "out" / "artifacts" / f"{a['artifact_id']}.png").read_bytes()): a for a in arts}
    for im in images:
        assert im.sha256 in found, f"{im.protocol} image not recovered byte-exact"
    upload = found[images[1].sha256]
    assert upload["discovered_by"] == "http" and upload["direction"] == "upload"
    assert upload["validation"]["trailing_bytes"] > 0       # the hidden tail survived
    truth = list(csv.DictReader((tmp_path / "truth.csv").read_text().splitlines()))
    assert {r["sha256"] for r in truth} == {im.sha256 for im in images}
    assert {"label", "method", "payload_bpp", "sha256"} <= set(truth[0])


def test_http_uploads_chunked_and_bodyless_requests():
    from netsteg.extraction.http import extract_http_uploads
    from types import SimpleNamespace

    body = photo_png(7)
    chunked = b"".join(b"%x\r\n" % len(body[i:i + 500]) + body[i:i + 500] + b"\r\n"
                       for i in range(0, len(body), 500)) + b"0\r\n\r\n"
    c2s = (b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
           b"PUT /x.png HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n" + chunked)
    s = SimpleNamespace(stream_id=1, client="10.0.0.1:5000", server="10.0.0.2:80", first_ts=0.0,
                        c2s=SimpleNamespace(data=c2s))
    objs = extract_http_uploads(s)
    assert len(objs) == 1 and objs[0].method == "PUT" and objs[0].body == body
    assert objs[0].direction == "request" and objs[0].status == "complete"


def test_colour_features_see_lsb_changes_in_every_channel():
    from netsteg.detection.ml import FEATURE_VERSION, extract_features

    assert FEATURE_VERSION == "spam-lite-2"
    cover = photo_png(3, 128)
    stego = embed(cover, "lsb_matching", 0.4, seed=1)
    f_cover = extract_features(np.asarray(Image.open(io.BytesIO(cover))))
    f_stego = extract_features(np.asarray(Image.open(io.BytesIO(stego))))
    assert not np.allclose(f_cover, f_stego)
    grey = extract_features(np.asarray(Image.open(io.BytesIO(photo_png(3, 64, mode="L")))))
    assert grey.shape == f_cover.shape


@pytest.mark.slow
def test_demo_runs_end_to_end_on_own_covers(tmp_path):
    from netsteg.demo.run import PLAN, run_demo

    covers = tmp_path / "covers"
    covers.mkdir()
    for i in range(40):
        (covers / f"c{i:02d}.png").write_bytes(photo_png(100 + i, 260))
    lines = []
    r = run_demo(tmp_path / "work", covers_dir=covers, train_per_photo=1, calib_per_photo=1,
                 log=lines.append)
    assert r["recovered"] == r["expected"] == len(PLAN)
    assert r["hidden"] == sum(s.method != "cover" for s in PLAN)
    assert (tmp_path / "work" / "triage" / "report.html").exists()
    # Structural hiding is caught whatever the covers look like.
    assert r["hidden_flagged"] >= 3
    assert any("recovered" in x for x in lines)
    # Second run reuses the model and thresholds.
    lines.clear()
    run_demo(tmp_path / "work", covers_dir=covers, train_per_photo=1, calib_per_photo=1, log=lines.append)
    assert any("[cached]" in x for x in lines)
