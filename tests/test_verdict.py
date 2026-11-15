"""Final verdict: conclusion, evidence and reasoning for one image."""
from netsteg import verdict as vd


def d(layer, score, flags=(), expl="", payload=None):
    return {"layer": layer, "score": score, "flags": list(flags), "explanation": expl, "payload_estimate": payload}


A = {"width": 256, "height": 256, "validation": {"trailing_bytes": 2048}}


def test_post_iend_is_decisive_with_size_and_carving_step():
    v = vd.build(A, {"tier": "high", "suspicion": 0.9, "fired_layers": ["structural"], "held_layers": [], "rank": 1},
                 {"structural": d("structural", 1.0, ["data_after_iend"], "2,048 bytes found after IEND chunk"),
                  "rs": d("rs", 0.1, payload=0.01), "spa": d("spa", 0.1, payload=0.01)})
    assert v["headline"] == "Hidden data likely" and v["tone"] == "high"
    assert v["findings"][0]["strength"] == "decisive" and "end of the image" in v["findings"][0]["title"]
    assert v["estimated_hidden_bytes"] == 2048 and "tail -c 2048" in " ".join(v["next_steps"])
    assert v["score"]["rule"].startswith("Rule 1")


def test_lsb_evidence_shows_estimates_capacity_and_the_formula():
    v = vd.build(A, {"tier": "high", "suspicion": 0.9863, "fired_layers": ["chi_square", "rs", "spa"], "held_layers": []},
                 {"structural": d("structural", 0.0), "chi_square": d("chi_square", 1.0),
                  "rs": d("rs", 0.909, payload=0.395), "spa": d("spa", 0.856, payload=0.363), "ml": d("ml", 0.61)},
                 thresholds={"chi_square": 0.990, "rs": 0.592, "spa": 0.527, "ml": 0.992})
    titles = [f["title"] for f in v["findings"]]
    assert any("two methods agree" in t for t in titles) and any("Chi-square test agrees" in t for t in titles)
    assert "LSB replacement" in v["techniques"][0]
    assert v["estimated_hidden_bytes"] == round(0.395 * 256 * 256 * 3 / 8)
    assert v["score"]["formula"].endswith("= 0.9863")


def test_held_layer_and_quick_scan_are_explained():
    held = vd.build(A, {"tier": "low", "suspicion": 0.32, "fired_layers": [], "held_layers": ["chi_square"]},
                    {"structural": d("structural", 0.0), "chi_square": d("chi_square", 1.0),
                     "rs": d("rs", 0.5, payload=0.07), "spa": d("spa", 0.2, payload=0.02)})
    assert held["headline"] == "No evidence of hidden data"
    assert any(f["strength"] == "held" for f in held["findings"])
    assert any("held" in c for c in held["caveats"])
    quick = vd.build(A, {"tier": "low", "suspicion": 0.0, "fired_layers": [], "held_layers": []},
                     {"structural": d("structural", 0.0)}, scan_type="quick")
    assert quick["headline"] == "No structural hiding found"
    assert any("Standard or Deep" in s for s in quick["next_steps"])


def test_benign_vendor_chunks_are_not_flagged(tmp_path):
    import io
    import struct
    import zlib

    from PIL import Image

    from netsteg.detection.structural import validate_png

    b = io.BytesIO()
    Image.new("RGB", (32, 32), (9, 9, 9)).save(b, "PNG")
    png = b.getvalue()

    def chunk(t, data):
        return struct.pack(">I", len(data)) + t + data + struct.pack(">I", zlib.crc32(t + data) & 0xFFFFFFFF)

    for name, data, flagged in [(b"cICP", b"\x01\x0d\x00\x01", False), (b"iDOT", b"\0" * 28, False),
                                (b"iDOT", b"\0" * 4000, True), (b"stEg", b"x" * 64, True)]:
        p = tmp_path / f"{name.decode()}{len(data)}.png"
        p.write_bytes(png[:33] + chunk(name, data) + png[33:])
        assert (validate_png(str(p))["score"] == 1.0) is flagged, name
