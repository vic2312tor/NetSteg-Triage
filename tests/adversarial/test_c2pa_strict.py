"""C2PA Content Credentials (caBX) are trusted only when the whole chunk parses as C2PA.

Before: a caBX chunk was trusted when its first 40 bytes looked like a JUMBF box
labelled "c2pa", so anyone could hide a file after a copied header. Now the chunk
must be exactly one C2PA manifest store: JUMBF superboxes with description boxes,
a manifest with an assertion store, a claim and a claim signature, CBOR that is
well-formed and fills its box, and box sizes that add up to the chunk with no
byte to spare. Anything else is reported as a private chunk, as before PR #34.

Thumbnails embedded in the manifest (c2pa.thumbnail.*) are images: bytes after
their own end marker are a structural finding.

Every hostile file is checked in a budgeted child process (tests/adversarial/_budget.py).
"""
import io
import json
import struct
import sys
import types
import zipfile
import zlib
from pathlib import Path

import pytest
from PIL import Image

from _budget import png, run_in_budget

REAL = Path(__file__).resolve().parents[1] / "data" / "c2pa_fixture.png"   # tools/make_c2pa_fixture.py
SUFFIX = bytes.fromhex("00110010800000aa00389b71")
EMBEDDED_FILE = bytes.fromhex("40cb0c32bb8a489da70b2ad6f47f4369")


# ---------------------------------------------------------------- builders
def chunk(t: bytes, d: bytes) -> bytes:
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)


def with_chunk(image: bytes, ctype: bytes, body: bytes) -> bytes:
    return image[:33] + chunk(ctype, body) + image[33:]          # right after IHDR


def box(t: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + t + payload


def superbox(tag: bytes, label: str, *content: bytes) -> bytes:
    uuid = tag + SUFFIX if len(tag) == 4 else tag
    return box(b"jumb", box(b"jumd", uuid + b"\x03" + label.encode() + b"\x00") + b"".join(content))


def manifest_store(thumb: bytes | None = None, media: str = "image/png", claim: bytes = b"\xa0") -> bytes:
    assertions = [superbox(b"cbor", "c2pa.actions.v2", box(b"cbor", b"\xa1\x67actions\x80"))]
    if thumb is not None:
        ext = media.split("/")[1]
        assertions.append(superbox(EMBEDDED_FILE, f"c2pa.thumbnail.claim.{ext}",
                                   box(b"bfdb", b"\x00" + media.encode() + b"\x00"), box(b"bidb", thumb)))
    return superbox(b"c2pa", "c2pa",
                    superbox(b"c2ma", "urn:c2pa:00000000-0000-0000-0000-000000000000",
                             superbox(b"c2as", "c2pa.assertions", *assertions),
                             superbox(b"c2cl", "c2pa.claim.v2", box(b"cbor", claim)),
                             superbox(b"c2cs", "c2pa.signature", box(b"cbor", b"\xd2\x84\x40\xa0\xf6\x40"))))


def zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("plans.txt", "the hidden payload " * 20)
    return buf.getvalue()


def jpeg(w: int = 16, h: int = 12) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (w, h), (30, 90, 160)).save(buf, "JPEG")
    return buf.getvalue()


def real_cabx() -> tuple[int, int]:
    """(offset of the caBX length field, body length) in the signed fixture."""
    data = REAL.read_bytes()
    off = 8
    while True:
        (n,) = struct.unpack(">I", data[off:off + 4])
        if data[off + 4:off + 8] == b"caBX":
            return off, n
        off += 12 + n


def structural(tmp_path, image: bytes, name: str = "x.png") -> dict:
    p = tmp_path / name
    p.write_bytes(image)
    return run_in_budget(f"""
from netsteg.detection.structural import validate_png
from netsteg.forensics import anatomy
r = validate_png({str(p)!r})
cabx = [c for c in anatomy(open({str(p)!r}, "rb").read())["chunks"] if c["type"] == "caBX"]
result = {{"flags": r["flags"], "explanation": r["explanation"], "cabx": cabx}}
""")


# ---------------------------------------------------------------- forged manifests
def test_forged_c2pa_header_with_a_zip_inside_is_flagged(tmp_path):
    # The copied 40-byte header the old check looked at, then a ZIP: the outer box size covers it all.
    forged = box(b"jumb", box(b"jumd", b"c2pa" + SUFFIX + b"\x03c2pa\x00") + zip_bytes())
    res = structural(tmp_path, with_chunk(png(), b"caBX", forged))
    assert "private_chunk" in res["flags"], res
    assert "not a well-formed C2PA manifest" in res["explanation"]
    assert res["cabx"][0]["kind"] == "suspicious"


def test_zip_in_an_unknown_box_of_an_otherwise_valid_store_is_flagged(tmp_path):
    store = manifest_store()
    sneaky = box(b"jumb", store[8:] + box(b"free", zip_bytes()))        # well-formed boxes, unknown type
    res = structural(tmp_path, with_chunk(png(), b"caBX", sneaky))
    assert "private_chunk" in res["flags"] and "not a well-formed C2PA manifest" in res["explanation"], res


def test_zip_after_the_cbor_claim_inside_its_box_is_flagged(tmp_path):
    res = structural(tmp_path, with_chunk(png(), b"caBX", manifest_store(claim=b"\xa0" + zip_bytes())))
    assert "private_chunk" in res["flags"], res


@pytest.mark.parametrize("how", ["byte_after_store", "store_size_grown"])
def test_spare_bytes_inside_a_real_cabx_are_flagged(tmp_path, how):
    data = REAL.read_bytes()
    off, n = real_cabx()
    body = data[off + 8:off + 8 + n]
    if how == "byte_after_store":
        body += b"\x00"
    else:                                                            # outer size grown to swallow a ZIP
        extra = zip_bytes()
        body = struct.pack(">I", n + len(extra)) + body[4:] + extra
    image = data[:off] + chunk(b"caBX", body) + data[off + 12 + n:]
    res = structural(tmp_path, image)
    assert "private_chunk" in res["flags"], res


# ---------------------------------------------------------------- honest manifests stay clean
def test_real_c2pa_file_stays_clean(tmp_path):
    res = structural(tmp_path, REAL.read_bytes())
    assert res["flags"] == [], res
    assert res["cabx"][0]["kind"] == "vendor"
    assert "C2PA Content Credentials" in res["cabx"][0]["note"]


def test_well_formed_synthetic_manifest_with_a_clean_thumbnail_stays_clean(tmp_path):
    res = structural(tmp_path, with_chunk(png(), b"caBX", manifest_store(thumb=png(8, 8))))
    assert res["flags"] == [], res


# ---------------------------------------------------------------- thumbnails are images too
def test_zip_after_iend_of_a_png_thumbnail_is_flagged(tmp_path):
    res = structural(tmp_path, with_chunk(png(), b"caBX", manifest_store(thumb=png(8, 8) + zip_bytes())))
    assert "thumbnail_trailing_data" in res["flags"], res
    assert "c2pa.thumbnail.claim.png" in res["explanation"] and "after its end marker" in res["explanation"]


def test_zip_after_eoi_of_a_jpeg_thumbnail_is_flagged(tmp_path):
    clean = structural(tmp_path, with_chunk(png(), b"caBX", manifest_store(thumb=jpeg(), media="image/jpeg")), "a.png")
    assert clean["flags"] == [], clean
    res = structural(tmp_path, with_chunk(png(), b"caBX", manifest_store(thumb=jpeg() + zip_bytes(),
                                                                          media="image/jpeg")), "b.png")
    assert "thumbnail_trailing_data" in res["flags"], res


# ---------------------------------------------------------------- signature (optional c2pa package)
def _fake_c2pa(monkeypatch, status: dict):
    mod = types.ModuleType("c2pa")

    class Reader:
        def __init__(self, fmt, stream):
            self.fmt = fmt

        def json(self):
            return json.dumps({"validation_results": {"activeManifest": status}})
    mod.Reader = Reader
    monkeypatch.setitem(sys.modules, "c2pa", mod)


def test_signature_not_checked_without_the_c2pa_package(monkeypatch):
    from netsteg.detection.c2pa_box import signature_status
    monkeypatch.setitem(sys.modules, "c2pa", None)                  # import fails as if not installed
    assert signature_status(REAL.read_bytes())[0] == "not checked"


def test_signature_valid_and_invalid_from_the_c2pa_package(monkeypatch):
    from netsteg.detection.c2pa_box import signature_status
    from netsteg.forensics import anatomy
    ok = {"success": [{"code": "claimSignature.validated"}, {"code": "assertion.dataHash.match"}],
          "failure": [{"code": "signingCredential.untrusted"}]}
    _fake_c2pa(monkeypatch, ok)
    assert signature_status(REAL.read_bytes())[0] == "valid"
    cabx = next(c for c in anatomy(REAL.read_bytes())["chunks"] if c["type"] == "caBX")
    assert "signature valid" in cabx["note"]
    bad = {"success": [{"code": "claimSignature.validated"}], "failure": [{"code": "assertion.dataHash.mismatch"}]}
    _fake_c2pa(monkeypatch, bad)
    state, detail = signature_status(REAL.read_bytes())
    assert state == "invalid" and "assertion.dataHash.mismatch" in detail


def test_real_signature_with_the_c2pa_package_if_installed():
    pytest.importorskip("c2pa")
    from netsteg.detection.c2pa_box import signature_status
    from netsteg.forensics import anatomy
    assert signature_status(REAL.read_bytes()) == ("valid", "signer not on a trust list")
    cabx = next(c for c in anatomy(REAL.read_bytes())["chunks"] if c["type"] == "caBX")
    assert "signature valid (signer not on a trust list)" in cabx["note"]


def test_fixture_is_tiny_and_synthetic():
    data = REAL.read_bytes()
    assert len(data) < 16 * 1024 and data[16:24] == bytes.fromhex("0000004000000040")   # 64x64


def test_verdict_explains_a_thumbnail_payload():
    from netsteg import verdict as vd
    st = {"layer": "structural", "score": 1.0, "flags": ["thumbnail_trailing_data"], "payload_estimate": None,
          "explanation": "C2PA thumbnail 'c2pa.thumbnail.claim.png' (1,234 bytes) has 1,054 bytes after its end marker"}
    v = vd.build({"width": 4, "height": 3, "validation": {}}, {"tier": "high", "suspicion": 1.0,
                  "fired_layers": ["structural"], "held_layers": []}, {"structural": st})
    assert v["findings"][0]["title"] == "Data hidden after a C2PA thumbnail"
    assert v["estimated_hidden_bytes"] == 1054


def test_payload_tab_carves_the_bytes_after_a_thumbnail():
    from netsteg.forensics import payloads
    hidden = zip_bytes()
    found = [p for p in payloads(with_chunk(png(), b"caBX", manifest_store(thumb=png(8, 8) + hidden)))
             if "thumbnail" in p["source"]]
    assert len(found) == 1 and found[0]["bytes"] == hidden and found[0]["identity"]["type"] == "zip"


def test_file_page_notes_a_thumbnail_bigger_than_the_image_without_flagging_it(tmp_path):
    import numpy as np
    from netsteg.forensics import anatomy
    buf = io.BytesIO()
    Image.fromarray(np.random.default_rng(3).integers(0, 256, (64, 64, 3), dtype=np.uint8)).save(buf, "PNG")
    base = buf.getvalue()                                          # ~12 KB of pixel data
    small = with_chunk(base, b"caBX", manifest_store(thumb=png(2, 2)))
    note = next(c for c in anatomy(small)["chunks"] if c["type"] == "caBX")["note"]
    assert "c2pa.thumbnail.claim.png" in note and "unusually large" not in note
    noisy = io.BytesIO()                                           # a 128x128 noise thumbnail: bigger than the image
    Image.fromarray(np.random.default_rng(4).integers(0, 256, (128, 128, 3), dtype=np.uint8)).save(noisy, "PNG")
    big = with_chunk(base, b"caBX", manifest_store(thumb=noisy.getvalue()))
    c = next(c for c in anatomy(big)["chunks"] if c["type"] == "caBX")
    assert c["kind"] == "vendor" and "unusually large" in c["note"] and "bigger than the image's own" in c["note"]
    assert structural(tmp_path, big)["flags"] == []                # a note only: no flag, no score


def test_every_malformed_layout_is_rejected_with_a_reason():
    """Each broken layout raises BadC2pa (never another exception); the good ones parse."""
    def jumd(tag, label, toggles=3, extra=b""):
        uuid = tag + SUFFIX if len(tag) == 4 else tag
        return box(b"jumd", uuid + bytes([toggles]) + label.encode() + b"\x00" + extra)

    def store(*manifests):
        return box(b"jumb", jumd(b"c2pa", "c2pa") + b"".join(manifests))

    def manifest(*parts):
        return box(b"jumb", jumd(b"c2ma", "urn:c2pa:x") + b"".join(parts))
    claim = superbox(b"c2cl", "c2pa.claim.v2", box(b"cbor", b"\xa0"))
    sig = superbox(b"c2cs", "c2pa.signature", box(b"cbor", b"\x80"))

    def assertions(*a):
        return superbox(b"c2as", "c2pa.assertions", *a)

    def cbor_assertion(raw):
        return superbox(b"cbor", "c2pa.actions", box(b"cbor", raw))
    good_cbor = [b"\x9f\x01\x02\xff", b"\xbf\x61a\x01\xff", b"\x5f\x41a\x41b\xff", b"\xc1\x1a\x00\x00\x00\x01",
                 b"\xfb" + bytes(8), b"\x18\x20"]
    bad_cbor = [b"", b"\x1c", b"\x5b" + b"\xff" * 8, b"\x9f\x01", b"\xbf\x61a\xff", b"\x5f\x61a\xff", b"\x19\x01",
                b"\x81" * 40 + b"\x00", b"\x9a\xff\xff\xff\xff"]
    priv = box(b"c2sh", bytes(16))
    cases = {
        "two top boxes": store(manifest(assertions(), claim, sig)) + box(b"free", b""),
        "not jumb": box(b"free", b"x"),
        "wrong store label": box(b"jumb", jumd(b"c2pa", "c2pb")),
        "empty store": store(),
        "non-manifest in store": store(superbox(b"c2as", "x")),
        "no claim": store(manifest(assertions(), sig)),
        "two signatures": store(manifest(assertions(), claim, sig, sig)),
        "unknown store": store(manifest(assertions(), claim, sig, superbox(b"zzzz", "x"))),
        "claim not cbor": store(manifest(assertions(), superbox(b"c2cl", "c", box(b"json", b"{}")), sig)),
        "two credential stores": store(manifest(assertions(), claim, sig, superbox(b"c2vc", "c"), superbox(b"c2vc", "c"))),
        "bad json": store(manifest(assertions(superbox(b"json", "j", box(b"json", b"{"))), claim, sig)),
        "bad bfdb": store(manifest(assertions(superbox(EMBEDDED_FILE, "c2pa.thumbnail.claim.png",
                                                       box(b"bfdb", b"\x04x\x00"), box(b"bidb", b""))), claim, sig)),
        "bfdb no name": store(manifest(assertions(superbox(EMBEDDED_FILE, "t", box(b"bfdb", b"\x01image/png\x00"),
                                                           box(b"bidb", b""))), claim, sig)),
        "truncated store": store(manifest(assertions(), claim, sig))[:-3],
        "box size under 8": store(manifest(assertions(), claim, sig, b"\x00\x00\x00\x04")),
        "size 1": store(manifest(assertions(), claim, sig, b"\x00\x00\x00\x01free")),
        "box past parent": store(manifest(assertions(), claim, sig, b"\x00\x00\x00\xffjumb")),
        "short description": box(b"jumb", box(b"jumd", b"c2pa")),
        "unknown toggles": box(b"jumb", jumd(b"c2pa", "c2pa", toggles=0x23)),
        "label unterminated": box(b"jumb", box(b"jumd", b"c2pa" + SUFFIX + b"\x03c2pa")),
        "label not utf-8": box(b"jumb", box(b"jumd", b"c2pa" + SUFFIX + b"\x03\xff\xfe\x00")),
        "private box missing": box(b"jumb", jumd(b"c2pa", "c2pa", toggles=0x13)),
        "private box bad size": box(b"jumb", jumd(b"c2pa", "c2pa", toggles=0x13, extra=b"\x00\x00\x00\x02xx")),
        "superbox without description": box(b"jumb", box(b"cbor", b"\xa0")),
        "content not a superbox": store(manifest(assertions(box(b"cbor", b"\xa0")), claim, sig)),
        "oversized": b"\x00" * (129 * 1024),
    }
    for i, raw in enumerate(bad_cbor):
        cases[f"bad cbor {i}"] = store(manifest(assertions(cbor_assertion(raw)), claim, sig))
    goods = [store(manifest(assertions(cbor_assertion(raw)), claim, sig)) for raw in good_cbor]
    goods.append(store(manifest(assertions(superbox(b"json", "j", box(b"json", b"{}"))), claim, sig,
                                superbox(b"c2vc", "c2pa.credentials", superbox(b"cbor", "v", box(b"cbor", b"\xa0"))))))
    goods.append(store(box(b"jumb", jumd(b"c2ma", "urn:c2pa:y", toggles=0x1F, extra=bytes(36) + priv)
                           + assertions() + claim + sig)))
    jpegs = {"eoi": jpeg(), "fill": b"\xff\xd8\xff\xff\xd9", "rst": b"\xff\xd8\xff\xd0\xff\xd9", "cut": b"\xff\xd8\xff\xe0",
             "junk": b"\xff\xd8\x00", "no eoi": jpeg()[:-2], "png cut": png()[:30], "png no iend": png()[:-12],
             "other": b"GIF89a"}
    res = run_in_budget(f"""
from netsteg.detection.c2pa_box import BadC2pa, image_trailing, parse
cases, goods, jpegs = {cases!r}, {goods!r}, {jpegs!r}
out = {{}}
for name, body in cases.items():
    try:
        parse(body)
        out[name] = "accepted"
    except BadC2pa as exc:
        out[name] = "rejected: " + str(exc)
ok = []
for body in goods:
    try:
        ok.append(parse(body)["manifests"])
    except BadC2pa as exc:
        ok.append(str(exc))
result = {{"cases": out, "goods": ok, "jpegs": {{k: image_trailing(v) for k, v in jpegs.items()}}}}
""")
    accepted = [k for k, v in res["cases"].items() if not v.startswith("rejected")]
    assert not accepted, accepted
    assert res["goods"] == [1] * len(goods), res["goods"]
    assert res["jpegs"] == {"eoi": 0, "fill": 0, "rst": 0, "cut": None, "junk": None, "no eoi": None,
                            "png cut": None, "png no iend": None, "other": None}, res["jpegs"]
