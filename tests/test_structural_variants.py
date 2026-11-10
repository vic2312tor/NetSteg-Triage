"""Tests for the structural stego variants (T-010), checked against the Layer 1 detector."""
import csv
import io
import json

import pytest
from PIL import Image

from netsteg import structural_variants as sv
from netsteg.detection.structural import validate_png

EXPECTED_FLAG = {"post_iend": "data_after_iend", "private_chunk": "private_chunk",
                 "large_text_chunk": "large_text_chunk"}


def cover_png(seed=0, size=(24, 16)):
    img = Image.new("RGB", size)
    img.putdata([((x * 7 + seed) % 256, (x * 3) % 256, (x * 11 + seed) % 256)
                 for x in range(size[0] * size[1])])
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _validate(tmp_path, data, name="x.png"):
    path = tmp_path / name
    path.write_bytes(data)
    return validate_png(str(path))


def test_cover_is_clean_for_layer_1(tmp_path):
    r = _validate(tmp_path, cover_png())
    assert r["score"] == 0.0 and r["flags"] == []


@pytest.mark.parametrize("method", sv.VARIANTS)
def test_variant_is_flagged_by_layer_1_with_the_matching_flag_only(tmp_path, method):
    r = _validate(tmp_path, sv.make_variant(cover_png(), method, payload_bytes=2048, seed=5))
    assert r["score"] == 1.0
    assert r["flags"] == [EXPECTED_FLAG[method]]             # in particular, no crc_error


@pytest.mark.parametrize("method", sv.VARIANTS)
def test_variant_leaves_the_pixels_untouched_and_still_opens(method):
    cover = cover_png()
    stego = sv.make_variant(cover, method, payload_bytes=500, seed=5)
    assert stego != cover
    assert Image.open(io.BytesIO(stego)).tobytes() == Image.open(io.BytesIO(cover)).tobytes()


def test_payload_is_stored_where_each_variant_says(tmp_path):
    import base64
    import random
    cover, payload = cover_png(), random.Random(9).randbytes(300)
    assert sv.make_variant(cover, "post_iend", 300, 9).endswith(payload)
    chunks = dict(sv.parse_chunks(sv.make_variant(cover, "private_chunk", 300, 9)))
    assert chunks[sv.PRIVATE_CHUNK_TYPE] == payload
    text = dict(sv.parse_chunks(sv.make_variant(cover, "large_text_chunk", 300, 9)))[b"tEXt"]
    keyword, _, body = text.partition(b"\x00")
    assert keyword == sv.TEXT_KEYWORD and base64.b64decode(body) == payload


def test_small_text_payload_stays_below_the_layer_1_threshold(tmp_path):
    r = _validate(tmp_path, sv.make_variant(cover_png(), "large_text_chunk", payload_bytes=600))
    assert r["score"] == 0.0                                  # documented blind spot


def test_variants_are_deterministic_and_seed_dependent():
    cover = cover_png()
    assert sv.make_variant(cover, "post_iend", 64, 3) == sv.make_variant(cover, "post_iend", 64, 3)
    assert sv.make_variant(cover, "post_iend", 64, 3) != sv.make_variant(cover, "post_iend", 64, 4)


def test_bad_input_is_rejected():
    with pytest.raises(ValueError):
        sv.make_variant(cover_png(), "lsb_replacement")
    with pytest.raises(ValueError):
        sv.make_variant(cover_png(), "post_iend", payload_bytes=0)
    with pytest.raises(ValueError):
        sv.make_variant(cover_png()[:40], "post_iend")        # truncated PNG, no IEND
    with pytest.raises(ValueError):
        sv.make_variant(b"not a png", "post_iend")


def _covers(tmp_path, n=10):
    d = tmp_path / "covers"
    d.mkdir()
    for i in range(n):
        (d / f"c_{i:02d}.png").write_bytes(cover_png(seed=i))
    return d


def test_generate_writes_a_contract_manifest_with_pair_aware_splits(tmp_path):
    import hashlib
    manifest = sv.generate(_covers(tmp_path), tmp_path / "out", payload_bytes=2048, seed=7, source="unit")
    with manifest.open(newline="") as f:
        rows = list(csv.DictReader(f))
    assert list(rows[0]) == sv.MANIFEST_FIELDS
    assert len(rows) == 40 and sum(r["label"] == "1" for r in rows) == 30
    assert {r["method"] for r in rows} == {"cover", *sv.VARIANTS}
    for r in rows:                                            # hashes match the files on disk
        data = (tmp_path / "out" / "images" / f"{r['image_id']}.png").read_bytes()
        assert hashlib.sha256(data).hexdigest() == r["sha256"]
    by_cover = {}
    for r in rows:
        by_cover.setdefault(r["cover_id"], set()).add(r["split"])
    assert all(len(s) == 1 for s in by_cover.values())        # no cover straddles train/test
    assert {s for v in by_cover.values() for s in v} == {"train", "test"}
    jsonl = [json.loads(line) for line in (tmp_path / "out" / "manifest.jsonl").read_text().splitlines()]
    assert len(jsonl) == 40 and jsonl[1]["label"] == 1


def test_generate_can_inherit_splits_from_another_manifest(tmp_path):
    covers = _covers(tmp_path, n=4)
    other = tmp_path / "lsb_manifest.csv"
    other.write_text("cover_id,split\nc_00,test\nc_01,test\nc_02,test\nc_03,test\n")
    manifest = sv.generate(covers, tmp_path / "out", splits=sv.read_splits(other))
    with manifest.open(newline="") as f:
        assert {r["split"] for r in csv.DictReader(f)} == {"test"}


def test_cli_main(tmp_path, capsys):
    covers = _covers(tmp_path, n=3)
    assert sv.main([str(covers), str(tmp_path / "out"), "--payload-bytes", "600"]) == 0
    out = capsys.readouterr().out
    assert "3 covers and 9 structural variants" in out and "too small" in out
    assert sv.main([str(tmp_path / "empty"), str(tmp_path / "out2")]) == 2
