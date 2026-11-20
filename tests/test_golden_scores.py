"""Frozen detection and triage scores: changes to detection must show up here as a diff.

Covers the five-protocol test capture (``small_capture``) and a benchmark-style set:
512x512 greyscale covers (the size every benchmark image is cropped to) with each
pixel embedding method at 0.1/0.2/0.4 bpp, the three structural variants, and clean
covers. Layer 3 is left out (it needs a trained model); every other layer runs.

The frozen values in ``tests/golden/scores.json`` were produced by the code on
``main`` before large-image tiling, so this test proves images of a megapixel or
less score exactly as before. Refresh deliberately with ``make golden`` and review
``git diff tests/golden``.
"""
import json
from pathlib import Path

import pytest

from conftest import make_photo_png
from netsteg.dataset.embed import embed
from netsteg.extraction.artifacts import extract_pngs
from netsteg.pipeline import detect_one
from netsteg.scoring.fusion import fuse
from netsteg.structural_variants import make_variant

GOLDEN = Path(__file__).parent / "golden" / "scores.json"


def benchmark_set(folder: Path) -> list[tuple[str, Path]]:
    items = []
    for i in range(3):
        cover = make_photo_png(500 + i, n=512, mode="L")
        variants = [("cover", cover)]
        variants += [(f"{m}-{b}", embed(cover, m, b, seed=i)) for m in ("lsb_replacement", "lsb_matching",
                                                                         "multibit_lsb") for b in (0.1, 0.2, 0.4)]
        variants += [(v, make_variant(cover, v, seed=i)) for v in ("post_iend", "private_chunk", "large_text_chunk")]
        for name, data in variants:
            p = folder / f"b{i}-{name}.png"
            p.write_bytes(data)
            items.append((p.stem, p))
    return items


def scores(small_capture, tmp_path) -> dict:
    dets = []
    for a in extract_pngs(small_capture[0], tmp_path / "capture"):
        dets += detect_one(a["path"], f"capture-{a['artifact_id']}")[0]
    (tmp_path / "bench").mkdir()
    for aid, p in benchmark_set(tmp_path / "bench"):
        dets += detect_one(p, aid)[0]
    triage = [{k: t[k] for k in ("artifact_id", "suspicion", "tier", "fired_layers", "held_layers")} for t in fuse(dets)]
    dets = sorted(dets, key=lambda d: (d["artifact_id"], d["layer"]))
    return json.loads(json.dumps({"detections": dets, "triage": triage}))


@pytest.mark.golden
def test_scores_match_the_frozen_values(small_capture, tmp_path, update_golden):
    got = scores(small_capture, tmp_path)
    if update_golden:
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n")
        pytest.skip("golden values rewritten; review git diff tests/golden")
    want = json.loads(GOLDEN.read_text())
    assert len(got["detections"]) == len(want["detections"]) > 100
    for g, w in zip(got["detections"], want["detections"]):
        assert g == w, g["artifact_id"]
    assert got["triage"] == want["triage"]
