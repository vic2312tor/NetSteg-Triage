"""Tile choice for large images, the structural pixel-bomb rule, and the Verdict's tile note."""
import numpy as np
from PIL import Image

from netsteg.detection.tiles import RANDOM, TILE, TOP_ENERGY, _starts, choose_tiles
from netsteg.scoring.fusion import fuse
from netsteg.verdict import build


def test_starts_cover_the_whole_length_and_end_on_the_edge():
    for length in (512, 513, 1000, 4000, 4097):
        s = _starts(length, 512)
        assert s[0] == 0 and s[-1] == length - 512 and all(b - a <= 128 for a, b in zip(s, s[1:]))
    assert _starts(1200, 512, 512) == [0, 512, 688]


def test_small_grid_analyses_every_tile():
    tiles = choose_tiles(Image.new("RGB", (1200, 1000)), seed=1)
    assert len(tiles) == 6 and {t["why"] for t in tiles} == {"all"}
    assert {(t["x"], t["y"]) for t in tiles} == {(x, y) for x in (0, 512, 688) for y in (0, 488)}


def test_energy_tiles_find_the_textured_region_off_grid_and_random_ones_are_seeded():
    a = np.zeros((3000, 3000), np.uint8)
    rng = np.random.default_rng(0)
    a[1700:2212, 900:1412] = rng.integers(0, 255, (512, 512))          # texture, off the 512 grid
    im = Image.fromarray(a)
    tiles = choose_tiles(im, seed=42)
    assert len(tiles) == TOP_ENERGY + RANDOM
    best = tiles[0]
    assert best["why"] == "energy" and abs(best["x"] - 900) <= 64 and abs(best["y"] - 1700) <= 64
    energy = [t for t in tiles if t["why"] == "energy"]
    for i, t in enumerate(energy):                                       # at most half shared
        for u in energy[:i]:
            shared = max(0, TILE - abs(t["x"] - u["x"])) * max(0, TILE - abs(t["y"] - u["y"]))
            assert shared <= TILE * TILE / 2
    assert tiles == choose_tiles(im, seed=42)                            # same file, same tiles
    assert [t for t in tiles if t["why"] == "random"] != \
        [t for t in choose_tiles(im, seed=43) if t["why"] == "random"]


def test_structural_warning_is_medium_and_decisive_finding_still_high():
    base = [{"artifact_id": "A", "layer": "rs", "score": 0.1}, {"artifact_id": "A", "layer": "spa", "score": 0.1}]
    warn = fuse(base + [{"artifact_id": "A", "layer": "structural", "score": 0.6, "flags": ["pixel_bomb"]}])[0]
    hit = fuse(base + [{"artifact_id": "A", "layer": "structural", "score": 1.0}])[0]
    none = fuse(base + [{"artifact_id": "A", "layer": "structural", "score": 0.0}])[0]
    assert (warn["tier"], warn["fired_layers"]) == ("medium", ["structural"])
    assert hit["tier"] == "high" and none["tier"] == "low"


def test_verdict_names_the_tiles_how_they_were_judged_and_the_pixel_bomb():
    tiles = [{"x": 1664, "y": 2304, "w": 512, "h": 512, "why": "energy", "score": 0.9},
             {"x": 0, "y": 0, "w": 512, "h": 512, "why": "random", "score": 0.0}]
    tiled = {"payload_estimate": 0.3, "tiles": tiles, "tile": tiles[0], "flags": ["tiled", "tile_outlier"],
             "tile_median": 0.05, "tile_outlier": 0.85, "tile_thresholds": {"median": 0.88, "outlier": 0.48}}
    dets = {"structural": {"layer": "structural", "score": 0.6, "flags": ["pixel_bomb"],
                           "explanation": "PNG pixel bomb (possible evasion): 4000x4000 decodes to 48,000,000 bytes"},
            "rs": {"layer": "rs", "score": 0.9, **tiled}, "spa": {"layer": "spa", "score": 0.9, **tiled}}
    v = build({"width": 4000, "height": 4000}, {"tier": "high", "suspicion": 0.95,
                                                "fired_layers": ["rs", "spa", "structural"]}, dets)
    info = next(f for f in v["findings"] if f["layer"] == "tiles")
    assert info["strength"] == "info" and "(1664, 2304)" in info["body"] and "(0, 0)" in info["body"]
    assert "RS analysis: median 0.050 (fires above 0.880)" in info["body"]
    assert "the strongest tile stands out" in info["body"]
    bomb = next(f for f in v["findings"] if f["title"] == "Far more pixels than the file holds")
    assert bomb["strength"] == "moderate" and "4000x4000" in bomb["body"]
    assert any("9% of payloads" in c for c in v["caveats"]) and any("tiles of this large" in c for c in v["caveats"])


def test_tile_score_fires_on_either_statistic_and_never_at_a_threshold_of_one():
    from netsteg.detection.tiles import tile_score
    spec = {"median": 0.8, "outlier": 0.5}
    assert tile_score(0.1, 0.1, spec) < 0.5
    assert tile_score(0.9, 0.0, spec) >= 0.5 and tile_score(0.1, 0.6, spec) >= 0.5
    assert tile_score(1.0, 0.0, {"median": 1.0, "outlier": 1.0}) < 0.5


def test_operating_points_fit_and_apply_tile_thresholds():
    from netsteg.scoring import operating_points as op
    tiled = op.fit_tiled({"rs": [(i / 1000, i / 2000) for i in range(1000)]}, target_fpr=0.01)
    assert tiled["rs"]["median"] == 0.997 and tiled["rs"]["outlier"] == 0.4985     # 99.75% each
    rec = {"artifact_id": "A", "layer": "rs", "score": 0.1, "tile_median": 0.2, "tile_outlier": 0.6}
    model = {"layers": {"rs": {"threshold": 0.01}}, "tiled_layers": {"rs": {"median": 0.9, "outlier": 0.5}}}
    [out] = op.apply([rec], model)
    assert out["score"] >= 0.5 and out["raw_score"] == 0.1 and out["tile_calibration"] == "operating-points file"
    [kept] = op.apply([rec], {"layers": {"rs": {"threshold": 0.01}}})      # no tiled section: left as it is
    assert kept == rec


def test_cell_energy_counts_horizontal_and_vertical_differences():
    from netsteg.detection.tiles import _cell_energy
    a = np.zeros((256, 384), np.uint8)
    a[:, 130:250:2] = 200                         # vertical stripes: horizontal differences only
    b = a.T.copy()                                # horizontal stripes: vertical differences only
    ea, eb = _cell_energy(Image.fromarray(a)), _cell_energy(Image.fromarray(b))
    assert ea[0, 1] > 100 and ea[0, 0] == ea[0, 2] == 0
    assert eb[1, 0] > 100 and eb[0, 0] == eb[2, 0] == 0


def test_random_tiles_follow_the_pixels_not_the_file_encoding(tmp_path):
    import io
    from netsteg.detection.tiles import pixel_digest
    rng = np.random.default_rng(5)
    a = rng.integers(0, 255, (2100, 2300, 3), dtype=np.uint8)
    files = []
    for level in (1, 9):                           # same pixels, different PNG bytes
        b = io.BytesIO()
        Image.fromarray(a).save(b, "PNG", compress_level=level)
        files.append(b.getvalue())
    assert files[0] != files[1]
    ims = [Image.open(io.BytesIO(f)) for f in files]
    assert pixel_digest(ims[0]) == pixel_digest(ims[1])
    seed = int(pixel_digest(ims[0])[:16], 16)
    assert choose_tiles(ims[0], seed) == choose_tiles(ims[1], seed)
    b = a.copy()
    b[0, 0, 0] ^= 1                                # one bit of one pixel: a different image
    assert pixel_digest(Image.fromarray(b)) != pixel_digest(ims[0])
    p = Image.fromarray(a[..., 0]).convert("P")
    q = p.copy()
    q.putpalette([255 - v for v in p.getpalette()])   # same indices, different colours
    assert pixel_digest(p) != pixel_digest(q)


def test_verdict_says_how_the_random_tiles_were_seeded():
    tiles = [{"x": 0, "y": 0, "w": 512, "h": 512, "why": "energy", "score": 0.1},
             {"x": 512, "y": 0, "w": 512, "h": 512, "why": "random", "score": 0.1}]
    rec = {"score": 0.1, "flags": ["tiled"], "tiles": tiles, "tile": tiles[0], "tile_median": 0.1,
           "tile_outlier": 0.0, "tile_thresholds": {"median": 0.9, "outlier": 0.5}, "tile_seed": "abc123"}
    v = build({"width": 3000, "height": 3000}, {"tier": "low", "suspicion": 0.1, "fired_layers": []},
              {"rs": {"layer": "rs", **rec}, "spa": {"layer": "spa", **rec}})
    body = next(f for f in v["findings"] if f["layer"] == "tiles")["body"]
    assert "hash of the decoded pixels (abc123)" in body and "however the file is encoded" in body
