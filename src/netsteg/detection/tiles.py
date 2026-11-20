"""Bounded pixel analysis of large images: the pixel layers run on 512x512 tiles.

The classical layers cost about 300 bytes of memory per pixel, and the layers'
thresholds were set on 512x512 images. An image over a million pixels is therefore
not analysed whole: the pixel layers (chi-square, RS, SPA and the ML model) each
run on up to 16 tiles of 512x512 (never resized). The tiles are

* the 8 with the highest residual energy (mean absolute difference between
  neighbouring pixels: where texture, and noise-like embedding, is), and
* 8 more drawn at random from the rest, seeded by a SHA-256 of the decoded pixels
  (with the image mode, size and palette), so the same image always gets the same
  tiles, however it was encoded and on every platform, and a payload in a flat
  region still has a chance to be looked at. (Seeding from the file bytes made the
  tiles depend on the PNG encoder: Pillow writes different bytes on Linux and macOS.)

Candidate tiles start every 128 px, not every 512: on a fixed 512 grid a payload
region placed across four tiles fills at most a quarter of each, and measured on a
0.4 bpp payload RS fell from 0.90 (centred) to 0.19 (34% of a tile), below its
fire point. With a 128-px step some candidate is within 64 px of any region. The
energy tiles are taken greedily and may share at most half their area. The last
row and column are aligned to the image edge, so no strip goes unseen. An image
whose 512-px grid has 16 or fewer tiles has every grid tile analysed. Each pixel
record keeps the tile it came from and the list of tiles analysed, for the Verdict.

How a layer judges the tiles. Taking the strongest tile does not work on real camera
photos: full-resolution camera tiles already give RS and SPA high scores, so the
strongest of 16 fired on 87% of 150 clean RAISE photos (12-16 MP), and fitting its
threshold to 1% put it at the maximum score, detecting nothing. Instead each layer
reports two statistics of its tile scores:

* the **median** tile: high when the whole image carries data;
* the **outlier**, how far the strongest tile stands above that median: high when
  one region carries data and the rest of the image does not.

A layer fires when either passes its threshold (``TILE_THRESHOLDS``, fitted at 0.25%
each on 150 clean RAISE photos, aiming at about 1% of clean large photos). Measured
end to end on the other 150, 4.0% were flagged (6 photos; 95% CI 1.5-8.5%): 150
photos cannot pin a 0.25% quantile, so refit on 400 or more clean large photos
before trusting the rate. The cost is sensitivity on camera photos: 8.7% of 0.4 bpp
payloads confined to one 512x512 region and 6.7% of 0.2 bpp whole-image payloads
were caught (on RAISE, even 512 crops fall to 4% at 0.2 bpp once recalibrated: RQ4).
See "Large images (over 1 MP)" in docs/accuracy.md. A
payload region on a flat or uniform image stands far above the median and fires.
``netsteg thresholds`` refits these when its calibration run has large clean images.

Images up to a million pixels never come here; they are analysed whole as before.
"""
from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path

import numpy as np
from PIL import Image

TILE = 512
STEP = 128               # candidate tiles start every 128 px: some tile is within 64 px of any region
TOP_ENERGY = 8
RANDOM = 8
MAX_SHARED = 0.5         # an energy tile may share at most half its area with one already chosen
FIRE = 0.5               # fusion's fire point: a tile statistic at its threshold maps just below it

# Built-in thresholds on raw layer scores, fitted on 150 clean RAISE photos (every second
# file in sorted order, full resolution, RGB) at 0.25% each; the other 150 were the test set.
TILE_THRESHOLDS = {
    "rs": {"median": 1.0, "outlier": 0.6452},
    "spa": {"median": 0.8787, "outlier": 0.4837},
    "chi_square": {"median": 0.9988, "outlier": 1.0},
    "ml": {"median": 0.9406, "outlier": 0.58},
}
TILE_CALIBRATION = "built-in: 150 clean RAISE photos (12-16 MP), 0.25% per statistic"


def _part(value: float, threshold: float) -> float:
    """Map one statistic so that passing its threshold reaches the fire point."""
    if value <= threshold:
        return min(FIRE * max(value, 0.0) / threshold, FIRE - 1e-6) if threshold > 0 else 0.0
    return min(1.0, FIRE + (1 - FIRE) * (value - threshold) / max(1e-9, 1 - threshold))


def tile_score(median: float, outlier: float, spec: dict) -> float:
    """A tiled layer's score: fires (>= 0.5) when the median or the outlier passes its threshold."""
    return round(max(_part(median, spec["median"]), _part(outlier, spec["outlier"])), 6)


def _starts(length: int, size: int, step: int = STEP) -> list[int]:
    """Tile starts covering [0, length) every ``step`` px, the last aligned to the edge."""
    starts = list(range(0, length - size + 1, step))
    if starts[-1] + size < length:
        starts.append(length - size)
    return starts


def _cell_energy(im: Image.Image) -> np.ndarray:
    """Mean absolute neighbour difference (horizontal + vertical) per STEP x STEP cell.

    Read one band of STEP rows at a time (plus one row for the vertical difference),
    so memory stays a few bands whatever the image size.
    """
    W, H = im.size
    nx, ny = -(-W // STEP), -(-H // STEP)
    E = np.zeros((ny, nx))
    for j in range(ny):
        y0, y1 = j * STEP, min(H, (j + 1) * STEP)
        band = np.asarray(im.crop((0, y0, W, min(H, y1 + 1))).convert("L"), dtype=np.int16)
        dx = np.abs(np.diff(band[: y1 - y0], axis=1))
        dy = np.abs(np.diff(band, axis=0))[: y1 - y0]
        for i in range(nx):
            x0, x1 = i * STEP, min(W, (i + 1) * STEP)
            h = dx[:, x0:x1]                            # dx is one column narrower than the band
            v = dy[:, x0:x1]
            E[j, i] = (float(h.mean()) if h.size else 0.0) + (float(v.mean()) if v.size else 0.0)
    return E


def pixel_digest(im: Image.Image) -> str:
    """SHA-256 of the decoded image: mode, size, palette, then the pixels a band at a time."""
    h = hashlib.sha256(f"{im.mode} {im.width}x{im.height}\n".encode())
    palette = im.getpalette() if im.mode == "P" else None
    if palette:
        h.update(bytes(palette))
    for y in range(0, im.height, STEP):
        h.update(im.crop((0, y, im.width, min(im.height, y + STEP))).tobytes())
    return h.hexdigest()


def choose_tiles(im: Image.Image, seed: int) -> list[dict]:
    """The tiles to analyse: ``{"x", "y", "w", "h", "why", "energy"}``, top-energy first.

    Candidates start every 128 px (edge-aligned). The 8 energy tiles are taken
    greedily, most texture first, skipping any that shares over half its area with
    one already taken; 8 more are drawn at random from the rest (seeded). An image
    whose 512-px grid has at most 16 tiles gets every grid tile instead.
    """
    W, H = im.size
    tw, th = min(TILE, W), min(TILE, H)
    grid = [(x, y) for y in _starts(H, th, th) for x in _starts(W, tw, tw)]
    E = _cell_energy(im)

    def energy(x, y):
        return round(float(E[y // STEP: -(-(y + th) // STEP), x // STEP: -(-(x + tw) // STEP)].mean()), 4)

    if len(grid) <= TOP_ENERGY + RANDOM:
        return [{"x": x, "y": y, "w": tw, "h": th, "why": "all", "energy": energy(x, y)} for x, y in grid]
    cands = [(x, y) for y in _starts(H, th) for x in _starts(W, tw)]
    scored = sorted(((energy(x, y), -i, x, y) for i, (x, y) in enumerate(cands)), reverse=True)
    chosen: list[tuple[int, int]] = []
    for _e, _i, x, y in scored:
        if all(max(0, tw - abs(x - cx)) * max(0, th - abs(y - cy)) <= MAX_SHARED * tw * th for cx, cy in chosen):
            chosen.append((x, y))
            if len(chosen) == TOP_ENERGY:
                break
    rest = [c for c in cands if c not in chosen]
    rng = np.random.default_rng(seed)
    rand = [rest[i] for i in sorted(rng.choice(len(rest), size=min(RANDOM, len(rest)), replace=False))]
    return ([{"x": x, "y": y, "w": tw, "h": th, "why": "energy", "energy": energy(x, y)} for x, y in chosen]
            + [{"x": x, "y": y, "w": tw, "h": th, "why": "random", "energy": energy(x, y)} for x, y in rand])


def tiled_detections(path: str | Path, artifact_id: str, groups, ml=None) -> list[dict]:
    """Pixel-layer records for a large image, one per layer, judged on its tiles.

    Each record keeps ``tiles`` (every tile analysed, with this layer's raw score),
    ``tile`` (the strongest), ``tile_median``, ``tile_outlier`` and the thresholds
    used; ``score`` is ``tile_score`` under the built-in ``TILE_THRESHOLDS`` (an
    operating-points file with ``tiled_layers`` replaces them at fusion).
    """
    from netsteg.detection import classical

    per_layer: dict[str, list[tuple[dict, dict]]] = {}
    with Image.open(path) as im:
        im.load()
        digest = pixel_digest(im)
        tiles = choose_tiles(im, int(digest[:16], 16))
        with tempfile.TemporaryDirectory(prefix="netsteg-tiles-") as tmp:
            for t in tiles:
                tile_path = Path(tmp) / f"{artifact_id}-{t['x']}-{t['y']}.png"
                im.crop((t["x"], t["y"], t["x"] + t["w"], t["y"] + t["h"])).save(tile_path, compress_level=1)
                recs = []
                if "classical" in groups:
                    recs += classical.detection_results(tile_path, artifact_id)
                if ml is not None and "ml" in groups:
                    recs.append(ml.predict(tile_path, artifact_id))
                for r in recs:
                    per_layer.setdefault(r["layer"], []).append((t, r))
    out = []
    for layer, pairs in per_layer.items():
        scores = np.array([float(r.get("score") or 0.0) for _, r in pairs])
        median = float(np.median(scores))
        outlier = float(scores.max()) - median
        t_best, best = pairs[int(scores.argmax())]
        spec = TILE_THRESHOLDS.get(layer, {"median": 1.0, "outlier": 1.0})
        flags = ["tiled"] + (["tile_median"] if median > spec["median"] else []) \
            + (["tile_outlier"] if outlier > spec["outlier"] else [])
        where = {k: t_best[k] for k in ("x", "y", "w", "h")}
        out.append({
            "artifact_id": artifact_id, "layer": layer,
            "score": tile_score(median, outlier, spec),
            "payload_estimate": best.get("payload_estimate"),
            "flags": flags,
            "explanation": (f"{len(pairs)} tiles of {where['w']}x{where['h']}: median score {median:.3f} "
                            f"(fires above {spec['median']:.3f}); strongest tile, at x={where['x']}, y={where['y']}, "
                            f"stands {outlier:.3f} above it (fires above {spec['outlier']:.3f}). "
                            f"Strongest tile: {best.get('explanation') or ''}"),
            "tile": where,
            "tiles": [{**{k: t[k] for k in ("x", "y", "w", "h", "why")}, "score": round(float(r.get("score") or 0), 4)}
                      for t, r in pairs],
            "tile_median": round(median, 6), "tile_outlier": round(outlier, 6), "tile_max": round(float(scores.max()), 6),
            "tile_thresholds": spec, "tile_calibration": TILE_CALIBRATION,
            "tile_seed": digest[:16],
        })
    return out
