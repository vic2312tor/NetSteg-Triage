"""Alpha-channel LSB check: a note, never a score.

The pixel layers ignore the alpha (transparency) channel, so data hidden in the
lowest bit of alpha values is invisible to them. This check looks only at images
whose alpha channel varies (RGBA, LA, PA). A natural alpha channel is smooth: large
areas fully opaque or fully transparent, with soft edges, so its lowest bits come in
long runs. Embedded data makes them look like coin flips.

The alpha plane is cut into horizontal bands (``BANDS``, each at least ``MIN_SAMPLES``
values). In each band three numbers are measured on the lowest bits: the share of
ones, and how often a bit equals its right-hand and its lower neighbour. A band
"looks random" when all three are within ``TOLERANCE`` of 0.5 (for 4,096 random bits
the standard deviation is 0.008, so 0.03 is about four). The note is raised when at
least one band looks random; ``random_share`` is the share of bands that do, a rough
idea of how much of the image carries data.

Images over the pixel layers' limit (``MAX_PIXELS``) are not decoded.

It is reported as a note on the file page and in the report; it does not change any
layer score, the fusion, the tier or the rank.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
from PIL import Image

from netsteg.detection.pixels import MAX_PIXELS

BANDS = 16
MIN_SAMPLES = 4096
TOLERANCE = 0.03


def alpha_plane(im: Image.Image) -> np.ndarray | None:
    """The alpha channel as a 2-D uint8 array, or None when the image has none."""
    if "A" not in im.getbands():
        return None
    a = np.asarray(im.getchannel("A"))
    return a if a.dtype == np.uint8 else None


def _band_stats(b: np.ndarray) -> tuple[float, float, float]:
    lsb = (b & 1).astype(np.int8)
    ones = float(lsb.mean())
    h = float((lsb[:, 1:] == lsb[:, :-1]).mean()) if lsb.shape[1] > 1 else 1.0
    v = float((lsb[1:, :] == lsb[:-1, :]).mean()) if lsb.shape[0] > 1 else 1.0
    return ones, h, v


def check_plane(a: np.ndarray) -> dict | None:
    """Measure one alpha plane. None when it does not vary or is too small to judge."""
    if a.size < MIN_SAMPLES or int(a.min()) == int(a.max()):
        return None
    h, w = a.shape
    rows = max(2, -(-MIN_SAMPLES // w))                          # rows per band, at least MIN_SAMPLES values
    n = max(1, min(BANDS, h // rows))
    edges = np.linspace(0, h, n + 1).astype(int)
    bands = []
    for y0, y1 in zip(edges[:-1], edges[1:]):
        ones, hz, vt = _band_stats(a[y0:y1])
        rnd = all(abs(x - 0.5) <= TOLERANCE for x in (ones, hz, vt))
        bands.append({"y": int(y0), "h": int(y1 - y0), "ones": round(ones, 4), "same_right": round(hz, 4),
                      "same_below": round(vt, 4), "random": rnd})
    k = sum(b["random"] for b in bands)
    return {"bands": len(bands), "random_bands": k, "random_share": round(k / len(bands), 4),
            "suspicious": k > 0, "band_stats": bands}


def check(path: str | Path) -> dict | None:
    """Alpha-channel LSB check of one image file; None when there is no varying alpha."""
    try:
        with Image.open(path) as im:
            if "A" not in im.getbands() or im.width * im.height > MAX_PIXELS:
                return None             # no alpha, or too large to decode (the pixel-bomb limit)
            im.load()
            a = alpha_plane(im)
    except (OSError, ValueError, Image.DecompressionBombError):
        return None
    return None if a is None else check_plane(a)


def note(result: dict | None) -> str | None:
    """The analyst-facing sentence for a suspicious result (None otherwise)."""
    if not result or not result["suspicious"]:
        return None
    return (f"Alpha channel: the lowest bits of the transparency values look random in "
            f"{result['random_bands']} of {result['bands']} horizontal bands, as embedded data does; "
            "a natural alpha channel is smooth. The pixel layers ignore alpha, so this does not change "
            "the score: extract and inspect the alpha LSBs.")
