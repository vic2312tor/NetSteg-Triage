"""Interim synthetic covers for end-to-end testing (WS2, stand-in for T-007/T-008).

The real benchmark covers (BOSSbase, RAISE) have to be downloaded on a real
machine -- see ``docs/dataset_acquisition.md``. Until they are in place, this
module generates procedural **multi-octave texture** images so the full pipeline
and evaluation can run today. Unlike a flat gradient, multi-octave noise has
smooth regions *and* fine detail, so its pixel statistics are non-trivial (its
pair-of-values histogram is not already equalised) -- good enough to exercise the
detectors, but it is NOT real photographic data.

Covers made here are stamped ``source="interim-synthetic"`` in the manifest, so
any result built on them is clearly interim and must be regenerated on BOSSbase
before the final report.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
from PIL import Image


def _texture(h: int, w: int, rng: np.random.Generator, octaves: int = 6) -> np.ndarray:
    """A value-noise texture in [0, 255]: random low-res grids upsampled and summed."""
    acc = np.zeros((h, w), np.float64)
    amp, norm = 1.0, 0.0
    for o in range(octaves):
        gs = 2 ** (o + 1)                                   # 2, 4, 8, ... grid cells
        grid = (rng.random((gs, gs)) * 255).astype(np.uint8)
        up = np.asarray(Image.fromarray(grid).resize((w, h), Image.BILINEAR), np.float64)
        acc += amp * up
        norm += amp
        amp *= 0.5
    return (acc / norm).clip(0, 255).astype(np.uint8)


def make_interim_covers(out_dir: str | Path, count: int, size: int = 256,
                        grayscale: bool = True, seed: int = 20261109,
                        prefix: str = "syn") -> list[dict]:
    """Write ``count`` procedural PNG covers of ``size`` x ``size`` into ``out_dir``.

    Deterministic for a given seed. Returns ``{"cover_id", "source", "path"}`` rows
    with ``source="interim-synthetic"``.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)
    covers = []
    for i in range(count):
        cover_id = f"{prefix}_{i:05d}"
        if grayscale:
            arr = _texture(size, size, rng)
            mode = "L"
        else:
            base = _texture(size, size, rng).astype(np.int16)
            chans = [(base + rng.integers(-24, 25, (size, size))).clip(0, 255).astype(np.uint8)
                     for _ in range(3)]
            arr = np.dstack(chans)
            mode = "RGB"
        dest = out / f"{cover_id}.png"
        Image.fromarray(arr, mode).save(dest, format="PNG")
        covers.append({"cover_id": cover_id, "source": "interim-synthetic", "path": str(dest)})
    return covers
