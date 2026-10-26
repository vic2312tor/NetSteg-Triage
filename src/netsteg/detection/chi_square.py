"""
NetSteg-Triage · Layer 2 · T-024 — Chi-square attack (Westfeld & Pfitzmann, 1999)

What it does
------------
LSB *replacement* steganography swaps pixel values inside "pairs of values"
(PoVs): 0<->1, 2<->3, ..., 254<->255. With enough random message bits, the two
values in each pair end up with nearly equal counts. Clean (cover) images
usually do NOT have equal counts. The chi-square test measures how close the
counts are to "equalised"; a high p-value means "looks like LSB embedding".

Because simple embedders write the message from the start of the image,
we also run the test on growing prefixes of the pixel stream (1%, 2%, ...)
to estimate how much of the image carries hidden data.

Scope / limits (worth stating in the report)
--------------------------------------------
* Detects LSB *replacement* well, especially sequential embedding at high payloads.
* Weak against LSB *matching* (+/-1) and against low or randomly-scattered payloads.
  That is expected and is why Layer 3 (SPAM / ML features) exists.

Usage
-----
    python chi_square.py image.png                # JSON result to stdout
    python chi_square.py image.png --out r.json   # write JSON to file
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, asdict, field
from pathlib import Path

import numpy as np
from PIL import Image
from scipy.stats import chi2 as chi2_dist

LAYER = "L2"
METHOD = "chi_square_westfeld_pfitzmann"
VERSION = "1.0.0"

MIN_EXPECTED = 5.0        # standard chi-square rule: skip pairs with tiny counts
DETECT_THRESHOLD = 0.95   # p-value above this on the leading block => "stego suspected"
STEPS = 100               # prefix steps (1% .. 100%)


# --------------------------------------------------------------------------- core
def chi_square_pvalue(values: np.ndarray, min_expected: float = MIN_EXPECTED) -> tuple[float, float, int]:
    """Westfeld-Pfitzmann chi-square on a 1-D array of 8-bit sample values.

    Returns (p_value, chi2_statistic, degrees_of_freedom).
    p close to 1 -> pair counts are equalised (consistent with LSB replacement).
    p close to 0 -> pair counts differ (consistent with a clean image).
    """
    hist = np.bincount(values.astype(np.uint8).ravel(), minlength=256).astype(np.float64)
    even, odd = hist[0::2], hist[1::2]
    expected = (even + odd) / 2.0
    keep = expected >= min_expected
    k = int(keep.sum())
    if k < 2:
        return float("nan"), float("nan"), 0
    stat = float((((even[keep] - expected[keep]) ** 2) / expected[keep]).sum())
    df = k - 1
    p = float(chi2_dist.sf(stat, df))   # = 1 - CDF(stat, df)
    return p, stat, df


def prefix_curve(stream: np.ndarray, steps: int = STEPS) -> list[float]:
    """p-value of the first 1/steps, 2/steps, ... of the pixel stream."""
    n = stream.size
    out = []
    for i in range(1, steps + 1):
        end = max(1, int(round(n * i / steps)))
        p, _, _ = chi_square_pvalue(stream[:end])
        out.append(p)
    return out


def estimate_embedded_fraction(curve: list[float], threshold: float = DETECT_THRESHOLD) -> float:
    """Fraction of the stream (from the start) that stays above the threshold.

    Rough estimate of sequential payload size. 0.0 = nothing detected.
    """
    frac = 0.0
    steps = len(curve)
    for i, p in enumerate(curve, start=1):
        if np.isnan(p) or p < threshold:
            break
        frac = i / steps
    return frac


# --------------------------------------------------------------------------- image
@dataclass
class ChannelResult:
    channel: str
    p_value_full: float
    chi2_full: float
    df: int
    p_value_leading_5pct: float
    estimated_embedded_fraction: float
    curve: list[float] = field(repr=False)


@dataclass
class ChiSquareResult:
    layer: str
    method: str
    version: str
    file: str
    sha256: str
    width: int
    height: int
    mode: str
    score: float                 # 0..1, higher = more suspicious
    verdict: str                 # "stego_suspected" | "no_evidence" | "inconclusive"
    estimated_embedded_fraction: float
    channels: list[ChannelResult]
    notes: list[str]


def _channels(img: Image.Image) -> tuple[list[str], np.ndarray, list[str]]:
    notes = []
    mode = img.mode
    if mode in ("1", "P", "I", "I;16", "F", "CMYK", "YCbCr", "LAB", "HSV"):
        notes.append(f"mode {mode} converted to RGB/L before analysis; results less reliable")
        img = img.convert("L" if mode in ("1", "I", "I;16", "F") else "RGB")
    elif mode == "LA":
        img = img.convert("L")
    elif mode == "RGBA":
        notes.append("alpha channel ignored")
        img = img.convert("RGB")
    arr = np.asarray(img)
    if arr.ndim == 2:
        return ["L"], arr[..., None], notes
    return ["R", "G", "B"], arr, notes


def analyze(path: str | Path, steps: int = STEPS) -> ChiSquareResult:
    path = Path(path)
    data = path.read_bytes()
    with Image.open(path) as im:
        im.load()
        mode, (w, h) = im.mode, im.size
        names, arr, notes = _channels(im)

    results: list[ChannelResult] = []
    for ci, name in enumerate(names):
        stream = arr[..., ci].ravel()          # row-major = order a simple embedder writes
        p_full, stat, df = chi_square_pvalue(stream)
        curve = prefix_curve(stream, steps)
        lead = curve[max(0, steps // 20 - 1)]   # first 5% of pixels
        results.append(ChannelResult(
            channel=name, p_value_full=p_full, chi2_full=stat, df=df,
            p_value_leading_5pct=lead,
            estimated_embedded_fraction=estimate_embedded_fraction(curve),
            curve=[round(float(x), 6) for x in curve],
        ))

    # Interleaved stream (R,G,B,R,G,B...) — how many tools embed into colour PNGs.
    if len(names) > 1:
        inter = arr.reshape(-1)
        curve = prefix_curve(inter, steps)
        p_full, stat, df = chi_square_pvalue(inter)
        results.append(ChannelResult(
            channel="RGB_interleaved", p_value_full=p_full, chi2_full=stat, df=df,
            p_value_leading_5pct=curve[max(0, steps // 20 - 1)],
            estimated_embedded_fraction=estimate_embedded_fraction(curve),
            curve=[round(float(x), 6) for x in curve],
        ))

    valid = [r for r in results if not np.isnan(r.p_value_leading_5pct)]
    if not valid:
        score, verdict, frac = 0.0, "inconclusive", 0.0
        notes.append("too few distinct pixel values for the test (e.g. flat or tiny image)")
    else:
        score = float(max(r.p_value_leading_5pct for r in valid))
        frac = float(max(r.estimated_embedded_fraction for r in valid))
        verdict = "stego_suspected" if score >= DETECT_THRESHOLD else "no_evidence"

    return ChiSquareResult(
        layer=LAYER, method=METHOD, version=VERSION, file=path.name,
        sha256=hashlib.sha256(data).hexdigest(), width=w, height=h, mode=mode,
        score=round(score, 6), verdict=verdict,
        estimated_embedded_fraction=round(frac, 4),
        channels=results, notes=notes,
    )


def to_json(result: ChiSquareResult, include_curves: bool = True) -> str:
    d = asdict(result)
    if not include_curves:
        for c in d["channels"]:
            c.pop("curve", None)
    return json.dumps(d, indent=2, allow_nan=False, default=str) if not _has_nan(d) else \
        json.dumps(_nan_to_none(d), indent=2)


def _has_nan(o) -> bool:
    if isinstance(o, float):
        return o != o
    if isinstance(o, dict):
        return any(_has_nan(v) for v in o.values())
    if isinstance(o, list):
        return any(_has_nan(v) for v in o)
    return False


def _nan_to_none(o):
    if isinstance(o, float) and o != o:
        return None
    if isinstance(o, dict):
        return {k: _nan_to_none(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_nan_to_none(v) for v in o]
    return o


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Layer 2 chi-square attack on a PNG")
    ap.add_argument("image")
    ap.add_argument("--out", help="write JSON here instead of stdout")
    ap.add_argument("--no-curves", action="store_true", help="omit per-step p-value curves")
    a = ap.parse_args(argv)
    out = to_json(analyze(a.image), include_curves=not a.no_curves)
    if a.out:
        Path(a.out).write_text(out)
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
