"""Layer 2: chi-square, RS analysis and Sample Pair Analysis (owner: Owen Chokoza).

NetSteg-Triage · Workstream 3 · T-024 (chi-square) + T-025 (RS / SPA)

Layer 1 (structural.py) checks the PNG *file structure*. This layer checks the
*pixel values* for signs of LSB-replacement steganography, using three published
methods, and combines them into one Layer 2 score.

* Chi-square attack — Westfeld & Pfitzmann (1999)                       [T-024]
  LSB replacement makes each pair of values (100/101, 102/103, ...) appear about
  equally often. The test is run on the first 1%, 2%, ... of the pixels, so it is
  strongest when data is written from the start of the image.

* RS analysis — Fridrich, Goljan & Du (2001)                            [T-025]
  Groups of 4 neighbouring pixels: flipping LSBs changes how "noisy" they are in a
  symmetric way in clean photos; embedding breaks the symmetry. Gives a payload
  estimate (share of pixels carrying data).

* Sample Pair Analysis (SPA) — Dumitrescu, Wu & Wang (2003)             [T-025]
  Counts patterns in neighbouring pixel pairs whose balance embedding shifts, and
  solves a quadratic for the payload. Stable even at 100% payload.

RS and SPA catch data scattered randomly across the image, which chi-square misses;
chi-square catches small payloads written from the start, which RS/SPA can miss.
The Layer 2 score is the stronger of the two signals.

Limits: all three target LSB *replacement*. LSB *matching* (+/-1) is not detected;
that is Layer 3's job (ml.py, SPAM features, T-016).

Output follows docs/interfaces.md section 3 (Detection result): one record each for
layer "chi_square", "rs" and "spa". Use detection_results(path) from code.

Usage
-----
    python -m netsteg.detection.classical A-000137.png               # contract JSON to stdout
    python -m netsteg.detection.classical A-000137.png --out r.json  # contract JSON to file
    python -m netsteg.detection.classical A-000137.png --full        # detailed per-channel report
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from dataclasses import dataclass, asdict, field
from pathlib import Path

import numpy as np
from PIL import Image
from scipy.stats import chi2 as chi2_dist

LAYER = "L2"
VERSION = "1.2.0"

# chi-square (T-024)
CHI_METHOD = "chi_square_westfeld_pfitzmann"
MIN_EXPECTED = 5.0        # standard chi-square rule: skip pairs with tiny counts
CHI_THRESHOLD = 0.95      # p-value at/above this on the first 5% of pixels => suspected
STEPS = 100               # prefix steps (1% .. 100%)
CHI_CROSSCHECK_FROM = 0.25   # chi-square claims >= this share of image => check against RS/SPA
CHI_CROSSCHECK_RATIO = 0.3   # overrule if RS/SPA payload < this x chi-square's claimed share

# RS / SPA (T-025)
RS_SPA_METHOD = "rs_spa_fridrich_dumitrescu"
RS_SPA_THRESHOLD = 0.08   # estimated payload at/above this => suspected
RS_MASK = np.array([0, 1, 1, 0])  # standard RS mask on groups of 4 pixels
MIN_GROUPS = 256          # fewer than this and the estimate is unreliable
RS_UNSTABLE_ABOVE = 0.75  # if SPA estimates more than this, trust SPA over RS


# ============================================================ chi-square (T-024)
def chi_square_pvalue(values: np.ndarray, min_expected: float = MIN_EXPECTED) -> tuple[float, float, int]:
    """Westfeld-Pfitzmann chi-square on 8-bit sample values.

    Returns (p_value, chi2_statistic, degrees_of_freedom).
    p near 1 -> pair counts equalised (consistent with LSB replacement).
    p near 0 -> pair counts differ (consistent with a clean image).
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
    return float(chi2_dist.sf(stat, df)), stat, df


def prefix_curve(stream: np.ndarray, steps: int = STEPS) -> list[float]:
    """p-value of the first 1/steps, 2/steps, ... of the pixel stream."""
    n = stream.size
    return [chi_square_pvalue(stream[:max(1, int(round(n * i / steps)))])[0]
            for i in range(1, steps + 1)]


def estimate_embedded_fraction(curve: list[float], threshold: float = CHI_THRESHOLD) -> float:
    """Share of the stream (from the start) that stays above the threshold."""
    frac = 0.0
    for i, p in enumerate(curve, start=1):
        if np.isnan(p) or p < threshold:
            break
        frac = i / len(curve)
    return frac


# ============================================================ RS analysis (T-025)
def _flip_pos(x: np.ndarray) -> np.ndarray:
    """F1: 0<->1, 2<->3, ... 254<->255 (plain LSB flip)."""
    return x ^ 1


def _flip_neg(x: np.ndarray) -> np.ndarray:
    """F-1: -1<->0, 1<->2, 3<->4 ... (shifted flip)."""
    return ((x + 1) ^ 1) - 1


def _noise(groups: np.ndarray) -> np.ndarray:
    """Discrimination function: total absolute change along each group."""
    return np.abs(np.diff(groups, axis=1)).sum(axis=1)


def _rs_counts(groups: np.ndarray) -> tuple[float, float, float, float]:
    """Return (R_M, S_M, R_-M, S_-M) as fractions of all groups."""
    base = _noise(groups)
    m = RS_MASK.astype(bool)

    pos = groups.copy()
    pos[:, m] = _flip_pos(pos[:, m])
    neg = groups.copy()
    neg[:, m] = _flip_neg(neg[:, m])

    fp, fn = _noise(pos), _noise(neg)
    n = float(len(groups))
    return ((fp > base).sum() / n, (fp < base).sum() / n,
            (fn > base).sum() / n, (fn < base).sum() / n)


def rs_estimate(channel: np.ndarray) -> float:
    """RS payload estimate for one 2-D 8-bit channel. NaN if not computable."""
    h, w = channel.shape
    w4 = (w // 4) * 4
    if w4 == 0:
        return float("nan")
    groups = channel[:, :w4].astype(np.int32).reshape(-1, 4)
    if len(groups) < MIN_GROUPS:
        return float("nan")

    rm0, sm0, rn0, sn0 = _rs_counts(groups)          # image as given
    rm1, sm1, rn1, sn1 = _rs_counts(groups ^ 1)      # all LSBs flipped

    d0, d1 = rm0 - sm0, rm1 - sm1
    dn0, dn1 = rn0 - sn0, rn1 - sn1

    a = 2.0 * (d1 + d0)
    b = dn0 - dn1 - d1 - 3.0 * d0
    c = d0 - dn0

    if abs(a) < 1e-12:
        if abs(b) < 1e-12:
            return float("nan")
        x = -c / b
    else:
        disc = b * b - 4 * a * c
        if disc < 0:
            # Happens near 100% payload: use the parabola's vertex (closest real point).
            x = -b / (2 * a)
        else:
            r = math.sqrt(disc)
            x = min([(-b + r) / (2 * a), (-b - r) / (2 * a)], key=abs)
    if abs(x - 0.5) < 1e-12:
        return float("nan")
    return float(x / (x - 0.5))


# ============================================================ SPA
def _spa_from_pairs(u: np.ndarray, v: np.ndarray) -> float:
    """Dumitrescu-Wu-Wang sample pair analysis on paired sample arrays."""
    u = u.astype(np.int32)
    v = v.astype(np.int32)
    P = float(u.size)
    if P == 0:
        return float("nan")
    v_even = (v % 2) == 0
    x = float((( v_even & (u < v)) | (~v_even & (u > v))).sum())
    y = float((( v_even & (u > v)) | (~v_even & (u < v))).sum())
    k = float(((u // 2) == (v // 2)).sum())
    if k == 0:
        return float("nan")

    a = 2.0 * k
    b = 2.0 * (2.0 * x - P)
    c = y - x
    disc = b * b - 4 * a * c
    if disc < 0:
        beta = -b / (2 * a)          # near 100% payload: use the vertex
    else:
        r = math.sqrt(disc)
        beta = min((-b + r) / (2 * a), (-b - r) / (2 * a))
    # The SPA root is the share of samples whose LSB actually *changed*. With
    # random message bits only half of the used samples change, so payload = 2*beta.
    return float(2.0 * beta)


def spa_estimate(channel: np.ndarray) -> float:
    """SPA payload estimate using horizontal + vertical neighbour pairs."""
    ch = channel
    if ch.size < 2 * MIN_GROUPS:
        return float("nan")
    u = np.concatenate([ch[:, :-1].ravel(), ch[:-1, :].ravel()])
    v = np.concatenate([ch[:, 1:].ravel(), ch[1:, :].ravel()])
    return _spa_from_pairs(u, v)


# ============================================================ results
@dataclass
class ChiChannel:
    channel: str
    p_value_full: float | None
    chi2_full: float | None
    df: int
    p_value_leading_5pct: float | None
    estimated_embedded_fraction: float
    curve: list = field(default_factory=list, repr=False)


@dataclass
class ChiSquareResult:
    method: str
    score: float
    verdict: str
    threshold: float
    estimated_embedded_fraction: float
    channels: list


@dataclass
class RsSpaChannel:
    channel: str
    rs_payload: float | None
    spa_payload: float | None
    combined_payload: float | None


@dataclass
class RsSpaResult:
    method: str
    score: float
    verdict: str
    threshold: float
    estimated_payload: float
    methods_agree: bool | None
    channels: list


@dataclass
class Layer2Result:
    layer: str
    version: str
    file: str
    sha256: str
    width: int
    height: int
    mode: str
    score: float                 # 0..1, higher = more suspicious
    verdict: str                 # "stego_suspected" | "no_evidence" | "inconclusive"
    flagged_by: list             # which methods flagged it
    chi_square: ChiSquareResult
    rs_spa: RsSpaResult
    notes: list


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


def _clean(x: float) -> float | None:
    return None if (x is None or x != x) else round(float(x), 6)



# ============================================================ per-method runners
def run_chi_square(names: list, arr: np.ndarray, notes: list, steps: int = STEPS) -> ChiSquareResult:
    lead_i = max(0, steps // 20 - 1)      # first 5% of pixels
    streams = [(n, arr[..., i].ravel()) for i, n in enumerate(names)]
    if len(names) > 1:
        streams.append(("RGB_interleaved", arr.reshape(-1)))   # how many tools embed in colour PNGs
    chans = []
    for name, stream in streams:
        p, stat, df = chi_square_pvalue(stream)
        curve = prefix_curve(stream, steps)
        chans.append(ChiChannel(name, _clean(p), _clean(stat), df, _clean(curve[lead_i]),
                                estimate_embedded_fraction(curve),
                                [_clean(x) for x in curve]))
    valid = [c for c in chans if c.p_value_leading_5pct is not None]
    if not valid:
        notes.append("chi-square: too few distinct pixel values (flat or tiny image)")
        return ChiSquareResult(CHI_METHOD, 0.0, "inconclusive", CHI_THRESHOLD, 0.0, chans)
    score = max(c.p_value_leading_5pct for c in valid)
    frac = max(c.estimated_embedded_fraction for c in valid)
    verdict = "stego_suspected" if score >= CHI_THRESHOLD else "no_evidence"
    return ChiSquareResult(CHI_METHOD, round(score, 6), verdict, CHI_THRESHOLD, round(frac, 4), chans)


def run_rs_spa(names: list, arr: np.ndarray, notes: list) -> RsSpaResult:
    chans = []
    for ci, name in enumerate(names):
        ch = arr[..., ci]
        rs, spa = rs_estimate(ch), spa_estimate(ch)
        if rs == rs and not (-1.0 <= rs <= 2.0):
            rs = float("nan")                 # RS blew up (degenerate equation)
        if spa == spa and spa >= RS_UNSTABLE_ABOVE:
            comb = spa                        # RS is unstable near 100% payload
            if not any("near-full" in n for n in notes):
                notes.append("rs_spa: near-full payload, SPA used alone (RS unstable at this level)")
        else:
            vals = [v for v in (rs, spa) if v == v]
            comb = float(np.mean(vals)) if vals else float("nan")
        chans.append(RsSpaChannel(name, _clean(rs), _clean(spa), _clean(comb)))

    valid = [c for c in chans if c.combined_payload is not None]
    if not valid:
        notes.append("rs_spa: image too small or too flat")
        return RsSpaResult(RS_SPA_METHOD, 0.0, "inconclusive", RS_SPA_THRESHOLD, 0.0, None, chans)
    est = float(np.clip(np.mean([c.combined_payload for c in valid]), 0, 1))
    top = max(valid, key=lambda c: c.combined_payload)
    score = float(np.clip(top.combined_payload, 0, 1))
    verdict = "stego_suspected" if score >= RS_SPA_THRESHOLD else "no_evidence"
    agree = None
    if top.rs_payload is not None and top.spa_payload is not None:
        agree = (top.rs_payload >= RS_SPA_THRESHOLD) == (top.spa_payload >= RS_SPA_THRESHOLD)
        if not agree:
            notes.append("rs_spa: RS and SPA disagree on the strongest channel; weak evidence")
    return RsSpaResult(RS_SPA_METHOD, round(score, 6), verdict, RS_SPA_THRESHOLD,
                       round(est, 4), agree, chans)


# ============================================================ Layer 2 entry point
def analyze(path: str | Path) -> Layer2Result:
    """Run chi-square + RS + SPA on one PNG and return the combined Layer 2 result."""
    path = Path(path)
    data = path.read_bytes()
    with Image.open(path) as im:
        im.load()
        mode, (w, h) = im.mode, im.size
        names, arr, notes = _channels(im)

    chi = run_chi_square(names, arr, notes)
    rss = run_rs_spa(names, arr, notes)

    # Cross-check: if chi-square claims a LARGE share of the image carries data, real
    # LSB replacement would also show up in RS/SPA. If RS/SPA see far less, the chi-square
    # alarm is most likely a naturally smooth histogram (grainy photo), not stego.
    chi_ok = chi.verdict == "stego_suspected"
    if chi_ok and chi.estimated_embedded_fraction >= CHI_CROSSCHECK_FROM \
            and rss.verdict != "inconclusive" \
            and rss.estimated_payload < CHI_CROSSCHECK_RATIO * chi.estimated_embedded_fraction:
        chi_ok = False
        notes.append(
            f"chi-square alarm overruled: it implies ~{chi.estimated_embedded_fraction:.0%} of the "
            f"image carries data but RS/SPA estimate only {rss.estimated_payload:.1%} "
            "(typical of grainy images with smooth histograms)")

    flagged = ([CHI_METHOD] if chi_ok else []) + \
        ([RS_SPA_METHOD] if rss.verdict == "stego_suspected" else [])
    if flagged:
        verdict = "stego_suspected"
    elif chi.verdict == "inconclusive" and rss.verdict == "inconclusive":
        verdict = "inconclusive"
    else:
        verdict = "no_evidence"
    # Put both on a 0..1 "how suspicious" scale relative to their own thresholds,
    # so a method that crosses its threshold scores >= 0.5. Take the stronger.
    chi_score = chi.score if chi_ok or chi.verdict != "stego_suspected" else 0.5 * CHI_THRESHOLD
    chi_s = 0.5 * chi_score / CHI_THRESHOLD if chi_score < CHI_THRESHOLD else \
        0.5 + 0.5 * (chi_score - CHI_THRESHOLD) / (1 - CHI_THRESHOLD)
    rs_s = 0.5 * rss.score / RS_SPA_THRESHOLD if rss.score < RS_SPA_THRESHOLD else \
        0.5 + 0.5 * min(1.0, (rss.score - RS_SPA_THRESHOLD) / (0.5 - RS_SPA_THRESHOLD))
    score = round(float(np.clip(max(chi_s, rs_s), 0, 1)), 6)

    return Layer2Result(
        layer=LAYER, version=VERSION, file=path.name,
        sha256=hashlib.sha256(data).hexdigest(), width=w, height=h, mode=mode,
        score=score, verdict=verdict, flagged_by=flagged,
        chi_square=chi, rs_spa=rss, notes=notes,
    )


# ============================================================ team contract (docs/interfaces.md §3)
def _threshold_scale(value: float, threshold: float, full_at: float) -> float:
    """Map a raw statistic onto 0..1 so that crossing its threshold gives 0.5."""
    if value < threshold:
        return 0.5 * max(value, 0.0) / threshold
    return 0.5 + 0.5 * min(1.0, (value - threshold) / (full_at - threshold))


def detection_results(path: str | Path, artifact_id: str | None = None) -> list[dict]:
    """Layer 2 output in the team's Detection-result format (docs/interfaces.md, section 3).

    Returns three records, one per layer: "chi_square", "rs", "spa".
    Each has: artifact_id, layer, score (0..1), payload_estimate, flags, explanation.
    Score scale: 0.5 = exactly at that method's detection threshold, 1.0 = very strong.
    payload_estimate = estimated share of 8-bit samples carrying a hidden bit
    (equals payload_bpp for grayscale; bits per channel sample for colour).
    artifact_id defaults to the file name without extension (A-000137.png -> A-000137).
    """
    path = Path(path)
    aid = artifact_id or path.stem
    r = analyze(path)
    chi, rss = r.chi_square, r.rs_spa
    overruled = any("chi-square alarm overruled" in n for n in r.notes)

    # ---- chi-square
    chi_flags = []
    if chi.verdict == "inconclusive":
        chi_flags.append("inconclusive")
        chi_score, chi_expl = 0.0, "Too few distinct pixel values for the chi-square test."
    else:
        chi_score = _threshold_scale(chi.score, CHI_THRESHOLD, 1.0)
        if chi.verdict == "stego_suspected":
            chi_flags.append("lsb_pairs_equalised")
            chi_expl = (f"Pixel value pairs equalised (p={chi.score:.3f} on first 5% of pixels); "
                        f"~{chi.estimated_embedded_fraction:.0%} of image from the start affected.")
            if overruled:
                chi_flags.append("overruled_by_rs_spa")
                chi_score = min(chi_score, 0.25)
                chi_expl += (f" Overruled: RS/SPA estimate only {rss.estimated_payload:.1%}, "
                             "typical of a naturally smooth histogram, not embedding.")
        else:
            chi_expl = f"No pair equalisation (p={chi.score:.3f} on first 5% of pixels)."

    # ---- RS and SPA (one record each)
    def method_record(layer: str, key: str, name: str) -> dict:
        vals = [getattr(c, key) for c in rss.channels if getattr(c, key) is not None]
        if not vals:
            return dict(artifact_id=aid, layer=layer, score=0.0, payload_estimate=None,
                        flags=["inconclusive"], explanation=f"Image too small or flat for {name}.")
        top = float(np.clip(max(vals), 0, 1))
        mean = float(np.clip(np.mean(vals), 0, 1))
        if layer == "rs" and any("near-full" in n for n in r.notes):
            return dict(artifact_id=aid, layer=layer, score=0.0, payload_estimate=None,
                        flags=["unstable_near_full_payload"],
                        explanation="RS unreliable at near-100% payload; see SPA record.")
        flags = ["lsb_payload_detected"] if top >= RS_SPA_THRESHOLD else []
        expl = (f"{name} estimates {mean:.1%} of samples carry hidden bits "
                f"(strongest channel {top:.1%}; threshold {RS_SPA_THRESHOLD:.0%}).")
        return dict(artifact_id=aid, layer=layer,
                    score=round(_threshold_scale(top, RS_SPA_THRESHOLD, 0.5), 4),
                    payload_estimate=round(mean, 4), flags=flags, explanation=expl)

    return [
        dict(artifact_id=aid, layer="chi_square", score=round(chi_score, 4),
             payload_estimate=(round(chi.estimated_embedded_fraction, 4)
                               if chi.verdict == "stego_suspected" and not overruled else None),
             flags=chi_flags, explanation=chi_expl),
        method_record("rs", "rs_payload", "RS analysis"),
        method_record("spa", "spa_payload", "Sample Pair Analysis"),
    ]


def to_json(result: Layer2Result, include_curves: bool = False) -> str:
    d = asdict(result)
    if not include_curves:
        for c in d["chi_square"]["channels"]:
            c.pop("curve", None)
    return json.dumps(d, indent=2)


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description="NetSteg-Triage Layer 2: chi-square + RS + SPA on a PNG")
    ap.add_argument("image")
    ap.add_argument("--artifact-id", help="artifact_id to report (default: file name without extension)")
    ap.add_argument("--out", help="write JSON here instead of stdout")
    ap.add_argument("--full", action="store_true",
                    help="detailed per-channel report instead of the team contract records")
    ap.add_argument("--curves", action="store_true", help="with --full: include chi-square p-value curves")
    a = ap.parse_args(argv)
    if a.full:
        out = to_json(analyze(a.image), include_curves=a.curves)
    else:
        out = json.dumps(detection_results(a.image, a.artifact_id), indent=2)
    if a.out:
        Path(a.out).write_text(out)
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
