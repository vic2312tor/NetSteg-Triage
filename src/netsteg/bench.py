"""Speed benchmark: where the time goes, per image and per capture (``netsteg bench``).

Two kinds of numbers:

* **Per stage, per image** (median and p95 milliseconds): structural, alpha, decode,
  chi-square, RS, SPA, ML features, ML predict, and tiles (images over a million
  pixels, where the pixel layers run on 512x512 tiles instead of the whole image).
  Each stage is timed on its own, calling the same functions the pipeline calls.
* **Whole run** (seconds, MB/s, images/s): ``run_triage`` end to end on a capture
  (extraction included, timed separately as well), or every file of a folder through
  ``detect_one`` (what a portal folder scan does per file).

Inputs: the demo capture, a folder (default ``demo-sweep``), a capture of many
repeated images (20 distinct icons, each sent 50 times over HTTP, built here) and,
optionally, a folder of large images for the tiles stage. Results go to
``results/bench-<version>.json``.

Timings depend on the machine; the file records the CPU count, platform and Python.
"""
from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

import numpy as np
from PIL import Image

from netsteg import __version__

STAGES = ("extraction", "structural", "alpha", "decode", "chi_square", "rs", "spa",
          "ml_features", "ml_predict", "tiles")


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000.0


def stage_times(path: str | Path, model=None) -> dict[str, float]:
    """Milliseconds per pipeline stage for one image (stages that do not apply are left out)."""
    from netsteg.detection import alpha, classical, ml as ml_mod, structural
    from netsteg.detection.pixels import FREE_PIXELS, MAX_PIXELS, png_pixels
    from netsteg.detection.tiles import tiled_detections

    path = str(path)
    out: dict[str, float] = {}
    t = time.perf_counter()
    structural.validate_png(path, "bench")
    out["structural"] = _ms(t)
    t = time.perf_counter()
    alpha.check(path)                         # alpha-channel LSB note (1.0.1); cheap when there is no alpha
    out["alpha"] = _ms(t)
    with open(path, "rb") as f:
        pixels = png_pixels(f.read(26)) or 0
    if pixels > MAX_PIXELS:
        return out
    if pixels > FREE_PIXELS:
        t = time.perf_counter()
        tiled_detections(path, "bench", ("classical", "ml"), model)
        out["tiles"] = _ms(t)
        return out
    t = time.perf_counter()
    with Image.open(path) as im:
        im.load()
        names, arr, notes = classical._channels(im)
    out["decode"] = _ms(t)
    t = time.perf_counter()
    classical.run_chi_square(names, arr, notes)
    out["chi_square"] = _ms(t)
    t = time.perf_counter()
    for i in range(len(names)):
        classical.rs_estimate(arr[..., i])
    out["rs"] = _ms(t)
    t = time.perf_counter()
    for i in range(len(names)):
        classical.spa_estimate(arr[..., i])
    out["spa"] = _ms(t)
    if model is not None:
        t = time.perf_counter()
        x = ml_mod.extract_features(path).reshape(1, -1)
        out["ml_features"] = _ms(t)
        t = time.perf_counter()
        model.model.predict_proba(x)
        out["ml_predict"] = _ms(t)
    return out


def summarise(samples: dict[str, list[float]]) -> dict:
    """Median, p95 and total milliseconds per stage, and each stage's share of the total."""
    total = sum(sum(v) for v in samples.values()) or 1.0
    out = {}
    for s in STAGES:
        v = samples.get(s) or []
        if v:
            out[s] = {"n": len(v), "median_ms": round(statistics.median(v), 3),
                      "p95_ms": round(float(np.percentile(v, 95)), 3),
                      "total_ms": round(sum(v), 1), "share": round(sum(v) / total, 4)}
    return out


def _stages_for(paths, model) -> dict:
    samples: dict[str, list[float]] = {}
    for p in paths:
        for k, v in stage_times(p, model).items():
            samples.setdefault(k, []).append(v)
    return samples


def repeated_capture(out: Path, icons: int = 20, copies: int = 50, size: int = 128, seed: int = 7) -> Path:
    """A capture of ``icons`` distinct ``size`` x ``size`` images, each downloaded ``copies`` times over HTTP."""
    from netsteg.demo import photos as ph
    from netsteg.demo.capture import Capture, http_get

    rng = np.random.default_rng(seed)
    names = [n for role in ph.ROLES for n in ph.BUNDLED[role]]
    pngs = []
    for i in range(icons):
        im = ph._bundled(names[i % len(names)])
        pngs.append(ph.png_bytes(ph.crops(im, 1, rng, size=size)[0]))
    cap = Capture()
    for c in range(copies):
        for i, body in enumerate(pngs):
            http_get(cap, "10.20.0.114", "203.0.113.10", "cdn.news.example", f"/icons/{i:02d}.png?c={c}", body)
    return cap.write(out)


def _run_capture(pcap: Path, model_path, thresholds, repeats: int) -> dict:
    from netsteg.extraction.artifacts import extract_pngs
    from netsteg.pipeline import run_triage

    mb = pcap.stat().st_size / 1e6
    ext, whole, summary = [], [], None
    for _ in range(repeats):
        with tempfile.TemporaryDirectory(prefix="netsteg-bench-") as tmp:
            t = time.perf_counter()
            arts = extract_pngs(pcap, Path(tmp) / "x")
            ext.append(time.perf_counter() - t)
            t = time.perf_counter()
            summary = run_triage(pcap, Path(tmp) / "run", model=model_path, thresholds=thresholds)
            whole.append(time.perf_counter() - t)
    n = summary["artifacts"]
    secs = statistics.median(whole)
    return {"pcap_mb": round(mb, 3), "images": n, "distinct_sha256": len({a["sha256"] for a in arts}),
            "repeats": repeats, "extraction_s": round(statistics.median(ext), 3),
            "extraction_ms_per_image": round(1000 * statistics.median(ext) / max(n, 1), 3),
            "run_triage_s": round(secs, 3), "mb_per_s": round(mb / secs, 3),
            "images_per_s": round(n / secs, 2), "by_tier": summary["by_tier"],
            "analysed": summary.get("analysed", n)}


def _run_folder(paths: list[Path], model) -> dict:
    from netsteg.pipeline import detect_one

    mb = sum(p.stat().st_size for p in paths) / 1e6
    t = time.perf_counter()
    for p in paths:
        detect_one(p, p.stem, model)
    secs = time.perf_counter() - t
    return {"files_mb": round(mb, 3), "images": len(paths), "detect_s": round(secs, 3),
            "mb_per_s": round(mb / secs, 3) if secs else None,
            "images_per_s": round(len(paths) / secs, 2) if secs else None}


def run(work: str | Path = "demo_run", folder: str | Path | None = "demo-sweep",
        large: str | Path | None = None, large_limit: int = 10, out: str | Path | None = None,
        repeats: int = 1, repeated: tuple[int, int] = (20, 50), log=print) -> dict:
    """Benchmark the demo capture, ``folder``, a repeated-image capture and (optionally) ``large``."""
    from netsteg.pipeline import _load_ml

    work = Path(work)
    pcap = work / "capture" / "demo_traffic.pcap"
    model_path, thr = work / "model" / "layer3.joblib", work / "model" / "thresholds.json"
    if not pcap.exists():
        raise SystemExit(f"no demo capture at {pcap}: run `netsteg demo` first")
    model, note = _load_ml(model_path)
    if note:
        log(note)
    thresholds = thr if thr.exists() else None
    result = {"version": __version__, "machine": {"platform": platform.platform(), "python": sys.version.split()[0],
                                                  "cpus": os.cpu_count()},
              "model": model is not None, "sets": {}}
    with tempfile.TemporaryDirectory(prefix="netsteg-bench-") as tmp:
        # Per-stage timings use the carved images, so the capture sets time what triage sees.
        from netsteg.extraction.artifacts import extract_pngs

        rep = repeated_capture(Path(tmp) / "repeated.pcap", *repeated)
        for name, cap in (("demo_capture", pcap), (f"repeated_{repeated[0]}x{repeated[1]}", rep)):
            log(f"{name}: whole run ({repeats}x)…")
            entry = {"run": _run_capture(cap, model_path if model else None, thresholds, repeats)}
            arts = extract_pngs(cap, Path(tmp) / f"{name}-stages")
            entry["stages"] = summarise(_stages_for([a["path"] for a in arts], model))
            entry["stages"]["extraction"] = {"per_capture_ms": round(1000 * entry["run"]["extraction_s"], 1),
                                             "per_image_ms": entry["run"]["extraction_ms_per_image"]}
            result["sets"][name] = entry
        for name, d, limit in (("demo_sweep", folder, None), ("large_images", large, large_limit)):
            if not d or not Path(d).is_dir():
                continue
            paths = sorted(p for p in Path(d).iterdir() if p.suffix.lower() == ".png")[:limit]
            log(f"{name}: {len(paths)} file(s)…")
            result["sets"][name] = {"run": _run_folder(paths, model), "stages": summarise(_stages_for(paths, model))}
    out = Path(out or f"results/bench-{__version__}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    result["path"] = str(out)
    return result


def table(result: dict) -> str:
    """A plain-text summary of a benchmark result, for the terminal."""
    lines = []
    for name, s in result["sets"].items():
        r = s["run"]
        secs = r.get("run_triage_s", r.get("detect_s"))
        lines.append(f"{name}: {r['images']} image(s), {secs:.2f} s, {r['images_per_s']} images/s, {r['mb_per_s']} MB/s")
        for st, v in s["stages"].items():
            if "median_ms" in v:
                lines.append(f"  {st:12s} median {v['median_ms']:9.2f} ms   p95 {v['p95_ms']:9.2f} ms   "
                             f"{v['share']:6.1%} of image time")
            else:
                lines.append(f"  {st:12s} {v['per_capture_ms']:.1f} ms per capture ({v['per_image_ms']:.2f} ms per image)")
    return "\n".join(lines)
