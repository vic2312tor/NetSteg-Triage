"""Held-out accuracy benchmark for NetSteg's fusion (reproduces docs/accuracy.md).

Builds labelled images from photos that neither Layer 3 nor the thresholds were
tuned on, runs every layer once, fits each layer's 1%-false-alarm threshold on a
separate set of clean photos, and compares fusion with and without rule 2b
(supporting layers need RS or SPA to agree).

    python lab/accuracy/benchmark.py                       # after `netsteg demo`
    python lab/accuracy/benchmark.py --test demo --calib calib --per-photo 30

Roles use the demo's photo split (src/netsteg/demo/photos.py) or explicit names:
    --test chelsea,rocket,coffee,astronaut --calib camera,moon,coins,hubble_deep_field
Needs scikit-image (pip install -e ".[demo]"). Takes a few minutes on a laptop.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

from netsteg.dataset.embed import embed
from netsteg.demo import photos as ph
from netsteg.scoring import operating_points as op
from netsteg.scoring.fusion import fuse
from netsteg.structural_variants import make_variant

PIXEL = [(m, b) for m in ("lsb_replacement", "lsb_matching", "multibit_lsb") for b in (0.1, 0.2, 0.4)]
STRUCT = ("post_iend", "private_chunk", "large_text_chunk")
_ML = None


def _photos(spec: str):
    if spec in ph.ROLES:
        return ph.photos(spec)
    return [(n, ph._bundled(n)) for n in spec.split(",")]


def build(spec: str, per: int, seed: int, out: Path) -> list[dict]:
    """Covers, 9 pixel-stego versions and 1 structural variant per crop."""
    out.mkdir(parents=True, exist_ok=True)
    rng, rows, k = np.random.default_rng(seed), [], 0
    for name, im in _photos(spec):
        for crop in ph.crops(im, per, rng):
            cover, k = ph.png_bytes(crop), k + 1
            items = [(cover, "cover", 0.0, 0)]
            items += [(embed(cover, m, b, seed=int(rng.integers(1 << 30))), m, b, 1) for m, b in PIXEL]
            v = STRUCT[k % 3]
            items.append((make_variant(cover, v, seed=k), v, 0.0, 1))
            for data, m, b, label in items:
                iid = f"{name}-{k:04d}-{m}-{b}"
                (out / f"{iid}.png").write_bytes(data)
                rows.append({"id": iid, "source": name, "method": m, "bpp": b, "label": label,
                             "sha256": hashlib.sha256(data).hexdigest()})
    return rows


def _init(model):
    global _ML
    from netsteg.detection.ml import Layer3Detector
    _ML = Layer3Detector(model) if model else None


def _detect(args):
    from netsteg.pipeline import detect_one
    path, iid = args
    return detect_one(path, iid, _ML)[0]


def score(rows, folder: Path, model, workers: int) -> list[dict]:
    with ProcessPoolExecutor(workers, initializer=_init, initargs=(model,)) as ex:
        res = ex.map(_detect, [(folder / f"{r['id']}.png", r["id"]) for r in rows], chunksize=8)
        return [d for ds in res for d in ds]


def evaluate(rows, triage) -> dict:
    t = {x["artifact_id"]: x for x in triage}
    flagged = lambda r: t[r["id"]]["tier"] != "low"                       # noqa: E731
    out = {"clean flagged": np.mean([flagged(r) for r in rows if r["label"] == 0]),
           "clean high": np.mean([t[r["id"]]["tier"] == "high" for r in rows if r["label"] == 0])}
    groups = defaultdict(list)
    for r in rows:
        if r["label"]:
            groups[r["method"] if r["method"] in STRUCT else f"{r['method']} {r['bpp']:g}"].append(flagged(r))
    out.update({k: float(np.mean(v)) for k, v in sorted(groups.items())})
    from sklearn.metrics import roc_auc_score
    pix = [r for r in rows if r["label"] == 0 or r["method"] not in STRUCT]
    out["AUC (pixel)"] = roc_auc_score([r["label"] for r in pix], [t[r["id"]]["suspicion"] for r in pix])
    clean = np.sort([t[r["id"]]["suspicion"] for r in rows if r["label"] == 0])
    cut = clean[int(np.ceil(0.99 * len(clean))) - 1]
    out["detected at 1% false alarms"] = np.mean([t[r["id"]]["suspicion"] > cut for r in pix if r["label"]])
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--test", default="demo", help="role name or comma-separated photo names to test on")
    ap.add_argument("--calib", default="calib", help="role or photos whose clean crops set the thresholds")
    ap.add_argument("--per-photo", type=int, default=30)
    ap.add_argument("--model", default="demo_run/model/layer3.joblib", help="Layer 3 model ('' to skip ML)")
    ap.add_argument("--work", default="demo_run/accuracy")
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--workers", type=int, default=2)
    a = ap.parse_args(argv)
    model = a.model if a.model and Path(a.model).exists() else None
    if a.model and not model:
        print(f"note: {a.model} not found, Layer 3 skipped (run `netsteg demo` first)")
    work = Path(a.work)
    sets = {}
    for role, spec, seed in (("calib", a.calib, 11), ("test", a.test, 7)):
        rows = build(spec, a.per_photo, seed, work / role)
        dets = score(rows, work / role, model, a.workers)
        sets[role] = (rows, dets)
        print(f"{role}: {len(rows)} images from {spec}", file=sys.stderr)
    crows, cdets = sets["calib"]
    clean_ids = {r["id"] for r in crows if r["label"] == 0}
    by = defaultdict(list)
    for d in cdets:
        if d["artifact_id"] in clean_ids:
            by[d["layer"]].append(d["score"])
    model_op = op.fit(by, a.fpr)
    trows, tdets = sets["test"]
    res = {"before (no rule 2b)": evaluate(trows, fuse(tdets, operating_points=model_op, supporting_layers=())),
           "after (rule 2b)": evaluate(trows, fuse(tdets, operating_points=model_op))}
    names = list(res)
    print(f"{'':30s}" + "".join(f"{n:>22s}" for n in names))
    for k in res[names[0]]:
        cells = "".join(f"{res[n][k]:22.3f}" if k == "AUC (pixel)" else f"{res[n][k] * 100:21.1f}%" for n in names)
        print(f"{k:30s}{cells}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
