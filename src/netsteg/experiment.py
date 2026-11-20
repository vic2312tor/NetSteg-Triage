"""Evaluate NetSteg on a real cover database (BOSSbase 1.01, RAISE, or any folder of photos).

    netsteg experiment --covers ~/Downloads/BOSSbase_1.01 --name bossbase
    netsteg experiment --covers ~/data/BOSSbase_1.01 --test-covers ~/data/RAISE --name boss-to-raise   # RQ4

One command, deterministic (fixed seed, covers taken in sorted order):

1. **Covers.** ``count`` images are converted to PNG (centre crop to ``size``; grayscale
   for BOSSbase) and split by cover into *train* (Layer 3), *calib* (thresholds) and
   *test* (never seen by either). With ``--test-covers`` the test covers come from a
   different source: the cover-source-mismatch experiment (RQ4).
2. **Layer 3** is trained on train covers and their stego versions.
3. **Thresholds**: every layer's 1%-false-alarm fire point is fitted on clean calib covers.
4. **Test set**: each test cover, 9 pixel-stego versions (LSB replacement, LSB matching,
   two-bit LSB at 0.1/0.2/0.4 bpp) and one structural variant. Every layer runs on all.
5. **Metrics**, answering the research questions:
   RQ2 detection and AUC per technique and rate; RQ3 each single layer vs fusion at a 1%
   false-alarm rate, with and without rule 2b, with 95% bootstrap intervals (resampling
   covers); RQ5 share of hidden-data images in the top 10% of a ranked list at 1:100 and
   1:1,000 prevalence.

Writes ``<out>/summary.json``, ``summary.md`` and ``roc.png``. Results stay out of git
(``results/`` is ignored); the Evaluation page of ``netsteg scan`` reads them.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

PIXEL = [(m, b) for m in ("lsb_replacement", "lsb_matching", "multibit_lsb") for b in (0.1, 0.2, 0.4)]
STRUCT = ("post_iend", "private_chunk", "large_text_chunk")
METHOD_LABEL = {"lsb_replacement": "LSB replacement", "lsb_matching": "LSB matching (±1)", "multibit_lsb": "Two-bit LSB",
                "post_iend": "Data after IEND", "private_chunk": "Private chunk", "large_text_chunk": "Large text chunk"}
LAYERS = ("structural", "chi_square", "rs", "spa", "ml")

_ML = None
_log_skip = logging.getLogger(__name__)


def _log(msg: str) -> None:
    print(msg, flush=True)


# ---------------------------------------------------------------- parallel detection
def _init(model):
    global _ML
    from netsteg.detection.ml import Layer3Detector
    _ML = Layer3Detector(model) if model else None


def _detect(args):
    from netsteg.pipeline import detect_one
    path, iid = args
    return detect_one(path, iid, _ML)[0]


def detect_all(items: list[tuple[Path, str]], model: str | None, workers: int, log=_log, label="") -> list[dict]:
    out, t0, n = [], time.time(), len(items)
    # forkserver (spawn on macOS/Windows): forking a process that already runs threads can deadlock.
    import multiprocessing as mp
    ctx = mp.get_context("forkserver" if "forkserver" in mp.get_all_start_methods() else "spawn")
    with ProcessPoolExecutor(workers, mp_context=ctx, initializer=_init, initargs=(model,)) as ex:
        for i, ds in enumerate(ex.map(_detect, items, chunksize=8), 1):
            out.extend(ds)
            if i % max(25, n // 10) == 0 or i == n:
                rate = i / max(time.time() - t0, 1e-6)
                log(f"    {label} {i}/{n} images ({rate:.1f}/s, about {int((n - i) / max(rate, 1e-6))} s left)")
    return out


# ---------------------------------------------------------------- metrics helpers
def _auc(y, s) -> float | None:
    from sklearn.metrics import roc_auc_score
    y = np.asarray(y)
    return float(roc_auc_score(y, s)) if 0 < y.sum() < len(y) else None


def _dr_at_fpr(clean: np.ndarray, stego: np.ndarray, fpr: float) -> float:
    """Detection rate when the cut lets through ``fpr`` of clean images (strictly above the cut)."""
    if not len(clean) or not len(stego):
        return float("nan")
    cut = np.sort(clean)[int(np.ceil((1 - fpr) * len(clean))) - 1]
    return float(np.mean(stego > cut))


def _ci(values) -> list[float]:
    v = np.asarray([x for x in values if x == x])
    return [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] if len(v) else [float("nan")] * 2


def _scores(dets: list[dict], layer: str) -> dict[str, float]:
    return {d["artifact_id"]: float(d.get("score") or 0.0) for d in dets if d["layer"] == layer}


def evaluate(rows: list[dict], dets: list[dict], op_model: dict, fpr: float = 0.01, n_boot: int = 500,
             seed: int = 7) -> dict:
    from netsteg.scoring.fusion import fuse

    fused = {"before": fuse(dets, operating_points=op_model, supporting_layers=()),
             "after": fuse(dets, operating_points=op_model)}
    tri = {k: {t["artifact_id"]: t for t in v} for k, v in fused.items()}
    ids = [r["id"] for r in rows]
    label = {r["id"]: r["label"] for r in rows}
    is_pix = {r["id"]: r["label"] == 0 or r["method"] not in STRUCT for r in rows}
    cover_of = {r["id"]: r["cover"] for r in rows}
    covers = sorted({r["cover"] for r in rows})

    def fused_metrics(t, subset):
        clean = [i for i in subset if label[i] == 0]
        pix_stego = [i for i in subset if label[i] == 1 and is_pix[i]]
        s = lambda i: t[i]["suspicion"]                                      # noqa: E731
        return {"clean_flagged": float(np.mean([t[i]["tier"] != "low" for i in clean])) if clean else float("nan"),
                "clean_high": float(np.mean([t[i]["tier"] == "high" for i in clean])) if clean else float("nan"),
                "dr_at_fpr": _dr_at_fpr(np.array([s(i) for i in clean]), np.array([s(i) for i in pix_stego]), fpr),
                "auc_pixel": _auc([label[i] for i in clean + pix_stego], [s(i) for i in clean + pix_stego]) if pix_stego else None}

    out: dict = {"fusion": {}, "layers": {}, "by_technique": [], "prevalence": []}
    rng = np.random.default_rng(seed)
    by_cover = defaultdict(list)
    for i in ids:
        by_cover[cover_of[i]].append(i)
    boots = [[i for c in rng.choice(covers, len(covers), replace=True) for i in by_cover[c]] for _ in range(n_boot)]
    for k, t in tri.items():
        m = fused_metrics(t, ids)
        bm = [fused_metrics(t, b) for b in boots]
        m["ci"] = {key: _ci([x[key] for x in bm if x[key] is not None]) for key in ("clean_high", "clean_flagged", "dr_at_fpr", "auc_pixel")}
        out["fusion"][k] = m

    # RQ3: each layer alone, on its raw score
    clean_ids = [i for i in ids if label[i] == 0]
    pix_ids = [i for i in ids if label[i] == 1 and is_pix[i]]
    for layer in LAYERS:
        sc = _scores(dets, layer)
        if not sc:
            continue
        c = np.array([sc.get(i, 0.0) for i in clean_ids])
        target = pix_ids if layer != "structural" else [i for i in ids if label[i] == 1 and not is_pix[i]]
        st = np.array([sc.get(i, 0.0) for i in target])
        thr = (op_model.get("layers", {}).get(layer, {}) or {}).get("threshold")
        out["layers"][layer] = {
            "auc": _auc([0] * len(c) + [1] * len(st), np.concatenate([c, st])),
            "dr_at_fpr": _dr_at_fpr(c, st, fpr),
            "fires_on_clean": float(np.mean(c > thr)) if thr is not None else None,
            "evaluated_on": "structural variants" if layer == "structural" else "pixel stego"}

    # RQ2: per technique and rate, with the rule-2b fusion
    t = tri["after"]
    groups = defaultdict(list)
    for r in rows:
        if r["label"]:
            groups[(r["method"], r["bpp"])].append(r["id"])
    clean_s = np.array([t[i]["suspicion"] for i in clean_ids])
    for (m, b), g in sorted(groups.items(), key=lambda kv: (kv[0][0] in STRUCT, kv[0])):
        st = np.array([t[i]["suspicion"] for i in g])
        out["by_technique"].append({
            "method": m, "label": METHOD_LABEL.get(m, m), "bpp": b, "n": len(g),
            "flagged": float(np.mean([t[i]["tier"] != "low" for i in g])),
            "auc": _auc([0] * len(clean_s) + [1] * len(st), np.concatenate([clean_s, st])),
            "dr_at_fpr": _dr_at_fpr(clean_s, st, fpr)})

    # RQ5: ranked review at realistic prevalence (stego >= 0.2 bpp or structural, as in H5)
    eligible = [r["id"] for r in rows if r["label"] and (r["method"] in STRUCT or r["bpp"] >= 0.2)]
    sus_e = np.array([t[i]["suspicion"] for i in eligible])
    for prev in (0.01, 0.001):
        n_clean = 1000 if prev == 0.01 else 10000
        k = max(1, round(n_clean * prev))
        rec = []
        for _ in range(300):
            cs = rng.choice(clean_s, n_clean, replace=True)
            ss = rng.choice(sus_e, k, replace=True)
            allv = np.concatenate([cs + rng.uniform(0, 1e-9, n_clean), ss + rng.uniform(0, 1e-9, k)])
            top = np.argsort(-allv)[: int(np.ceil(0.10 * len(allv)))]
            rec.append(np.mean(top >= n_clean) * len(top) / k)
        out["prevalence"].append({"prevalence": f"1:{int(1 / prev):,}", "list_size": n_clean + k, "hidden": k,
                                  "found_in_top_10pct": float(np.mean(rec)), "ci": _ci(rec)})
    out["n"] = {"images": len(ids), "covers": len(covers), "clean": len(clean_ids), "pixel_stego": len(pix_ids),
                "structural": sum(1 for i in ids if label[i] == 1 and not is_pix[i])}
    out["roc"] = _roc_points(clean_ids, pix_ids, t, dets)
    return out


def _roc_points(clean_ids, pix_ids, t, dets, n=60) -> dict:
    from sklearn.metrics import roc_curve
    y = [0] * len(clean_ids) + [1] * len(pix_ids)
    curves = {"fused (rule 2b)": [t[i]["suspicion"] for i in clean_ids + pix_ids]}
    for layer in ("chi_square", "rs", "spa", "ml"):
        sc = _scores(dets, layer)
        if sc:
            curves[layer] = [sc.get(i, 0.0) for i in clean_ids + pix_ids]
    out = {}
    for k, s in curves.items():
        if 0 < sum(y) < len(y):
            fpr, tpr, _ = roc_curve(y, s)
            idx = np.unique(np.linspace(0, len(fpr) - 1, min(n, len(fpr))).astype(int))
            out[k] = {"fpr": [round(float(fpr[i]), 4) for i in idx], "tpr": [round(float(tpr[i]), 4) for i in idx]}
    return out


# ---------------------------------------------------------------- the experiment
def run_experiment(covers: str | Path, out: str | Path, *, name: str = "experiment", test_covers: str | Path | None = None,
                   calib_covers: str | Path | None = None,
                   count: int = 1000, size: int | None = 512, grayscale: bool = True, workers: int | None = None,
                   use_ml: bool = True, fpr: float = 0.01, seed: int = 2026, split=(0.5, 0.2, 0.3),
                   n_boot: int = 500, log=_log) -> dict:
    from netsteg import __version__
    from netsteg.dataset.build import build_dataset
    from netsteg.dataset.covers import import_covers
    from netsteg.dataset.embed import embed
    from netsteg.scoring import operating_points as op
    from netsteg.structural_variants import make_variant

    t_start = time.time()
    out = Path(out)
    work = out / "work"
    work.mkdir(parents=True, exist_ok=True)
    (work / ".netsteg-generated").write_text("Made by netsteg experiment: deliberately created stego images.\n")
    workers = workers or max(1, (os.cpu_count() or 2) - 1)
    timings = {}
    log(f"NetSteg experiment '{name}': {count} covers from {covers}" + (f", test covers from {test_covers}" if test_covers else "")
        + (f", thresholds from {calib_covers}" if calib_covers else ""))

    # 1. covers
    t0 = time.time()
    allc = work / "covers"
    if allc.exists():
        shutil.rmtree(allc)
    n_train, n_cal, n_test = round(count * split[0]), round(count * split[1]), round(count * split[2])

    def fresh(sub):
        d = work / sub
        if d.exists():
            shutil.rmtree(d)
        return d

    def same(a, b):
        return a is not None and b is not None and Path(a).expanduser().resolve() == Path(b).expanduser().resolve()

    # Covers from the main source: Layer 3 always, plus calibration/test unless they come from elsewhere.
    # Always the same `count` covers and the same shuffle, so every run with one seed trains Layer 3 on the
    # same covers: runs that only change the calibration or test source are like-for-like.
    main = import_covers(covers, allc, source=name, count=count, size=size, grayscale=grayscale, prefix="a")
    order = np.random.default_rng(seed).permutation(len(main))
    roles = {"train": [main[i] for i in order[:n_train]],
             "calib": [] if calib_covers else [main[i] for i in order[n_train:n_train + n_cal]],
             "test": [] if test_covers else [main[i] for i in order[n_train + n_cal:n_train + n_cal + n_test]]}
    if calib_covers and same(calib_covers, test_covers):
        # Recalibration experiment: one folder from the new source, split by cover into calibration and test.
        both = import_covers(test_covers, fresh("covers_new_source"), source=f"{name}-new", count=n_cal + n_test, size=size,
                             grayscale=grayscale, prefix="b")
        o = np.random.default_rng(seed + 2).permutation(len(both))
        half = max(1, min(n_cal, len(both) // 2))
        roles["calib"] = [both[i] for i in o[:half]]
        roles["test"] = [both[i] for i in o[half:half + n_test]]
    else:
        if calib_covers:
            roles["calib"] = import_covers(calib_covers, fresh("covers_calib_source"), source=f"{name}-calib", count=n_cal,
                                           size=size, grayscale=grayscale, prefix="c")
        if test_covers:
            roles["test"] = import_covers(test_covers, fresh("covers_test_source"), source=f"{name}-test", count=n_test,
                                          size=size, grayscale=grayscale, prefix="b")
    for r, cs in roles.items():
        if not cs:
            raise ValueError(f"not enough covers for the {r} split: use --count of at least 20")
    log(f"  covers: {len(roles['train'])} train · {len(roles['calib'])} calibration · {len(roles['test'])} test"
        f" ({size or 'original'} px, {'grayscale' if grayscale else 'colour'})")
    timings["covers"] = time.time() - t0

    # 2. Layer 3
    model_path = None
    if use_ml:
        t0 = time.time()
        from netsteg.detection import ml
        tc = work / "train" / "covers"
        if tc.exists():
            shutil.rmtree(tc.parent)
        tc.mkdir(parents=True)
        for c in roles["train"]:
            shutil.copy(c["path"], tc / Path(c["path"]).name)
        log(f"  training Layer 3 on {len(roles['train'])} covers and their stego versions…")
        manifest = build_dataset(tc, work / "train" / "dataset", source=name, seed=seed, test_fraction=0.0)
        metrics = ml.train(manifest, Path(manifest).parent / "images", out=work / "model" / "layer3.joblib")
        model_path = str(work / "model" / "layer3.joblib")
        auc = metrics.get("roc_auc_mean", metrics.get("auc"))
        log("  Layer 3 trained" + (f" (cross-validated ROC-AUC {auc:.3f} on training covers)" if isinstance(auc, float) else ""))
        timings["train"] = time.time() - t0

    # 3. thresholds on clean calibration covers
    t0 = time.time()
    log(f"  fitting thresholds on {len(roles['calib'])} clean calibration covers…")
    cd = detect_all([(Path(c["path"]), c["cover_id"]) for c in roles["calib"]], model_path, workers, log, "calibration")
    clean: dict[str, list[float]] = defaultdict(list)
    for d in cd:
        clean[d["layer"]].append(float(d.get("score") or 0.0))
    op_model = op.fit(dict(clean), fpr)
    op_model["fitted_on"].update({"images": f"{name} calibration covers", "clean_images": len(roles["calib"])})
    op.save(op_model, out / "thresholds.json")
    op_source = None
    if calib_covers:
        # Baseline for the same test images: thresholds from the training source, as without recalibration.
        base = [main[i] for i in order[n_train:n_train + n_cal]]
        log(f"  baseline: thresholds from {len(base)} clean covers of the training source, for comparison…")
        bd = detect_all([(Path(c["path"]), c["cover_id"]) for c in base], model_path, workers, log, "baseline")
        bc: dict[str, list[float]] = defaultdict(list)
        for d in bd:
            bc[d["layer"]].append(float(d.get("score") or 0.0))
        op_source = op.fit(dict(bc), fpr)
    timings["thresholds"] = time.time() - t0

    # 4. test set
    t0 = time.time()
    tdir = work / "test"
    if tdir.exists():
        shutil.rmtree(tdir)
    tdir.mkdir(parents=True)
    rng = np.random.default_rng(seed + 1)
    rows = []
    for k, c in enumerate(roles["test"]):
        cover = Path(c["path"]).read_bytes()
        items = [(cover, "cover", 0.0, 0)]
        items += [(embed(cover, m, b, seed=int(rng.integers(1 << 30))), m, b, 1) for m, b in PIXEL]
        v = STRUCT[k % 3]
        items.append((make_variant(cover, v, seed=k), v, 0.0, 1))
        for data, m, b, lab in items:
            iid = f"{c['cover_id']}-{m}-{b:g}"
            (tdir / f"{iid}.png").write_bytes(data)
            rows.append({"id": iid, "cover": c["cover_id"], "method": m, "bpp": b, "label": lab})
    log(f"  test set: {len(rows)} images ({len(roles['test'])} covers × 11); running every layer…")
    td = detect_all([(tdir / f"{r['id']}.png", r["id"]) for r in rows], model_path, workers, log, "test")
    timings["test"] = time.time() - t0

    # 5. metrics
    t0 = time.time()
    res = evaluate(rows, td, op_model, fpr=fpr, n_boot=n_boot, seed=seed)
    if op_source is not None:
        b = evaluate(rows, td, op_source, fpr=fpr, n_boot=n_boot, seed=seed)
        res["without_recalibration"] = {"fusion": b["fusion"], "layers": b["layers"], "by_technique": b["by_technique"],
                                        "prevalence": b["prevalence"],
                                        "thresholds": {k: v["threshold"] for k, v in op_source["layers"].items()}}
    timings["metrics"] = time.time() - t0
    res.update({
        "type": EXPERIMENT_TYPE, "name": name, "version": __version__, "date": time.strftime("%Y-%m-%d"), "seed": seed, "target_fpr": fpr,
        "covers_source": str(covers), "test_source": str(test_covers) if test_covers else None, "mismatch": bool(test_covers),
        "calib_source": str(calib_covers) if calib_covers else None,
        "train_covers_sha256": hashlib.sha256(",".join(sorted(c["cover_id"] for c in roles["train"])).encode()).hexdigest(),
        "recalibrated": bool(calib_covers) and not same(calib_covers, covers),
        "size": size, "grayscale": grayscale, "ml": bool(model_path), "split": {k: len(v) for k, v in roles.items()},
        "thresholds": {k: v["threshold"] for k, v in op_model["layers"].items()},
        "timings_s": {k: round(v, 1) for k, v in timings.items()}, "runtime_s": round(time.time() - t_start, 1),
        "manifest_sha256": hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()})
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    (out / "summary.md").write_text(to_markdown(res), encoding="utf-8")
    _plot(res, out / "roc.png")
    log(f"  done in {res['runtime_s'] / 60:.1f} min → {out / 'summary.md'}")
    return res


def _num(x) -> str:
    return "—" if x is None or x != x else f"{x:.3f}"


def _rate(t: dict) -> str:
    return "—" if t["method"] in STRUCT else f"{t['bpp']:g} bpp"


def _pct(x) -> str:
    return "—" if x is None or x != x else f"{x * 100:.1f}%"


def to_markdown(r: dict) -> str:
    f = r["fusion"]["after"]
    b = r["fusion"]["before"]
    lines = [f"# NetSteg evaluation: {r['name']}", "",
             f"NetSteg {r['version']} · {r['date']} · seed {r['seed']} · covers `{r['covers_source']}`"
             + (f" · test covers `{r['test_source']}` (cover-source mismatch)" if r["mismatch"] else "")
             + (f" · thresholds recalibrated on `{r['calib_source']}`" if r.get("recalibrated") else ""),
             f"Split by cover: {r['split']['train']} train, {r['split']['calib']} calibration, {r['split']['test']} test "
             f"({r['n']['images']} test images). {r['size']} px, {'grayscale' if r['grayscale'] else 'colour'}. "
             f"Layer 3: {'on' if r['ml'] else 'off'}. Runtime {r['runtime_s'] / 60:.1f} min.", "",
             "## Fusion (RQ3)", "", "| Metric | Plain noisy-OR | With rule 2b | 95% CI (rule 2b) |", "|---|---|---|---|"]
    for key, label in (("clean_high", "Clean images flagged High"), ("clean_flagged", "Clean images flagged Medium or High"),
                       ("dr_at_fpr", f"Detected at {r['target_fpr'] * 100:g}% false alarms (pixel)"), ("auc_pixel", "AUC (pixel)")):
        fmt = _num if key == "auc_pixel" else _pct
        ci = f["ci"].get(key, [None, None])
        lines.append(f"| {label} | {fmt(b[key])} | {fmt(f[key])} | {fmt(ci[0])} – {fmt(ci[1])} |")
    lines += ["", "## Single layers vs fusion (RQ3)", "", "| Layer | AUC | Detected at 1% false alarms | Fires on clean test covers |", "|---|---|---|---|"]
    for k, v in r["layers"].items():
        lines.append(f"| {k} | {_num(v['auc'])} | {_pct(v['dr_at_fpr'])} | {_pct(v['fires_on_clean'])} |")
    lines.append(f"| **fused (rule 2b)** | {_num(f['auc_pixel'])} | {_pct(f['dr_at_fpr'])} | {_pct(f['clean_flagged'])} |")
    lines += ["", "## By technique and rate (RQ2)", "", "| Technique | Rate | Flagged | AUC | Detected at 1% FA |", "|---|---|---|---|---|"]
    for t in r["by_technique"]:
        lines.append(f"| {t['label']} | {_rate(t)} | {_pct(t['flagged'])} | {_num(t['auc'])} | {_pct(t['dr_at_fpr'])} |")
    lines += ["", "## Review effort (RQ5)", "", "| Prevalence | List size | Hidden images | Found in top 10% | 95% CI |", "|---|---|---|---|---|"]
    for p in r["prevalence"]:
        lines.append(f"| {p['prevalence']} | {p['list_size']:,} | {p['hidden']} | {_pct(p['found_in_top_10pct'])} | {_pct(p['ci'][0])} – {_pct(p['ci'][1])} |")
    w = r.get("without_recalibration")
    if w:
        wf = w["fusion"]["after"]
        lines += ["", "## Same test images, without recalibration (RQ4)", "",
                  "| (rule 2b) | Training-source thresholds | Recalibrated |", "|---|---|---|"]
        for key, label in (("clean_flagged", "Clean flagged at all"), ("clean_high", "Clean flagged High"),
                           ("dr_at_fpr", "Detected at 1% false alarms"), ("auc_pixel", "AUC (pixel)")):
            fmt = _num if key == "auc_pixel" else _pct
            lines.append(f"| {label} | {fmt(wf[key])} | {fmt(f[key])} |")
        tw = {(t["method"], t["bpp"]): t["flagged"] for t in w["by_technique"]}
        tr = {(t["method"], t["bpp"]): t["flagged"] for t in r["by_technique"]}
        for b in (0.1, 0.2, 0.4):
            lines.append(f"| LSB replacement {b:g} bpp flagged | {_pct(tw.get(('lsb_replacement', b)))} | {_pct(tr.get(('lsb_replacement', b)))} |")
    lines += ["", "Thresholds (1% false alarms on calibration covers): "
              + ", ".join(f"{k} {v:.4f}" for k, v in r["thresholds"].items()), ""]
    return "\n".join(lines)


def _plot(r: dict, path: Path) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    fig, ax = plt.subplots(figsize=(5.2, 4.4), dpi=150)
    for k, c in r.get("roc", {}).items():
        ax.plot(c["fpr"], c["tpr"], lw=2.4 if k.startswith("fused") else 1.2, label=k,
                color="#0e7490" if k.startswith("fused") else None)
    ax.plot([0, 1], [0, 1], ls=":", color="#94a3b8", lw=1)
    ax.axvline(r["target_fpr"], color="#dc2626", ls="--", lw=1)
    ax.set_xlabel("False-alarm rate (clean images)")
    ax.set_ylabel("Detection rate (pixel stego)")
    ax.set_title(f"ROC: {r['name']}", fontsize=10)
    ax.legend(fontsize=8, loc="lower right", frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


EXPERIMENT_TYPE = "netsteg-experiment"


def is_experiment_summary(r) -> bool:
    """True for a summary written by ``netsteg experiment``, judged by its ``type`` or, for
    runs saved before ``type`` existed, by the fields the Evaluation page and assistant read.

    ``results/`` also holds other tools' summaries (``carving-eval``, one-off experiments),
    which have none of these fields and must not reach those readers.
    """
    if not isinstance(r, dict):
        return False
    if "type" in r:
        return r["type"] == EXPERIMENT_TYPE
    fusion = r.get("fusion")
    return (isinstance(r.get("name"), str) and isinstance(r.get("n"), dict) and "images" in r["n"]
            and isinstance(fusion, dict) and isinstance(fusion.get("after"), dict)
            and isinstance(r.get("layers"), dict) and isinstance(r.get("by_technique"), list)
            and isinstance(r.get("prevalence"), list))


def find_results(*roots) -> list[dict]:
    """Every experiment summary under ``results/`` of the given roots, newest first.

    Other JSON summaries found there are skipped with a logged warning.
    """
    seen, out = set(), []
    for root in roots:
        if not root:
            continue
        for p in Path(root).glob("results/*/summary.json"):
            if p.resolve() in seen:
                continue
            seen.add(p.resolve())
            try:
                r = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                _log_skip.warning("skipped %s: not readable JSON (%s)", p, exc)
                continue
            if not is_experiment_summary(r):
                _log_skip.warning("skipped %s: not a netsteg experiment summary", p)
                continue
            r["_path"] = str(p.parent)
            out.append(r)
    return sorted(out, key=lambda r: r.get("date", ""), reverse=True)
