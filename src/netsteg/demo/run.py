"""``netsteg demo``: prepare, capture, triage, scorecard.

Steps, each cached in the work folder so a rerun during the live demo only
repeats the triage (use ``--fresh`` to rebuild everything):

1. **Train Layer 3** on cover/stego pairs from the ``train`` photos.
2. **Fit thresholds** (T-005): run every layer on clean crops of the ``calib``
   photos and record the score each layer exceeds on only 1% of them.
3. **Build the capture**: crops of the ``demo`` photos, some clean and some with
   hidden data, sent over HTTP, SMTP, FTP and SMB, plus a ground-truth CSV.
4. **Triage** the capture with the model and thresholds (exactly what
   ``netsteg triage`` does) and **score** the ranking against the ground truth.
"""
from __future__ import annotations

import csv
import json
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from netsteg.dataset.embed import embed
from netsteg.demo import photos as ph
from netsteg.demo.capture import DemoImage, write_capture
from netsteg.structural_variants import make_variant


@dataclass(frozen=True)
class Slot:
    """One image in the demo capture, before its pixels are chosen."""
    filename: str
    protocol: str
    direction: str
    method: str = "cover"
    bpp: float = 0.0


# What travels in the capture. Clean images outnumber hidden ones, as on a real
# network, and each protocol carries at least one of each. Hard cases are kept on
# purpose: LSB matching at 0.1 bpp is expected to be missed.
PLAN: tuple[Slot, ...] = (
    Slot("hero_banner.png", "http", "download"),
    Slot("product_0412.png", "http", "download", "lsb_replacement", 0.4),
    Slot("avatar_jdoe.png", "http", "download"),
    Slot("chart_q3.png", "http", "download", "multibit_lsb", 0.4),
    Slot("thumb_1187.png", "http", "download", "lsb_matching", 0.1),
    Slot("logo_partner.png", "http", "download", "private_chunk"),
    Slot("team_photo.png", "http", "download"),
    Slot("profile_upload.png", "http-upload", "upload", "post_iend"),
    Slot("site_visit_01.png", "smtp", "outbound-mail", "lsb_replacement", 0.2),
    Slot("site_visit_02.png", "smtp", "outbound-mail"),
    Slot("site_visit_03.png", "smtp", "outbound-mail", "large_text_chunk"),
    Slot("scan_0007.png", "ftp", "upload", "lsb_replacement", 0.4),
    Slot("readme_diagram.png", "ftp", "download"),
    Slot("floorplan_b2.png", "smb", "read", "multibit_lsb", 0.2),
    Slot("org_chart.png", "smb", "read"),
    Slot("badge_template.png", "smb", "read"),
)


def _log(msg: str) -> None:
    print(msg, flush=True)


# ----------------------------------------------------------------------------- step 1

def train_model(work: Path, covers_dir=None, per_photo: int = 24, log=_log) -> Path:
    from netsteg.dataset.build import build_dataset
    from netsteg.detection import ml

    model = work / "model" / "layer3.joblib"
    if model.exists():
        try:
            ml.Layer3Detector(str(model))
            log(f"  [cached] Layer 3 model {model}")
            return model
        except Exception:
            log("  cached model is out of date; retraining")
    covers = ph.write_crops("train", per_photo, work / "train" / "covers", seed=1, covers_dir=covers_dir)
    manifest = build_dataset(covers, work / "train" / "dataset", source="demo-train", seed=11)
    metrics = ml.train(manifest, Path(manifest).parent / "images", out=model)
    cv = metrics.get("cv", metrics)
    auc = cv.get("roc_auc_mean", cv.get("roc_auc"))
    log(f"  trained Layer 3 on {sum(1 for _ in covers.iterdir())} covers"
        + (f" (cross-validated ROC-AUC {auc:.2f} on the training photos)" if isinstance(auc, float) else ""))
    return model


# ----------------------------------------------------------------------------- step 2

def fit_thresholds(work: Path, model: Path, covers_dir=None, per_photo: int = 30,
                   target_fpr: float = 0.01, log=_log) -> Path:
    from netsteg.detection.ml import Layer3Detector
    from netsteg.pipeline import detect_one
    from netsteg.scoring import operating_points as op

    out = work / "model" / "thresholds.json"
    if out.exists() and out.stat().st_mtime >= model.stat().st_mtime:
        log(f"  [cached] thresholds {out}")
        return out
    covers = ph.write_crops("calib", per_photo, work / "calib" / "covers", seed=2, covers_dir=covers_dir)
    det = Layer3Detector(str(model))
    clean: dict[str, list[float]] = {}
    for p in sorted(covers.iterdir()):
        recs, _ = detect_one(p, p.stem, det)
        for r in recs:
            clean.setdefault(r["layer"], []).append(float(r.get("score") or 0.0))
    fitted = op.fit(clean, target_fpr)
    fitted["fitted_on"].update({"images": "demo calibration photos", "clean_images": len(clean.get("rs", []))})
    op.save(fitted, out)
    log(f"  thresholds from {len(clean.get('rs', []))} clean images: "
        + ", ".join(f"{k} {v['threshold']:.3f}" for k, v in fitted["layers"].items()))
    for w in fitted["warnings"]:
        log(f"  warning: {w}")
    return out


# ----------------------------------------------------------------------------- step 3

def build_capture(work: Path, covers_dir=None, seed: int = 3, log=_log) -> tuple[Path, Path]:
    rng = np.random.default_rng(seed)
    pool = []
    sources = ph.photos("demo", covers_dir)
    per = -(-len(PLAN) // max(1, len(sources)))
    for name, im in sources:
        pool += [(name, c) for c in ph.crops(im, per, rng)]
    order = rng.permutation(len(pool))
    images = []
    for i, slot in enumerate(PLAN):
        name, crop = pool[order[i % len(pool)]]
        cover = ph.png_bytes(crop)
        if slot.method == "cover":
            data = cover
        elif slot.bpp:
            data = embed(cover, slot.method, slot.bpp, seed=100 + i)
        else:
            data = make_variant(cover, slot.method, seed=100 + i)
        images.append(DemoImage(f"demo-{i + 1:02d}", slot.filename, slot.protocol, slot.direction,
                                slot.method, slot.bpp, data, cover_id=f"{name}-{i + 1:02d}"))
    pcap = write_capture(images, work / "capture" / "demo_traffic.pcap", work / "capture" / "ground_truth.csv")
    n_hidden = sum(im.label for im in images)
    log(f"  {pcap}: {len(images)} images ({n_hidden} with hidden data) over "
        f"{len({im.protocol for im in images})} transfer types")
    return pcap, work / "capture" / "ground_truth.csv"


# ----------------------------------------------------------------------------- step 4

def scorecard(run_dir: Path, truth_csv: Path) -> dict:
    """Join the ranked triage records with the ground truth by SHA-256."""
    truth = {r["sha256"]: r for r in csv.DictReader(Path(truth_csv).read_text(encoding="utf-8").splitlines())}
    rows, seen = [], set()
    for line in (run_dir / "triage.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        t = json.loads(line)
        g = truth.get(t.get("sha256"))
        if g is None or t["sha256"] in seen:
            continue
        seen.add(t["sha256"])
        rows.append({"rank": t["rank"], "tier": t["tier"], "suspicion": t["suspicion"],
                     "fired": t.get("fired_layers", []), "protocol": g["protocol"],
                     "filename": g["filename"], "method": g["method"],
                     "bpp": float(g["payload_bpp"] or 0), "label": int(g["label"])})
    rows.sort(key=lambda r: r["rank"])
    hidden = [r for r in rows if r["label"] == 1]
    clean = [r for r in rows if r["label"] == 0]
    k = len(hidden)
    return {
        "rows": rows,
        "recovered": len(rows), "expected": len(truth),
        "hidden": k, "clean": len(clean),
        "hidden_flagged": sum(r["tier"] in ("high", "medium") for r in hidden),
        "hidden_high": sum(r["tier"] == "high" for r in hidden),
        "clean_flagged": sum(r["tier"] in ("high", "medium") for r in clean),
        "hidden_in_top_k": sum(r["label"] for r in rows[:k]),
    }


def add_answer_key(run_dir: Path, truth_csv: Path, pcap: Path, thresholds: Path) -> Path:
    """Re-render the report with a hidden "answer key" column (demo only)."""
    from netsteg.pipeline import report_details
    from netsteg.reporter import TriageReporter
    from netsteg.scoring import operating_points as op

    def jl(name):
        return [json.loads(x) for x in (run_dir / name).read_text(encoding="utf-8").splitlines() if x.strip()]

    truth = {r["sha256"]: r for r in csv.DictReader(Path(truth_csv).read_text(encoding="utf-8").splitlines())}
    triage, artifacts, detections = jl("triage.jsonl"), jl("artifacts.jsonl"), jl("detections.jsonl")
    key = {}
    for t in triage:
        g = truth.get(t.get("sha256"))
        if g is None:
            continue
        hidden = g["label"] == "1"
        what = ("clean" if not hidden else
                f"{g['method']} {float(g['payload_bpp']):g} bpp" if float(g["payload_bpp"] or 0) else g["method"])
        flagged = t["tier"] in ("high", "medium")
        verdict = "correct" if flagged == hidden else ("missed" if hidden else "false alarm")
        key[t["artifact_id"]] = f"{what} - {verdict}"
    details = report_details(artifacts, detections, triage, op.load(thresholds), run_dir)
    return TriageReporter(triage).to_html(run_dir / "report.html", pcap_name=Path(pcap).name,
                                          details=details, answer_key=key)


def print_scorecard(sc: dict, log=_log) -> None:
    log("")
    log(f"  {'#':>2}  {'tier':6} {'score':>5}  {'protocol':11} {'file':20} {'truth':24} fired")
    for r in sc["rows"]:
        truth = "clean" if r["label"] == 0 else (f"{r['method']} {r['bpp']:g} bpp" if r["bpp"] else r["method"])
        mark = "" if (r["label"] == 1) == (r["tier"] in ("high", "medium")) else "  <- miss" if r["label"] else "  <- false alarm"
        log(f"  {r['rank']:>2}  {r['tier']:6} {r['suspicion']:5.2f}  {r['protocol']:11} {r['filename']:20} "
            f"{truth:24} {','.join(r['fired']) or '-'}{mark}")
    log("")
    log(f"  recovered {sc['recovered']}/{sc['expected']} images from the capture")
    log(f"  hidden data: {sc['hidden_flagged']}/{sc['hidden']} flagged (high or medium), "
        f"{sc['hidden_high']} high; {sc['hidden_in_top_k']} of the top {sc['hidden']} ranks")
    log(f"  clean images flagged: {sc['clean_flagged']}/{sc['clean']}")


# ----------------------------------------------------------------------------- all

def run_demo(work: str | Path = "demo_run", covers_dir=None, fresh: bool = False,
             train_per_photo: int = 24, calib_per_photo: int = 30, log=_log) -> dict:
    import shutil

    from netsteg.pipeline import run_triage

    work = Path(work)
    if fresh and work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    (work / ".netsteg-generated").write_text("Made by netsteg demo: deliberately created stego images.\n")
    t0 = time.time()
    src = f"photos in {covers_dir}" if covers_dir else "scikit-image sample photos"
    log(f"NetSteg-Triage demo ({src}) -> {work}")
    log("1/4 Layer 3 model")
    model = train_model(work, covers_dir, train_per_photo, log)
    log("2/4 Layer thresholds at 1% false positives")
    thresholds = fit_thresholds(work, model, covers_dir, calib_per_photo, log=log)
    log("3/4 Demo capture")
    pcap, truth = build_capture(work, covers_dir, log=log)
    log("4/4 Triage")
    run_dir = work / "triage"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    summary = run_triage(pcap, run_dir, model=model, thresholds=thresholds)
    sc = scorecard(run_dir, truth)
    add_answer_key(run_dir, truth, pcap, thresholds)
    print_scorecard(sc, log)
    log(f"\n  report: {run_dir / 'report.html'}")
    log(f"  same thing by hand: netsteg triage {pcap} --out {run_dir} --model {model} --thresholds {thresholds}")
    log(f"  done in {time.time() - t0:.0f}s")
    out = {k: v for k, v in sc.items() if k != "rows"}
    out.update({"pcap": str(pcap), "ground_truth": str(truth), "model": str(model),
                "thresholds": str(thresholds), "run_dir": str(run_dir), "summary": summary})
    (work / "demo_result.json").write_text(json.dumps({**out, "rows": sc["rows"]}, indent=2, default=str) + "\n")
    return out


# ----------------------------------------------------------------------------- portal
def hidden_zip_sample(seed: int = 7) -> bytes:
    """A real photo crop with a ZIP (secret_plan.txt) appended after IEND: the Payload tab's showcase."""
    import io
    import zipfile

    rng = np.random.default_rng(seed)
    name, im = ph.photos("demo", None)[0]
    png = ph.png_bytes(ph.crops(im, 1, rng)[0])
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
        f.writestr("secret_plan.txt", "Q4 acquisition target list. Move files to the drop server Friday 02:00.\n" * 20)
        f.writestr("contacts.csv", "name,role\nA. Doe,finance\nB. Roe,legal\n")
    return png + z.getvalue()


def prepare_portal(work: str | Path = "demo_run", log=_log) -> Path:
    """Load the demo capture and a hidden-ZIP sample into a scan session under ``work/portal``.

    Reuses an analyst account from ./scan_session if the portal has none, so the same
    sign-in (and two-factor setup) works in the demo.
    """
    import shutil

    from netsteg.scan_server import ScanSession

    work = Path(work)
    portal = work / "portal"
    model, thr = work / "model" / "layer3.joblib", work / "model" / "thresholds.json"
    pcap = work / "capture" / "demo_traffic.pcap"
    if not pcap.exists():
        raise FileNotFoundError(f"{pcap} is missing: run `netsteg demo` first")
    users = Path("scan_session") / "users.json"
    if users.exists() and not (portal / "users.json").exists():
        portal.mkdir(parents=True, exist_ok=True)
        shutil.copy(users, portal / "users.json")
    s = ScanSession(portal, model=str(model) if model.exists() else None, thresholds=str(thr) if thr.exists() else None)
    if not s.artifacts:
        log("Loading the demo into the scan portal…")
        depth = "deep" if s.ml is not None else "standard"       # deep needs the trained model
        s.scan("demo_traffic.pcap", pcap.read_bytes(), scan_type=depth)
        s.scan("quarterly_chart.png", hidden_zip_sample(), scan_type=depth)
        log(f"  {len(s.artifacts)} files loaded: the 16 images carved from the capture + quarterly_chart.png (ZIP after IEND)")
    return portal
