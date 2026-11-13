"""End-to-end triage pipeline: PCAP in, ranked report out (integration, task T-022 / M3).

This is the glue that turns the separate modules into one working tool. A run:

1. ``extraction.artifacts.extract_pngs`` -- carve every PNG from the capture and
   write its provenance record (artifact_id, pcap_sha256, stream_id, SHA-256 ...).
2. detection -- run each layer on every image and collect Detection results:
   * Layer 1 ``detection.structural.validate_png``      (PNG file structure)
   * Layer 2 ``detection.classical.detection_results``  (chi-square, RS, SPA)
   * Layer 3 ``detection.ml.Layer3Detector.predict``    (SPAM model) -- OPTIONAL
3. ``scoring.fusion.fuse`` -- combine the per-layer scores into ranked, tiered
   Triage records.
4. ``reporter.TriageReporter`` -- write the analyst-facing ``report.html`` and
   ``report.csv``.

Design choices worth knowing:

* **Layer 3 is optional.** It needs a trained model (``models/ml_layer.joblib``),
  which is not shipped in the repo. When no usable model is given, L3 is skipped
  and the run still produces a ranked report from L1 + L2. This keeps the tool
  usable out of the box.
* **One bad image never stops the run.** Each detector call is isolated; a failure
  is recorded as a note and the pipeline moves on. Structural analysis returns a
  record for any file, so every carved artifact appears in the report.
"""
from __future__ import annotations

import json
from pathlib import Path

from netsteg.detection import classical, structural
from netsteg.extraction.artifacts import extract_pngs
from netsteg.reporter import TriageReporter
from netsteg.scoring.fusion import fuse, write_triage

# Layers that always run (Layer 3 "ml" is added at run time only when a model loads).
_BASE_LAYERS = ["structural", "chi_square", "rs", "spa"]


def _load_ml(model: str | Path | None):
    """Return (detector, note). The detector is None when Layer 3 cannot run."""
    if not model:
        return None, "Layer 3 (ML) skipped: no model supplied."
    if not Path(model).exists():
        return None, f"Layer 3 (ML) skipped: model not found at {model}."
    try:
        from netsteg.detection.ml import Layer3Detector
        return Layer3Detector(str(model)), None
    except Exception as exc:                      # wrong feature version, bad file, missing sklearn
        return None, f"Layer 3 (ML) skipped: {exc}"


def detect_one(path: str | Path, artifact_id: str, ml=None) -> tuple[list[dict], list[str]]:
    """Run every available layer on one PNG.

    Returns ``(detection_records, errors)``. Each layer is isolated so one failure
    does not lose the others; ``errors`` holds a short line per failed layer.
    """
    path = str(path)
    records: list[dict] = []
    errors: list[str] = []

    def run(fn, label):
        try:
            out = fn()
            records.extend(out if isinstance(out, list) else [out])
        except Exception as exc:
            errors.append(f"{artifact_id} {label}: {exc}")

    run(lambda: structural.validate_png(path, artifact_id), "structural")
    run(lambda: classical.detection_results(path, artifact_id), "classical")
    if ml is not None:
        run(lambda: ml.predict(path, artifact_id), "ml")
    return records, errors


def run_triage(pcap: str | Path, out_dir: str | Path, model: str | Path | None = None,
               calibration: str | Path | None = None,
               thresholds: str | Path | None = None) -> dict:
    """Run the whole pipeline on one PCAP and write the report. Returns a summary.

    Writes into ``out_dir``: the carved ``artifacts/``, ``artifacts.jsonl`` and
    ``summary.json`` (from extraction), ``detections.jsonl`` (per-layer scores),
    ``triage.jsonl`` (ranked records),
    ``report.html`` and ``report.csv`` (the analyst report), and
    ``run_summary.json`` (this function's return value).
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    artifacts = extract_pngs(pcap, out)
    ml, ml_note = _load_ml(model)

    detections: list[dict] = []
    errors: list[str] = []
    for a in artifacts:
        recs, errs = detect_one(a["path"], a["artifact_id"], ml)
        detections.extend(recs)
        errors.extend(errs)

    # Per-layer scores are kept so evaluation can compare each layer with the fused score.
    with open(out / "detections.jsonl", "w", encoding="utf-8") as f:
        for d in detections:
            f.write(json.dumps(d) + "\n")

    op_model, op_note = None, None
    if thresholds:
        # Per-layer fire points fitted on clean images (T-005); see scoring.operating_points.
        from netsteg.scoring import operating_points as op
        op_model = op.load(thresholds)
        op_note = (f"Layer thresholds from {thresholds}: each fires on about "
                   f"{op_model['target_fpr']:.0%} of clean images.")
    triage = fuse(detections, artifacts, operating_points=op_model)
    cal_note = None
    if calibration:
        # Adds a "probability" beside each suspicion; the ranking is not changed (T-028).
        from netsteg.scoring import calibration as cal
        cal_model = cal.load(calibration)
        cal.calibrate_records(triage, cal_model)
        cal_note = f"Probabilities calibrated with {cal_model['method']} scaling from {calibration}."
    write_triage(triage, out / "triage.jsonl")
    reporter = TriageReporter(triage)
    reporter.to_html(out / "report.html")
    reporter.to_csv(out / "report.csv")

    summary = {
        "pcap": str(pcap),
        "artifacts": len(artifacts),
        "triaged": len(triage),
        "layers_run": _BASE_LAYERS + (["ml"] if ml is not None else []),
        "by_tier": {t: sum(r["tier"] == t for r in triage) for t in ("high", "medium", "low")},
        "report_html": str(out / "report.html"),
        "report_csv": str(out / "report.csv"),
        "triage_jsonl": str(out / "triage.jsonl"),
        "calibrated": bool(calibration),
        "thresholds": str(thresholds) if thresholds else None,
        "notes": ([ml_note] if ml_note else []) + ([op_note] if op_note else [])
                 + ([cal_note] if cal_note else []) + errors,
    }
    (out / "run_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary
