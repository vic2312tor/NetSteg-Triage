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
* **Identical copies are analysed once.** Within one run, every distinct SHA-256 is
  analysed once and its detections are reused for each identical copy (the copy's
  own artifact_id is put on them). Every copy keeps its own artifact record and
  provenance, marked ``identical_to`` the first copy's artifact_id. The layers are
  deterministic, so the copies get exactly the scores a second analysis would give.
* **One bad image never stops the run.** Each detector call is isolated; a failure
  is recorded as a note and the pipeline moves on. Structural analysis returns a
  record for any file, so every carved artifact appears in the report.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

from netsteg.detection import alpha, classical, structural
from netsteg.detection.pixels import FREE_PIXELS, MAX_PIXELS, png_pixels
from netsteg.detection.tiles import tiled_detections
from netsteg.extraction.artifacts import extract_pngs
from netsteg.extraction.provenance import OVERLAP_CAUTION, add_stream_integrity, overlap_note, stream_integrity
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


LAYER_GROUPS = ("structural", "classical", "ml")


def detect_one(path: str | Path, artifact_id: str, ml=None,
               groups=LAYER_GROUPS) -> tuple[list[dict], list[str]]:
    """Run every available layer on one PNG (or only the layer ``groups`` given:
    ``structural``, ``classical`` = chi-square + RS + SPA, ``ml``).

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

    pixel_groups = [g for g in groups if g == "classical" or (g == "ml" and ml is not None)]
    try:
        with open(path, "rb") as f:
            pixels = png_pixels(f.read(26)) or 0
    except OSError:
        pixels = 0                                # unreadable: each layer reports it as before
    tiled = bool(pixel_groups) and pixels > FREE_PIXELS
    if "structural" in groups:
        run(lambda: structural.validate_png(path, artifact_id), "structural")
    if tiled:
        # Large image: the pixel layers run on up to 16 512x512 tiles (never resized); see
        # detection.tiles. Over Pillow's limit it cannot be decoded at all: the structural
        # layer reports it as a pixel bomb, which counts as at least Medium.
        if pixels > MAX_PIXELS:
            errors.append(f"{artifact_id}: {pixels:,} pixels is over the {MAX_PIXELS:,}-pixel limit; "
                          "pixel layers not run (structural finding: pixel bomb)")
        else:
            run(lambda: tiled_detections(path, artifact_id, pixel_groups, ml), "tiled pixel layers")
        return records, errors
    if "classical" in groups:
        run(lambda: classical.detection_results(path, artifact_id), "classical")
    if ml is not None and "ml" in groups:
        run(lambda: ml.predict(path, artifact_id), "ml")
    return records, errors


def _analysis_key(artifact: dict) -> str:
    """What makes two artifacts the same image for analysis: identical bytes."""
    return artifact["sha256"]


def detect_artifacts(artifacts: list[dict], ml=None) -> tuple[list[dict], list[str], int]:
    """Run :func:`detect_one` once per distinct image in ``artifacts``.

    An artifact whose bytes match an earlier one gets ``identical_to`` (the first
    copy's artifact_id) and a copy of that analysis under its own artifact_id.
    Returns ``(detections, errors, analysed)``; ``analysed`` counts distinct images.
    """
    detections: list[dict] = []
    errors: list[str] = []
    first: dict[str, tuple[str, list[dict], dict]] = {}
    for a in artifacts:
        key = _analysis_key(a)
        if key in first:
            first_id, recs, note = first[key]
            a["identical_to"] = first_id
            a.update(copy.deepcopy(note))
            detections.extend({**copy.deepcopy(d), "artifact_id": a["artifact_id"]} for d in recs)
            continue
        recs, errs = detect_one(a["path"], a["artifact_id"], ml)
        note = alpha_fields(a["path"])
        a.update(note)
        first[key] = (a["artifact_id"], recs, note)
        detections.extend(recs)
        errors.extend(errs)
    return detections, errors, len(first)


def alpha_fields(path) -> dict:
    """``alpha_note`` and ``alpha_check`` for an image whose alpha LSBs look like embedded
    data (see detection.alpha); empty otherwise. A note for the analyst, never a score."""
    try:
        result = alpha.check(path)
    except Exception:                               # a note must never stop the run
        return {}
    text = alpha.note(result)
    if not text:
        return {}
    return {"alpha_note": text, "alpha_check": {k: result[k] for k in ("bands", "random_bands", "random_share")}}


def add_identical_to(triage: list[dict], artifacts) -> list[dict]:
    """Copy ``identical_to`` and ``alternate_of`` into each triage record's provenance (scores untouched)."""
    by_id = {a["artifact_id"]: a for a in artifacts}
    for t in triage:
        for key in ("identical_to", "alternate_of"):
            first = by_id.get(t["artifact_id"], {}).get(key)
            if first:
                t.setdefault("provenance", {})[key] = first
    return triage


def report_details(artifacts, detections, triage, op_model=None, out_dir=None) -> dict:
    """Per-artifact evidence for the interactive report: the image, every layer's
    raw score against the point where it fires, and the recovery metadata."""
    from netsteg.scoring.fusion import FIRE_THRESHOLD as fire_default

    thresholds = {k: v["threshold"] for k, v in (op_model or {}).get("layers", {}).items()}
    fired = {t["artifact_id"]: set(t.get("fired_layers", [])) for t in triage}
    held = {t["artifact_id"]: set(t.get("held_layers", [])) for t in triage}
    by_art: dict[str, list] = {}
    for d in detections:
        by_art.setdefault(d["artifact_id"], []).append(d)
    order = {"structural": 0, "chi_square": 1, "rs": 2, "spa": 3, "ml": 4}
    out = {}
    for a in artifacts:
        aid = a["artifact_id"]
        img = Path(a.get("path", ""))
        try:
            rel = img.resolve().relative_to(Path(out_dir).resolve()).as_posix() if out_dir else str(img)
        except ValueError:
            rel = img.as_posix()
        layers = []
        for d in sorted(by_art.get(aid, []), key=lambda d: order.get(d["layer"], 9)):
            layer = d["layer"]
            layers.append({"layer": layer, "score": d.get("score"), "flags": d.get("flags") or [],
                           "explanation": d.get("explanation", ""),
                           # a tiled (large-image) score is already on the fire-point scale
                           "threshold": None if layer == "structural" else
                           fire_default if "tile_median" in d else thresholds.get(layer, fire_default),
                           "fired": layer in fired.get(aid, set()),
                           "held": layer in held.get(aid, set())})
        v = a.get("validation") or {}
        out[aid] = {"image": rel, "filename": a.get("filename") or a.get("uri"),
                    "first_seen": a.get("first_seen"), "size_bytes": a.get("size_bytes"),
                    "width": a.get("width"), "height": a.get("height"),
                    "discovered_by": a.get("discovered_by"), "also_found_by": a.get("also_found_by") or [],
                    "identical_to": a.get("identical_to"), "alpha_note": a.get("alpha_note"),
                    "alternate_of": a.get("alternate_of"),
                    "alternate_note": (f"alternate reassembly of {a['alternate_of']} (last copy of conflicting "
                                       "TCP overlaps kept)") if a.get("alternate_of") else None,
                    "status": a.get("status"), "scan_type": a.get("scan_type"),
                    "scanned_by": a.get("scanned_by"), "source_path": a.get("source_path"),
                    "validation": {k: v.get(k) for k in ("trailing_bytes", "crc_errors", "chunk_types")},
                    **stream_integrity(a),
                    "overlap_caution": OVERLAP_CAUTION if (a.get("stream_conflicts") or 0) > 0 else None,
                    "layers": layers}
    return out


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
    # Per-stream extraction findings (malformed framing, unreadable sessions) reach the analyst too.
    extraction_notes = [f"stream {n['stream_id']}: {n['note']}"
                        for n in json.loads((out / "summary.json").read_text())["notes"]]
    ml, ml_note = _load_ml(model)

    detections, errors, analysed = detect_artifacts(artifacts, ml)
    copies = len(artifacts) - analysed
    alpha_notes = [f"{a['artifact_id']}: {a['alpha_note']}" for a in artifacts
                   if a.get("alpha_note") and not a.get("identical_to")]
    copy_notes = [f"{copies} identical cop{'y' if copies == 1 else 'ies'} (same SHA-256 as an earlier "
                  "artifact) reused that artifact's analysis; each keeps its own record and provenance."
                  ] if copies else []
    if copies or alpha_notes:   # the artifact records now carry identical_to / alpha_note
        with open(out / "artifacts.jsonl", "w") as f:
            for a in artifacts:
                f.write(json.dumps(a) + "\n")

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
    triage = add_identical_to(add_stream_integrity(fuse(detections, artifacts, operating_points=op_model),
                                                   artifacts), artifacts)
    # A stream with conflicting overlaps may have delivered different bytes than we carved: say so.
    overlap_notes = [n for n in (overlap_note(a["artifact_id"], a) for a in artifacts) if n]
    overlap_notes += [f"{a['artifact_id']}: {a['note']}" for a in artifacts if a.get("alternate_of")]
    cal_note = None
    if calibration:
        # Adds a "probability" beside each suspicion; the ranking is not changed (T-028).
        from netsteg.scoring import calibration as cal
        cal_model = cal.load(calibration)
        cal.calibrate_records(triage, cal_model)
        cal_note = f"Probabilities calibrated with {cal_model['method']} scaling from {calibration}."
    write_triage(triage, out / "triage.jsonl")
    reporter = TriageReporter(triage)
    reporter.to_html(out / "report.html", pcap_name=Path(pcap).name,
                     details=report_details(artifacts, detections, triage, op_model, out))
    reporter.to_csv(out / "report.csv")

    summary = {
        "pcap": str(pcap),
        "artifacts": len(artifacts),
        "analysed": analysed,
        "triaged": len(triage),
        "layers_run": _BASE_LAYERS + (["ml"] if ml is not None else []),
        "by_tier": {t: sum(r["tier"] == t for r in triage) for t in ("high", "medium", "low")},
        "report_html": str(out / "report.html"),
        "report_csv": str(out / "report.csv"),
        "triage_jsonl": str(out / "triage.jsonl"),
        "calibrated": bool(calibration),
        "thresholds": str(thresholds) if thresholds else None,
        "notes": ([ml_note] if ml_note else []) + ([op_note] if op_note else [])
                 + ([cal_note] if cal_note else []) + copy_notes + alpha_notes + extraction_notes + overlap_notes + errors,
    }
    # Problems with the capture file itself (e.g. a hostile pcap record length) reach the analyst.
    capture_notes = json.loads((out / "summary.json").read_text()).get("capture_notes", [])
    summary["notes"] = [f"capture: {n['note']}" for n in capture_notes] + summary["notes"]
    (out / "run_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary
