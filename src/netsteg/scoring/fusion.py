"""Transparent, rule-based score fusion (WS4, task T-026; owner Shiella Muvengwi).

Each detection layer looks at an artifact and emits a Detection result
(``docs/interfaces.md`` S3): a ``score`` in [0, 1] for one ``layer`` in
``structural``, ``chi_square``, ``rs``, ``spa``, ``ml``. This module combines the
per-layer scores for each artifact into a single **suspicion** in [0, 1], sorts
the artifacts, and writes the Triage records (``docs/interfaces.md`` S4) the
report (WS6) and evaluation (WS5) consume.

Why rule-based, not a trained meta-classifier
--------------------------------------------
An analyst has to trust the ranking, so the fusion is a handful of stated rules,
not a black box:

1. **Structural evidence is decisive.** A payload after IEND or an oversized text
   chunk is near-certain hidden data, so a structural hit sets suspicion to at
   least ``STRUCTURAL_FLOOR`` (0.90) on its own. A structural *warning* (score
   at or above the fire point but below 1.0, today only a pixel bomb) sets it to at
   least the Medium tier (rule 1b).
2. **Only a layer that fired can escalate an image.** The layers that fired
   (score >= ``FIRE_THRESHOLD``) combine by noisy-OR of weighted scores:
   ``1 - product(1 - weight_l * score_l)``. One strong layer is enough, and two
   fired layers that agree score higher than either alone.
   **Supporting layers need corroboration.** Chi-square and the ML model are
   *supporting* layers (``SUPPORTING_LAYERS``): they count only when RS or SPA
   (``CORROBORATING_LAYERS``) has also fired. On their own they are *held*: kept
   below the fire point and listed in ``held_layers``. Measured on held-out photos,
   chi-square's prefix test fires on smooth clean images (it is designed for
   sequential embedding, not scattered), and the ML model's scores shift with the
   photo source (RQ4); alone, both raised mostly false alarms. Holding them cut
   clean images flagged high from about 10% to 1% with no loss on LSB replacement
   (see ``docs/accuracy.md``).
3. **Below-threshold evidence orders, but never escalates.** If no layer fired,
   suspicion is scaled from the strongest weighted score to stay strictly below
   the medium tier. Clean photos give the statistical layers small non-zero
   scores; added up by noisy-OR those used to push clean images into medium and
   high. They still sort clean images among themselves, but only a real hit
   moves an image up a tier.
4. **Tiers are fixed thresholds** on the final suspicion: high >= 0.70,
   medium >= 0.40, else low. ``fired_layers`` names every layer at or above its
   fire threshold, so the report can say *why* an artifact is ranked where it is.

Each layer's fire point can be set from clean images with an operating-points
file (``scoring.operating_points``, task T-005): a layer then fires on about the
chosen share of clean images (1% by default). Without one, each detector's own
built-in threshold is used.

All weights and thresholds are module constants and ``fuse`` arguments, so they
can be tuned and signed off (links to T-005) without touching the logic.
"""
from __future__ import annotations

import json
from pathlib import Path

# A layer's pull on the final suspicion. Structural is handled by rule 1; the
# rest enter the noisy-OR. Lower weight = a hit from that layer counts for less.
LAYER_WEIGHTS = {
    "structural": 1.00,
    "chi_square": 0.80,
    "rs": 0.85,
    "spa": 0.85,
    "ml": 0.90,
}

FIRE_THRESHOLD = 0.50     # a layer "fired" (named in fired_layers) at or above this
STRUCTURAL_FLOOR = 0.90   # a structural hit forces suspicion to at least this
TIER_HIGH = 0.70
TIER_MEDIUM = 0.40
# Layers whose hits do not transfer well across image sources: they count only when a
# corroborating layer fired too (rule 2b). Pass supporting_layers=() to fuse() to disable.
SUPPORTING_LAYERS = ("chi_square", "ml")
CORROBORATING_LAYERS = ("rs", "spa")


def _provenance_map(artifacts) -> dict[str, dict]:
    """Index artifact records (from extraction) by artifact_id for provenance lookup."""
    if artifacts is None:
        return {}
    if isinstance(artifacts, dict):
        return artifacts
    return {a["artifact_id"]: a for a in artifacts}


def fuse(detections, artifacts=None, *, weights=None, fire_threshold=FIRE_THRESHOLD,
         structural_floor=STRUCTURAL_FLOOR, tier_high=TIER_HIGH, tier_medium=TIER_MEDIUM,
         operating_points=None, supporting_layers=SUPPORTING_LAYERS,
         corroborating_layers=CORROBORATING_LAYERS):
    """Fuse per-layer Detection results into ranked Triage records.

    Parameters
    ----------
    detections : iterable of dict
        Detection results (``docs/interfaces.md`` S3). Several layers per
        artifact are expected; each must have ``artifact_id``, ``layer``, ``score``.
    artifacts : list or dict, optional
        Artifact records (S2) used only for provenance (``sha256``, ``pcap_sha256``,
        ``stream_id``, ``protocol``). A list is indexed by ``artifact_id``.
    weights : dict, optional
        Per-layer weights; defaults to ``LAYER_WEIGHTS``.
    supporting_layers, corroborating_layers : tuple of str
        Rule 2b: a supporting layer that fired counts only if a corroborating layer
        fired too; otherwise it is held (listed in ``held_layers``). ``()`` disables.
    operating_points : dict, optional
        A model from ``scoring.operating_points``. Each listed layer's score is
        rescaled so that its clean-image threshold sits at ``fire_threshold``.

    Returns
    -------
    list of dict
        Triage records (S4), sorted by descending suspicion then artifact_id,
        with ``rank`` filled in from 1.
    """
    weights = {**LAYER_WEIGHTS, **(weights or {})}
    prov = _provenance_map(artifacts)
    if operating_points is not None:
        from netsteg.scoring.operating_points import apply as _apply_op
        detections = _apply_op(detections, operating_points, fire_threshold)

    by_artifact: dict[str, dict] = {}
    for d in detections:
        aid = d["artifact_id"]
        layer = d["layer"]
        score = float(d.get("score") or 0.0)
        # If a layer reports more than once for an artifact, keep its strongest score.
        by_artifact.setdefault(aid, {})[layer] = max(by_artifact.get(aid, {}).get(layer, 0.0), score)

    records = []
    for aid, scores in by_artifact.items():
        fired = sorted(layer for layer, s in scores.items() if s >= fire_threshold)

        # Rule 2b: supporting layers need a corroborating layer to have fired too.
        held = []
        if supporting_layers and not any(c in fired for c in corroborating_layers):
            held = [layer for layer in fired if layer in supporting_layers]
            if held:
                fired = [layer for layer in fired if layer not in held]
                scores = {**scores, **{layer: min(scores[layer], fire_threshold - 0.01) for layer in held}}

        # Rule 2: noisy-OR over the weighted scores of the layers that fired.
        stat_fired = [layer for layer in fired if layer != "structural"]
        if stat_fired:
            product = 1.0
            for layer in stat_fired:
                product *= 1.0 - min(1.0, weights.get(layer, 0.5) * scores[layer])
            suspicion = 1.0 - product
        else:
            # Rule 3: nothing fired -> order by the strongest weighted score, but
            # stay strictly below the medium tier.
            top = max((min(1.0, weights.get(layer, 0.5) * s)
                       for layer, s in scores.items() if layer != "structural"), default=0.0)
            suspicion = 0.99 * tier_medium * min(1.0, top / fire_threshold)

        # Rule 1: structural evidence is decisive.
        if scores.get("structural", 0.0) >= 1.0:
            suspicion = max(suspicion, structural_floor)
            if "structural" not in fired:
                fired = sorted([*fired, "structural"])
        # Rule 1b: a structural warning (score from the fire point up to 1.0, e.g. a pixel
        # bomb) is not proof of hidden data, but is never left Low.
        elif scores.get("structural", 0.0) >= fire_threshold:
            suspicion = max(suspicion, tier_medium)
            if "structural" not in fired:
                fired = sorted([*fired, "structural"])

        tier = "high" if suspicion >= tier_high else "medium" if suspicion >= tier_medium else "low"

        a = prov.get(aid, {})
        records.append({
            "artifact_id": aid,
            "rank": None,
            "suspicion": round(suspicion, 4),
            "tier": tier,
            "fired_layers": fired,
            "held_layers": held,
            "sha256": a.get("sha256", ""),
            "provenance": {
                "pcap_sha256": a.get("pcap_sha256"),
                "stream_id": a.get("stream_id"),
                "protocol": a.get("protocol"),
                "src": a.get("src"),
                "dst": a.get("dst"),
                "filename": a.get("filename") or a.get("uri"),
            },
        })

    # Deterministic ranking: suspicion descending, artifact_id as a stable tie-break.
    records.sort(key=lambda r: (-r["suspicion"], r["artifact_id"]))
    for i, r in enumerate(records, start=1):
        r["rank"] = i
    return records


def load_detections(*paths) -> list[dict]:
    """Read one or more JSON Lines files of Detection results into a flat list."""
    out = []
    for p in paths:
        for line in Path(p).read_text().splitlines():
            if line.strip():
                out.append(json.loads(line))
    return out


def write_triage(records: list[dict], path: str | Path) -> Path:
    """Write Triage records to a JSON Lines file (one record per line)."""
    path = Path(path)
    with path.open("w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    return path
