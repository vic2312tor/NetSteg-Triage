"""Manifest reconciliation and per-artifact provenance (WS1, task T-020; requirement RQ1).

After extraction every recovered PNG already carries a provenance record
(``artifact_id``, ``pcap_sha256``, ``stream_id``, ``protocol``, ``sha256`` ...).
This module links those records back to the dataset *manifest* so each artifact
gains its ground-truth identity and the run gets a recovery reconciliation.

The join key is the **SHA-256**: a recovered image matches a manifest entry only
when their bytes are byte-for-byte identical. That byte-exact rule is what makes
the result evidence-grade -- a visually similar re-encode would have a different
hash and would (correctly) not match. From the reconciliation we get:

* **recovered** -- manifest images whose exact bytes came back,
* **missed**    -- manifest images that did not,
* **spurious**  -- recovered artifacts that are not in the manifest at all.

Tagging each artifact with ``manifest_match`` (image_id, cover_id, method, label,
split) is what lets WS4/WS5 attach detection results to ground-truth labels.

Manifest format: CSV or JSON Lines with the fields in ``docs/interfaces.md`` S1
(``image_id`` and ``sha256`` are required; ``label``, ``method``, ``protocol`` ...
are carried through when present). A lab transfer log (``image_id``, ``status``)
restricts scoring to images that were actually sent.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

# Ground-truth fields copied onto an artifact when it matches a manifest entry.
_CARRY = ("image_id", "cover_id", "source", "method", "payload_bpp", "seed", "split", "label")


def load_manifest(path: str | Path) -> list[dict]:
    """Read a manifest from CSV or JSON Lines into a list of normalised rows.

    Required fields: ``image_id`` and ``sha256``. ``label``/``seed`` are coerced to
    int and ``payload_bpp`` to float when present and non-empty. ``sha256`` is
    lower-cased and stripped so comparisons are case-insensitive.
    """
    path = Path(path)
    text = path.read_text()
    if path.suffix.lower() in (".jsonl", ".ndjson") or (path.suffix.lower() == ".json" and "\n" in text.strip()):
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    elif path.suffix.lower() == ".json":
        loaded = json.loads(text)
        rows = loaded if isinstance(loaded, list) else [loaded]
    else:
        rows = list(csv.DictReader(text.splitlines()))

    out = []
    for i, row in enumerate(rows):
        if "image_id" not in row or "sha256" not in row:
            raise ValueError(f"{path}: row {i} is missing 'image_id' or 'sha256'")
        row = dict(row)
        row["sha256"] = str(row["sha256"]).strip().lower()
        for key, cast in (("label", int), ("seed", int), ("payload_bpp", float)):
            if row.get(key) not in (None, ""):
                row[key] = cast(row[key])
        out.append(row)
    return out


def _sent(rows: list[dict], transfer_log: str | Path | None, protocol: str | None) -> list[dict]:
    """Keep only manifest rows that count as 'sent': optional protocol and transfer-log filters."""
    if protocol is not None and rows and "protocol" in rows[0]:
        rows = [r for r in rows if r.get("protocol") == protocol]
    if transfer_log:
        with open(transfer_log, newline="") as f:
            ok = {r["image_id"] for r in csv.DictReader(f) if r.get("status") == "ok"}
        rows = [r for r in rows if r["image_id"] in ok]
    return rows


def reconcile(records: list[dict], rows: list[dict]) -> dict:
    """Compare recovered artifacts against manifest rows by byte-exact SHA-256.

    Returns a reconciliation dict: how many manifest images were sent, which came
    back exactly (``exact``, by image_id), which were ``missed``, which recovered
    artifacts are ``spurious`` (not in the manifest), any ``duplicate_recoveries``
    (the same image carved more than once), and the ``recovery_rate``.
    """
    manifest_sha = {r["sha256"] for r in rows}
    recovered: dict[str, list[dict]] = {}
    for r in records:
        recovered.setdefault(str(r["sha256"]).lower(), []).append(r)

    exact = [r["image_id"] for r in rows if r["sha256"] in recovered]
    missed = [r["image_id"] for r in rows if r["sha256"] not in recovered]
    spurious = [r["artifact_id"] for r in records if str(r["sha256"]).lower() not in manifest_sha]
    duplicates = [
        a["artifact_id"]
        for sha, arts in recovered.items()
        if sha in manifest_sha and len(arts) > 1
        for a in arts
    ]
    sent = len(rows)
    return {
        "sent": sent,
        "recovered": len(exact),
        "exact": exact,
        "missed": missed,
        "spurious": spurious,
        "duplicate_recoveries": sorted(duplicates),
        "recovery_rate": round(len(exact) / sent, 4) if sent else 0.0,
    }


def match_manifest(records: list[dict], manifest: str | Path,
                   transfer_log: str | Path | None = None, protocol: str | None = None) -> dict:
    """Tag each artifact with its ground-truth identity and return the reconciliation.

    Mutates ``records`` in place: every record gains a ``manifest_match`` block,
    either ``{"matched": True, "image_id": ..., "label": ..., ...}`` when its bytes
    are in the manifest, or ``{"matched": False}`` when it is not (spurious).
    Reconciliation counts cover the *sent* rows (after any protocol/transfer-log
    filter). Call with ``protocol=None`` to tag against the whole manifest.
    """
    rows = _sent(load_manifest(manifest), transfer_log, protocol)
    by_sha: dict[str, dict] = {}
    for row in rows:
        by_sha.setdefault(row["sha256"], row)   # first manifest entry wins on a hash collision

    for r in records:
        row = by_sha.get(str(r["sha256"]).lower())
        if row is None:
            r["manifest_match"] = {"matched": False}
        else:
            r["manifest_match"] = {"matched": True, **{k: row[k] for k in _CARRY if k in row}}
    return reconcile(records, rows)


def score_against_manifest(records: list[dict], manifest: str | Path,
                           transfer_log: str | Path | None = None,
                           protocol: str | None = "http") -> dict:
    """RQ1 scoring for one protocol: how many sent images were recovered byte-exact.

    Thin wrapper over :func:`reconcile` kept for existing callers; returns
    ``{"sent", "exact", "missed", "spurious"}`` with ``exact`` as a count.
    """
    rows = _sent(load_manifest(manifest), transfer_log, protocol)
    rec = reconcile(records, rows)
    return {"sent": rec["sent"], "exact": rec["recovered"],
            "missed": rec["missed"], "spurious": rec["spurious"]}


# ---- TCP overlap conflicts (Ptacek & Newsham, 1998)
OVERLAP_CAUTION = ("parts of this stream arrived twice with different contents; "
                   "the recovered file may differ from what the receiver got")
OTHER_COPY_INVALID = "the other version of these bytes is not a valid image"


def overlap_caution(artifact: dict) -> str | None:
    """The overlap caution for an artifact (None without conflicts), saying so when the
    "last copy wins" version of its bytes is not a valid image (so no alternate was made)."""
    if (artifact.get("stream_conflicts") or 0) <= 0:
        return None
    return OVERLAP_CAUTION + ("; " + OTHER_COPY_INVALID if artifact.get("other_copy_invalid") else "")


def stream_integrity(artifact: dict) -> dict:
    """``stream_conflicts`` (overlapping TCP segments whose bytes disagreed in the direction that
    carried this file) and ``overlap_policy`` (which copy reassembly kept). Both None for a file that
    did not come from a TCP stream (an upload or a folder sweep)."""
    n = artifact.get("stream_conflicts")
    return {"stream_conflicts": n, "overlap_policy": artifact.get("overlap_policy") if n is not None else None}


def add_stream_integrity(triage: list[dict], artifacts) -> list[dict]:
    """Copy each artifact's overlap-conflict count and policy into its triage record's provenance.

    Provenance only: suspicion, rank and tier are untouched."""
    by_id = artifacts if isinstance(artifacts, dict) else {a["artifact_id"]: a for a in artifacts or []}
    for t in triage:
        t.setdefault("provenance", {}).update(stream_integrity(by_id.get(t["artifact_id"], {})))
    return triage


def overlap_note(artifact_id: str, artifact: dict) -> str | None:
    """A triage note for an artifact whose stream had conflicting overlaps, else None."""
    n = artifact.get("stream_conflicts") or 0
    if n <= 0:
        return None
    return (f"{artifact_id}: {n} overlapping TCP segment{'s' if n != 1 else ''} disagreed "
            f"({artifact.get('overlap_policy') or 'first'} copy kept); {overlap_caution(artifact)}")
