"""Build the labelled dataset and its manifest (WS2, task T-011).

For every cover we emit the cover itself (label 0) plus one stego image (label 1)
for each (method, payload) combination, and write a manifest that is the single
source of truth downstream (``docs/interfaces.md`` S1).

Two rules from CONTRIBUTING are enforced here:

* **Pair-aware splits** -- a cover and all of its stego children always land in
  the same train/test split, so the model is never tested on a stego version of a
  cover it trained on. ``check_leakage`` fails loudly if that is ever violated.
* **Reproducibility** -- every embedding seed is derived deterministically from a
  single base seed and logged in the manifest, so the whole dataset rebuilds
  byte-for-byte.
"""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

from netsteg.dataset.embed import PIXEL_METHODS, embed, stable_seed

MANIFEST_FIELDS = ["image_id", "cover_id", "source", "method", "payload_bpp",
                   "seed", "split", "label", "sha256"]

_ABBR = {"lsb_replacement": "lsbr", "lsb_matching": "lsbm", "multibit_lsb": "mb2"}


def assign_splits(cover_ids: list[str], test_fraction: float, seed: int) -> dict[str, str]:
    """Map each cover_id to 'train' or 'test'. Deterministic for a given seed."""
    import numpy as np

    ids = sorted(set(cover_ids))
    order = np.random.default_rng(seed).permutation(len(ids))
    n_test = round(len(ids) * test_fraction)
    test = {ids[i] for i in order[:n_test]}
    return {cid: ("test" if cid in test else "train") for cid in ids}


def check_leakage(records: list[dict]) -> None:
    """Raise AssertionError if any cover_id appears in more than one split."""
    splits: dict[str, set] = {}
    for r in records:
        splits.setdefault(r["cover_id"], set()).add(r["split"])
    leaked = {cid: s for cid, s in splits.items() if len(s) > 1}
    if leaked:                       # not `assert`: `python -O` would strip the check
        raise AssertionError(f"split leakage: these covers span train and test: {sorted(leaked)}")


def build_dataset(cover_dir: str | Path, out_dir: str | Path, *,
                  methods=PIXEL_METHODS, bpps=(0.1, 0.2, 0.4),
                  source: str = "unknown", seed: int = 1337,
                  test_fraction: float = 0.3) -> Path:
    """Write covers + stego PNGs and a manifest (CSV and JSON Lines) into ``out_dir``.

    Returns the manifest CSV path. Covers are read from ``cover_dir`` (PNG files,
    e.g. the output of :func:`netsteg.dataset.covers.import_covers`).
    """
    cover_dir, out = Path(cover_dir), Path(out_dir)
    (out / "images").mkdir(parents=True, exist_ok=True)
    cover_paths = sorted(cover_dir.glob("*.png"))
    if not cover_paths:
        raise ValueError(f"no cover PNGs found in {cover_dir}")

    split_of = assign_splits([p.stem for p in cover_paths], test_fraction, seed)
    records: list[dict] = []

    def write(image_id: str, data: bytes) -> str:
        (out / "images" / f"{image_id}.png").write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    for cover_path in cover_paths:
        cover_id = cover_path.stem
        split = split_of[cover_id]
        cover_bytes = cover_path.read_bytes()
        records.append({
            "image_id": cover_id, "cover_id": cover_id, "source": source,
            "method": "cover", "payload_bpp": 0.0, "seed": "", "split": split,
            "label": 0, "sha256": write(cover_id, cover_bytes),
        })
        for method in methods:
            for bpp in bpps:
                s = stable_seed(seed, cover_id, method, bpp)
                image_id = f"{cover_id}_{_ABBR.get(method, method)}_{bpp:.2f}"
                data = embed(cover_bytes, method, bpp, s)
                records.append({
                    "image_id": image_id, "cover_id": cover_id, "source": source,
                    "method": method, "payload_bpp": round(bpp, 4), "seed": s,
                    "split": split, "label": 1, "sha256": write(image_id, data),
                })

    check_leakage(records)
    _write_manifest(out, records, seed, source, methods, bpps, test_fraction)
    return out / "manifest.csv"


def _write_manifest(out: Path, records, seed, source, methods, bpps, test_fraction) -> None:
    with (out / "manifest.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=MANIFEST_FIELDS)
        w.writeheader()
        w.writerows(records)
    with (out / "manifest.jsonl").open("w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    covers = sum(r["label"] == 0 for r in records)
    summary = {
        "source": source, "base_seed": seed, "test_fraction": test_fraction,
        "methods": list(methods), "payload_bpp": list(bpps),
        "covers": covers, "stego": len(records) - covers, "total": len(records),
        "train": sum(r["split"] == "train" for r in records),
        "test": sum(r["split"] == "test" for r in records),
    }
    (out / "dataset_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
