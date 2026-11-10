"""Structural stego variants of PNG images (task T-010).

Creates test PNGs that hide a payload in the FILE STRUCTURE (not in the
pixels). Three variants are produced from each cover image:

  post_iend         payload appended after the final IEND chunk
  private_chunk     payload inside a private ancillary chunk ("stEg")
  large_text_chunk  payload (base64) inside one large tEXt chunk

The pixel data is never touched: every variant decodes to exactly the same
image as its cover. The method names match docs/interfaces.md section 1, and
the output manifest follows that contract, so the result can be fed straight to
``netsteg evaluate``. Covers are copied in as label-0 rows, and a cover and its
variants always share a split.

Layer 1 flags a text chunk only above 2,048 bytes
(``detection.structural.TEXT_CHUNK_WARN_SIZE``). Base64 grows the payload by a
third, so ``large_text_chunk`` needs a payload of about 1,540 bytes or more to
be detectable; smaller payloads are a deliberate "below the threshold" case.

Only the Python standard library is used.

Usage:
  python -m netsteg.structural_variants COVER_DIR OUT_DIR [--payload-bytes 2048] [--seed 1]
                                        [--source NAME] [--splits-from manifest.csv]
"""
import argparse
import base64
import csv
import hashlib
import json
import random
import struct
import zlib
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"
VARIANTS = ("post_iend", "private_chunk", "large_text_chunk")
PRIVATE_CHUNK_TYPE = b"stEg"       # lowercase first letter = ancillary, second = private
TEXT_KEYWORD = b"Comment"
MANIFEST_FIELDS = ["image_id", "cover_id", "source", "method", "payload_bpp",
                   "seed", "split", "label", "sha256"]
_ABBR = {"post_iend": "iend", "private_chunk": "priv", "large_text_chunk": "text"}


def make_chunk(ctype: bytes, data: bytes) -> bytes:
    """Build one PNG chunk: length + type + data + CRC."""
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def parse_chunks(png: bytes):
    """Return a list of (type, data) for every chunk up to and including IEND."""
    if not png.startswith(PNG_SIG):
        raise ValueError("not a PNG file")
    pos, chunks = len(PNG_SIG), []
    while pos + 8 <= len(png):
        length = struct.unpack(">I", png[pos:pos + 4])[0]
        ctype = png[pos + 4:pos + 8]
        data = png[pos + 8:pos + 8 + length]
        chunks.append((ctype, data))
        pos += 12 + length
        if ctype == b"IEND":
            break
    if not chunks or chunks[-1][0] != b"IEND":
        raise ValueError("PNG has no complete IEND chunk")
    return chunks


def build_png(chunks) -> bytes:
    """Reassemble a PNG from ``(type, data)`` chunks."""
    return PNG_SIG + b"".join(make_chunk(ctype, data) for ctype, data in chunks)


def _insert_before_iend(png: bytes, ctype: bytes, data: bytes) -> bytes:
    chunks = parse_chunks(png)
    return build_png(chunks[:-1] + [(ctype, data), chunks[-1]])


def post_iend(png: bytes, payload: bytes) -> bytes:
    """Append the payload after IEND. Anything already after IEND is dropped first."""
    return build_png(parse_chunks(png)) + payload


def private_chunk(png: bytes, payload: bytes) -> bytes:
    """Put the payload in one private ancillary chunk just before IEND."""
    return _insert_before_iend(png, PRIVATE_CHUNK_TYPE, payload)


def large_text_chunk(png: bytes, payload: bytes) -> bytes:
    """Put the base64 payload in one tEXt chunk (keyword, NUL, text) just before IEND."""
    return _insert_before_iend(png, b"tEXt", TEXT_KEYWORD + b"\x00" + base64.b64encode(payload))


_MAKERS = {"post_iend": post_iend, "private_chunk": private_chunk,
           "large_text_chunk": large_text_chunk}


def stable_seed(base_seed: int, cover_id: str, method: str) -> int:
    """A per-image seed that does not depend on processing order."""
    digest = hashlib.sha256(f"{base_seed}:{cover_id}:{method}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def make_variant(png: bytes, method: str, payload_bytes: int = 2048, seed: int = 1) -> bytes:
    """Return one structural variant of ``png`` carrying ``payload_bytes`` random bytes."""
    if method not in _MAKERS:
        raise ValueError(f"unknown variant {method!r} (use one of {', '.join(VARIANTS)})")
    if payload_bytes < 1:
        raise ValueError("payload_bytes must be at least 1")
    return _MAKERS[method](png, random.Random(seed).randbytes(payload_bytes))


def assign_splits(cover_ids, test_fraction: float = 0.3, seed: int = 1) -> dict:
    """Split covers (not images) into train/test, so variants never straddle the split."""
    ids = sorted(cover_ids)
    random.Random(seed).shuffle(ids)
    n_test = round(len(ids) * test_fraction)
    return {cid: ("test" if i < n_test else "train") for i, cid in enumerate(ids)}


def read_splits(manifest) -> dict:
    """Read ``cover_id -> split`` from an existing manifest CSV (e.g. the LSB dataset's)."""
    with open(manifest, newline="", encoding="utf-8") as f:
        return {row["cover_id"]: row["split"] for row in csv.DictReader(f)}


def generate(cover_dir, out_dir, payload_bytes: int = 2048, seed: int = 1,
             source: str = "unknown", splits=None, test_fraction: float = 0.3) -> Path:
    """Write covers and their three structural variants plus a manifest into ``out_dir``.

    ``splits`` maps ``cover_id -> split``; pass the LSB dataset's (``read_splits``)
    to keep one cover in the same split across both datasets. Covers it does not
    name, or all covers when it is omitted, are split here. Returns the manifest
    CSV path.
    """
    cover_dir, out = Path(cover_dir), Path(out_dir)
    cover_paths = sorted(cover_dir.glob("*.png"))
    if not cover_paths:
        raise ValueError(f"no cover PNGs found in {cover_dir}")
    if payload_bytes < 1:
        raise ValueError("payload_bytes must be at least 1")
    (out / "images").mkdir(parents=True, exist_ok=True)

    split_of = assign_splits([p.stem for p in cover_paths], test_fraction, seed)
    split_of.update({k: v for k, v in (splits or {}).items() if k in split_of})

    def write(image_id: str, data: bytes) -> str:
        (out / "images" / f"{image_id}.png").write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    records = []
    for path in cover_paths:
        cover_id, cover = path.stem, path.read_bytes()
        parse_chunks(cover)                      # fail early on a file that is not a complete PNG
        base = {"cover_id": cover_id, "source": source, "payload_bpp": 0.0,
                "split": split_of[cover_id]}
        records.append({**base, "image_id": cover_id, "method": "cover", "seed": "",
                        "label": 0, "sha256": write(cover_id, cover)})
        for method in VARIANTS:
            s = stable_seed(seed, cover_id, method)
            image_id = f"{cover_id}_{_ABBR[method]}"
            records.append({**base, "image_id": image_id, "method": method, "seed": s, "label": 1,
                            "sha256": write(image_id, make_variant(cover, method, payload_bytes, s))})

    with (out / "manifest.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=MANIFEST_FIELDS)
        w.writeheader()
        w.writerows(records)
    with (out / "manifest.jsonl").open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    summary = {
        "source": source, "base_seed": seed, "payload_bytes": payload_bytes,
        "methods": list(VARIANTS), "covers": len(cover_paths),
        "stego": len(records) - len(cover_paths), "total": len(records),
        "train": sum(r["split"] == "train" for r in records),
        "test": sum(r["split"] == "test" for r in records),
    }
    (out / "dataset_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return out / "manifest.csv"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m netsteg.structural_variants",
        description="Make structural stego variants (post-IEND, private chunk, large tEXt) of cover PNGs.")
    ap.add_argument("cover_dir", help="folder of cover PNGs")
    ap.add_argument("out_dir", help="output dataset folder")
    ap.add_argument("--payload-bytes", type=int, default=2048, help="payload size per image (default 2048)")
    ap.add_argument("--seed", type=int, default=1, help="base seed, recorded in the manifest (default 1)")
    ap.add_argument("--source", default="unknown", help="dataset name recorded in the manifest")
    ap.add_argument("--splits-from", help="existing manifest CSV to copy each cover's train/test split from")
    ap.add_argument("--test-fraction", type=float, default=0.3)
    args = ap.parse_args(argv)
    try:
        splits = read_splits(args.splits_from) if args.splits_from else None
        manifest = generate(args.cover_dir, args.out_dir, args.payload_bytes, args.seed,
                            args.source, splits, args.test_fraction)
    except (OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}")
        return 2
    summary = json.loads((manifest.parent / "dataset_summary.json").read_text(encoding="utf-8"))
    print(f"Wrote {summary['covers']} covers and {summary['stego']} structural variants "
          f"({args.payload_bytes} payload bytes each) to {manifest.parent}/images")
    print(f"  Manifest: {manifest} (and manifest.jsonl)")
    if args.payload_bytes * 4 / 3 <= 2048:
        print("  Note: payload is too small for Layer 1 to flag the large_text_chunk variant.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
