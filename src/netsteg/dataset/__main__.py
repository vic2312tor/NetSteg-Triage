"""Command line for the WS2 dataset tool.

    python -m netsteg.dataset covers --src raw/BOSSbase --out data/covers \
        --source BOSSbase-1.01 --count 1000 --size 512 --grayscale
    python -m netsteg.dataset build  --covers data/covers --out data/dataset \
        --source BOSSbase-1.01 --bpp 0.1 0.2 0.4 --seed 1337 --test-fraction 0.3
"""
from __future__ import annotations

import argparse

from netsteg.dataset.build import build_dataset
from netsteg.dataset.covers import import_covers
from netsteg.dataset.embed import PIXEL_METHODS
from netsteg.dataset.interim import make_interim_covers


def _covers(a) -> int:
    size = a.size or None          # --size 0 keeps the original dimensions
    rows = import_covers(a.src, a.out, source=a.source, count=a.count,
                         size=size, grayscale=a.grayscale, prefix=a.prefix)
    print(f"Imported {len(rows)} covers from {a.src} -> {a.out} (source: {a.source})")
    return 0


def _interim(a) -> int:
    rows = make_interim_covers(a.out, count=a.count, size=a.size,
                               grayscale=a.grayscale, seed=a.seed)
    print(f"Generated {len(rows)} interim-synthetic covers -> {a.out} "
          f"({'grayscale' if a.grayscale else 'RGB'}, {a.size}x{a.size})")
    print("  NOTE: stand-in data. Regenerate on BOSSbase before final results "
          "(see docs/dataset_acquisition.md).")
    return 0


def _build(a) -> int:
    manifest = build_dataset(a.covers, a.out, methods=tuple(a.methods), bpps=tuple(a.bpp),
                             source=a.source, seed=a.seed, test_fraction=a.test_fraction)
    print(f"Dataset written to {a.out}/")
    print(f"  Manifest: {manifest} (and manifest.jsonl)")
    print(f"  Summary : {a.out}/dataset_summary.json")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="netsteg.dataset", description="Build the WS2 cover/stego dataset.")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("covers", help="normalise source images to fixed-size PNG covers")
    c.add_argument("--src", required=True, help="folder of source images (BOSSbase, RAISE, ...)")
    c.add_argument("--out", required=True, help="output folder for covers")
    c.add_argument("--source", required=True, help="dataset name recorded in the manifest")
    c.add_argument("--count", type=int, default=None, help="limit number of covers")
    c.add_argument("--size", type=int, default=512, help="square crop size (0 keeps original)")
    c.add_argument("--grayscale", action="store_true", help="convert to grayscale (BOSSbase)")
    c.add_argument("--prefix", default="cov", help="cover_id prefix (default: cov)")
    c.set_defaults(func=_covers)

    n = sub.add_parser("interim", help="generate interim synthetic covers (no download; for testing)")
    n.add_argument("--out", required=True, help="output folder for covers")
    n.add_argument("--count", type=int, default=200, help="number of covers (default 200)")
    n.add_argument("--size", type=int, default=256, help="square size (default 256)")
    n.add_argument("--grayscale", action="store_true", help="grayscale covers")
    n.add_argument("--seed", type=int, default=20261109)
    n.set_defaults(func=_interim)

    b = sub.add_parser("build", help="embed stego versions and write the manifest")
    b.add_argument("--covers", required=True, help="folder of cover PNGs")
    b.add_argument("--out", required=True, help="output dataset folder")
    b.add_argument("--source", default="unknown", help="dataset name recorded in the manifest")
    b.add_argument("--methods", nargs="+", default=list(PIXEL_METHODS), choices=PIXEL_METHODS)
    b.add_argument("--bpp", nargs="+", type=float, default=[0.1, 0.2, 0.4], help="payload rates")
    b.add_argument("--seed", type=int, default=1337, help="base seed (logged in the manifest)")
    b.add_argument("--test-fraction", type=float, default=0.3, dest="test_fraction")
    b.set_defaults(func=_build)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
