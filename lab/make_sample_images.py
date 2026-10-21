"""Generate a small labelled sample set so the lab can be tested before WS2's dataset is ready.

Writes PNG files plus a manifest CSV:
    image_id, filename, protocol, method, label, sha256

These are synthetic test images only. The real covers and stego images come from WS2 (Natasha).

Usage:
    python lab/make_sample_images.py --count 40 --out data/samples
"""
import argparse
import csv
import hashlib
import os
import random

from PIL import Image


def make_png(path, size, rng):
    """Smooth gradient plus mild noise: looks like a photo region, compresses like one."""
    w, h = size
    img = Image.new("RGB", (w, h))
    px = img.load()
    base = [rng.randint(0, 255) for _ in range(3)]
    for y in range(h):
        for x in range(w):
            px[x, y] = tuple(
                max(0, min(255, base[c] + (x + y) * (c + 1) // 4 % 64 + rng.randint(-6, 6)))
                for c in range(3)
            )
    img.save(path, format="PNG")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--count", type=int, default=40, help="number of images (default 40)")
    ap.add_argument("--out", default="data/samples", help="output folder (default data/samples)")
    ap.add_argument("--seed", type=int, default=1337, help="random seed, recorded for reproducibility")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    img_dir = os.path.join(args.out, "images")
    os.makedirs(img_dir, exist_ok=True)
    rows = []
    for i in range(args.count):
        image_id = f"sample_{i:04d}"
        filename = f"{image_id}.png"
        path = os.path.join(img_dir, filename)
        make_png(path, (rng.choice([96, 128, 160]), rng.choice([96, 128])), rng)
        method, label = "cover", 0
        if i % 10 == 9:
            # Structural stego variant: random bytes appended after IEND (Layer 1 must still see them).
            with open(path, "ab") as f:
                f.write(rng.randbytes(256))
            method, label = "post_iend", 1
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        rows.append({
            "image_id": image_id,
            "filename": filename,
            "protocol": "http" if i % 2 == 0 else "smtp",
            "method": method,
            "label": label,
            "sha256": digest,
        })

    manifest = os.path.join(args.out, "manifest.csv")
    with open(manifest, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} images to {img_dir} and manifest {manifest} (seed {args.seed})")


if __name__ == "__main__":
    main()
