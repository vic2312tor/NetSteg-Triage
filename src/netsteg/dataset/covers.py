"""Import and normalise cover images (WS2, tasks T-007 and T-008).

Turns a folder of source images (BOSSbase ``.pgm``, RAISE ``.tif``, ordinary
JPEG/PNG ...) into a clean set of PNG covers of a fixed size, ready for the
embedder. BOSSbase gives the grayscale training covers (T-007); RAISE converted
to colour PNG gives the held-out, different-source set for the cover-mismatch
experiment (T-008).

The large public datasets are not committed to the repo (per CONTRIBUTING); this
module is the tool that prepares them locally once they are downloaded.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image

SOURCE_EXT = {".pgm", ".tif", ".tiff", ".png", ".jpg", ".jpeg", ".bmp", ".ppm"}


def _prepare(im: Image.Image, size: int | None, grayscale: bool) -> Image.Image:
    im = im.convert("L" if grayscale else "RGB")
    if size:
        short = min(im.size)
        if short != size:                              # scale so the short side == size
            scale = size / short
            im = im.resize((max(size, round(im.width * scale)),
                            max(size, round(im.height * scale))), Image.LANCZOS)
        left, top = (im.width - size) // 2, (im.height - size) // 2   # centre crop
        im = im.crop((left, top, left + size, top + size))
    return im


def import_covers(src_dir: str | Path, out_dir: str | Path, source: str,
                  count: int | None = None, size: int | None = 512,
                  grayscale: bool = True, prefix: str = "cov") -> list[dict]:
    """Convert up to ``count`` source images to fixed-size PNG covers in ``out_dir``.

    Returns a list of ``{"cover_id", "source", "path"}``. ``size`` centre-crops to a
    square (``None`` keeps the original size); ``grayscale`` picks BOSSbase-style L
    covers vs RGB. Deterministic: sources are taken in sorted order.
    """
    src, out = Path(src_dir), Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    sources = sorted(p for p in src.rglob("*") if p.suffix.lower() in SOURCE_EXT)
    if not sources:
        raise ValueError(f"no source images found under {src}")
    if count is not None:
        sources = sources[:count]

    covers = []
    for i, p in enumerate(sources):
        cover_id = f"{prefix}_{i:05d}"
        with Image.open(p) as im:
            im = _prepare(im, size, grayscale)
            dest = out / f"{cover_id}.png"
            im.save(dest, format="PNG")
        covers.append({"cover_id": cover_id, "source": source, "path": str(dest)})
    return covers
