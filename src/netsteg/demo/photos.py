"""Cover photos for the demo, split so no photo serves two roles.

Three roles, three disjoint sets of photos:

* ``train`` - Layer 3 learns from crops of these (cover and stego pairs);
* ``calib`` - clean crops of these set each layer's 1% false-positive threshold;
* ``demo``  - crops of these are what travels in the capture.

By default the photos are the ones bundled with scikit-image (no download, so the
demo runs offline). ``covers_dir`` uses a folder of your own photos instead, for
example a BOSSbase or RAISE subset; files are assigned to a role by a hash of the
file name, so the split is stable between runs.
"""
from __future__ import annotations

import hashlib
import io
from pathlib import Path

import numpy as np
from PIL import Image

SIZE = 256
ROLES = ("train", "calib", "demo")

# Natural photographs in skimage.data that load without a download. Left out:
# synthetic images (colorwheel, logo), near-duplicates (cat == chelsea) and
# images too small to crop.
BUNDLED = {
    "train": ["brick", "clock", "grass", "gravel", "immunohistochemistry", "page", "retina",
              "stereo_motorcycle", "text"],
    "calib": ["camera", "moon", "coins", "hubble_deep_field"],
    "demo": ["chelsea", "rocket", "coffee", "astronaut"],
}
IMAGE_SUFFIXES = {".png", ".pgm", ".ppm", ".tif", ".tiff", ".jpg", ".jpeg", ".bmp"}


def _bundled(name: str) -> Image.Image:
    try:
        from skimage import data
    except ImportError as e:            # pragma: no cover - depends on the environment
        raise ImportError("the built-in demo photos need scikit-image: "
                          "pip install -e '.[demo]', or pass --covers DIR") from e
    a = getattr(data, name)()
    a = np.asarray(a[0] if isinstance(a, tuple) else a)      # stereo_motorcycle is a pair
    if a.ndim == 3:
        a = a[..., :3]
    if a.dtype != np.uint8:
        a = np.clip(a, 0, 255).astype(np.uint8)
    return Image.fromarray(a)


def _role_of(path: Path) -> str:
    h = int.from_bytes(hashlib.sha256(path.name.encode()).digest()[:4], "big") % 100
    return "train" if h < 60 else "calib" if h < 85 else "demo"


def photos(role: str, covers_dir: str | Path | None = None) -> list[tuple[str, Image.Image]]:
    """``[(name, image)]`` for one role."""
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    if covers_dir is None:
        return [(n, _bundled(n)) for n in BUNDLED[role]]
    files = sorted(p for p in Path(covers_dir).iterdir() if p.suffix.lower() in IMAGE_SUFFIXES)
    if not files:
        raise ValueError(f"no images in {covers_dir}")
    out = []
    for p in files:
        if _role_of(p) == role:
            with Image.open(p) as im:
                im = im.convert("RGB") if im.mode not in ("L", "RGB") else im.copy()
            out.append((p.stem, im))
    return out


def crops(image: Image.Image, n: int, rng: np.random.Generator, size: int = SIZE) -> list[Image.Image]:
    """``n`` random ``size`` x ``size`` crops at random scale, some mirrored.

    Rescaling with a smooth filter before cropping gives every crop its own noise
    texture, so crops of one photo are not near-copies of each other.
    """
    out = []
    for _ in range(n):
        short = min(image.size)
        scale = rng.uniform(max(size / short, 0.5), 1.0) if short > size else size / short
        w, h = max(size, round(image.width * scale)), max(size, round(image.height * scale))
        r = image.resize((w, h), Image.LANCZOS) if (w, h) != image.size else image
        x, y = int(rng.integers(0, w - size + 1)), int(rng.integers(0, h - size + 1))
        c = r.crop((x, y, x + size, y + size))
        if rng.random() < 0.5:
            c = c.transpose(Image.FLIP_LEFT_RIGHT)
        out.append(c)
    return out


def png_bytes(image: Image.Image) -> bytes:
    b = io.BytesIO()
    image.save(b, "PNG")
    return b.getvalue()


def write_crops(role: str, per_photo: int, out_dir: str | Path, seed: int,
                covers_dir: str | Path | None = None, size: int = SIZE) -> Path:
    """Write ``per_photo`` crops of every photo in ``role`` as PNGs into ``out_dir``."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)
    for name, im in photos(role, covers_dir):
        for i, c in enumerate(crops(im, per_photo, rng, size)):
            c.save(out / f"{name}_{i:03d}.png")
    return out
