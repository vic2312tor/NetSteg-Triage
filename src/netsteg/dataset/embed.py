"""Pixel-domain LSB steganography embedders (WS2, task T-009).

Given a cover PNG, hide a pseudo-random payload of a chosen size and return a new
PNG. The dataset uses a maximum-entropy random payload (the standard choice for
steganalysis benchmarks), and every embedding is driven by a logged seed so the
exact same stego image can be rebuilt byte-for-byte.

Payload size is given in **bits per pixel-sample (bpp)**: for a grayscale image a
sample is a pixel, for RGB it is one colour channel. ``n_bits = round(bpp * N)``
for the single-bit methods; for ``multibit_lsb`` the payload is spread two bits
per chosen sample.

Methods (names match ``docs/interfaces.md`` S1):

* ``lsb_replacement`` -- overwrite the least-significant bit of scattered samples.
* ``lsb_matching`` (+/-1) -- if the LSB already differs, add or subtract 1 instead
  of overwriting; this leaves the pair-of-values histogram intact and is why the
  chi-square attack (Layer 2) misses it.
* ``multibit_lsb`` -- overwrite the lowest two bits of scattered samples.

Positions are chosen by a seeded permutation (random scatter), which is the
realistic, harder-to-detect case; pass ``sequential=True`` for the classic
front-to-back embedding used to demonstrate the chi-square attack.
"""
from __future__ import annotations

import hashlib
from io import BytesIO

import numpy as np
from PIL import Image

PIXEL_METHODS = ("lsb_replacement", "lsb_matching", "multibit_lsb")
_MULTIBIT_K = 2


def _load(png: bytes) -> tuple[np.ndarray, str]:
    im = Image.open(BytesIO(png))
    im.load()
    if im.mode not in ("L", "RGB"):
        im = im.convert("RGB" if im.mode in ("RGBA", "P", "LA") else "L")
    return np.asarray(im).copy(), im.mode


def _save(arr: np.ndarray, mode: str) -> bytes:
    buf = BytesIO()
    Image.fromarray(arr, mode).save(buf, format="PNG")
    return buf.getvalue()


def capacity_bits(cover_png: bytes, method: str) -> int:
    """Maximum payload (in bits) this method can hide in this cover."""
    arr, _ = _load(cover_png)
    return arr.size * (_MULTIBIT_K if method == "multibit_lsb" else 1)


def stable_seed(base_seed: int, *parts: object) -> int:
    """A reproducible 64-bit seed derived from a base seed and identifying parts."""
    key = ":".join([str(base_seed), *(str(p) for p in parts)])
    return int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big")


def embed(cover_png: bytes, method: str, bpp: float, seed: int,
          sequential: bool = False) -> bytes:
    """Return a stego PNG: ``cover_png`` with a random payload of size ``bpp`` hidden.

    ``method`` is one of :data:`PIXEL_METHODS`; ``bpp`` is bits per pixel-sample in
    (0, 1] for the single-bit methods and (0, 2] for ``multibit_lsb``; ``seed`` is
    recorded so the result is reproducible. Raises ``ValueError`` on an unknown
    method or a payload that exceeds capacity.
    """
    if method not in PIXEL_METHODS:
        raise ValueError(f"unknown method {method!r}; expected one of {PIXEL_METHODS}")
    if bpp <= 0:
        raise ValueError("bpp must be positive")
    arr, mode = _load(cover_png)
    flat = arr.reshape(-1)
    n = flat.size
    rng = np.random.default_rng(seed)

    if method == "multibit_lsb":
        n_pos = int(round(bpp / _MULTIBIT_K * n))
        if n_pos > n:
            raise ValueError(f"bpp {bpp} exceeds multibit capacity")
        pos = np.arange(n_pos) if sequential else rng.permutation(n)[:n_pos]
        payload = rng.integers(0, 1 << _MULTIBIT_K, n_pos, dtype=np.uint8)
        mask = np.uint8((1 << _MULTIBIT_K) - 1)
        flat[pos] = (flat[pos] & ~mask) | payload
        return _save(arr, mode)

    n_bits = int(round(bpp * n))
    if n_bits > n:
        raise ValueError(f"bpp {bpp} exceeds single-bit capacity")
    pos = np.arange(n_bits) if sequential else rng.permutation(n)[:n_bits]
    bits = rng.integers(0, 2, n_bits, dtype=np.uint8)

    if method == "lsb_replacement":
        flat[pos] = (flat[pos] & 0xFE) | bits
    else:  # lsb_matching (+/-1)
        vals = flat[pos].astype(np.int16)
        change = (vals & 1) != bits
        step = rng.integers(0, 2, n_bits).astype(np.int16) * 2 - 1   # -1 or +1
        step[vals == 0] = 1                                          # can't go below 0
        step[vals == 255] = -1                                       # can't go above 255
        vals[change] += step[change]
        flat[pos] = vals.astype(np.uint8)
    return _save(arr, mode)
