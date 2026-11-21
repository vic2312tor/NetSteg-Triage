"""PNG row filter bytes compared with Pillow's own adaptive choice. OPT-IN ONLY.

Not called by the pipeline, the portal or any score: run it by hand with
``netsteg filters <file>``. It is off because of what was measured (docs/accuracy.md,
"What NetSteg cannot see"): 1.6% notes on macOS system PNGs, not measured on
brute-force-optimised web images (oxipng, pngcrush, TinyPNG), and it misses bits hidden
in 15% of rows or fewer.

Every PNG row starts with a filter-type byte (0 None, 1 Sub, 2 Up, 3 Average, 4 Paeth).
Encoders pick it to help compression, so it carries no image data, and a tool can hide
bits in it: the pixels and the CRCs stay valid, and pixel detectors see nothing.

For each row this module works out which filter Pillow's encoder would pick (libImaging
ZipEncode.c: the smallest sum of |filtered byte| taken as signed, tried in the order
None, Up, Sub, Average, Paeth, a later one replacing the best only when strictly
smaller; Average is tried only with ``optimize=True``) and compares it with the stored
byte. The same rule with Average is what libpng-style encoders (macOS ImageIO) pick, so
a row "matches" when it agrees with either variant.

Only 8-bit, non-interlaced images up to 64 MB of raw rows are checked; anything else
returns None.
"""
from __future__ import annotations

import io
import struct
import zlib

import numpy as np

FILTERS = ("none", "sub", "up", "average", "paeth")
_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_ORDER = (0, 2, 1, 3, 4)          # Pillow tries Up before Sub
MAX_RAW = 64 * 1024 * 1024        # raw row bytes checked at most (memory: about 20 bytes per raw byte)
MIN_ROWS = 32


def _ihdr(data: bytes):
    if len(data) < 33 or data[12:16] != b"IHDR":
        return None
    w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", data[16:29])
    return w, h, depth, ctype, interlace


def _idat(data: bytes) -> bytes:
    pos, out = 8, []
    while pos + 12 <= len(data):
        n = struct.unpack(">I", data[pos:pos + 4])[0]
        t = data[pos + 4:pos + 8]
        if t == b"IDAT":
            out.append(data[pos + 8:pos + 8 + n])
        if t == b"IEND":
            break
        pos += 12 + n
    return b"".join(out)


def _raw_rows(data: bytes, w: int, h: int, ctype: int):
    """Unfiltered rows as Pillow decodes them (uint8, h x row_bytes), or None."""
    from PIL import Image
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        raw = im.tobytes()
    row = w * _CHANNELS[ctype]
    if len(raw) != row * h:
        return None
    return np.frombuffer(raw, np.uint8).reshape(h, row)


def _costs(raw: np.ndarray, bpp: int) -> np.ndarray:
    """h x 5 array: Pillow's cost (sum of |signed filtered byte|) of each filter on each row."""
    x = raw.astype(np.int16)
    up = np.vstack([np.zeros((1, x.shape[1]), np.int16), x[:-1]])
    left = np.hstack([np.zeros((x.shape[0], bpp), np.int16), x[:, :-bpp]])
    ul = np.hstack([np.zeros((x.shape[0], bpp), np.int16), up[:, :-bpp]])
    p = left + up - ul
    pa, pb, pc = np.abs(p - left), np.abs(p - up), np.abs(p - ul)
    paeth = np.where((pa <= pb) & (pa <= pc), left, np.where(pb <= pc, up, ul))
    out = []
    for f in (x, x - left, x - up, x - (left + up) // 2, x - paeth):
        v = (f & 0xFF)
        out.append(np.minimum(v, 256 - v).sum(axis=1))
    return np.stack(out, axis=1)


def pillow_choice(costs: np.ndarray, average: bool = False) -> np.ndarray:
    """Pillow's pick per row; ``average`` adds the Average filter (Pillow's optimize=True)."""
    best = np.zeros(len(costs), np.int64)
    best_cost = costs[:, 0].copy()
    for f in _ORDER[1:]:
        if f == 3 and not average:
            continue
        better = (costs[:, f] < best_cost) & (best_cost > 0)
        best = np.where(better, f, best)
        best_cost = np.where(better, costs[:, f], best_cost)
    return best


def check(data: bytes) -> dict | None:
    """Stored vs Pillow-chosen filter per row, with summary numbers; None when not checked."""
    hdr = _ihdr(data)
    if hdr is None:
        return None
    w, h, depth, ctype, interlace = hdr
    if depth != 8 or interlace or ctype not in _CHANNELS or w == 0 or h == 0:
        return None
    bpp = _CHANNELS[ctype]
    rowbytes = w * bpp + 1
    if rowbytes * h > MAX_RAW:
        return None
    try:
        z = zlib.decompressobj()
        flat = z.decompress(_idat(data), rowbytes * h + 1)
    except zlib.error:
        return None
    if len(flat) < rowbytes * h:
        return None
    stored = np.frombuffer(flat, np.uint8)[: rowbytes * h: rowbytes].astype(np.int64)
    if stored.max() > 4:
        return None
    try:
        raw = _raw_rows(data, w, h, ctype)
    except Exception:                       # does not decode (or a pixel bomb): not checked
        return None
    if raw is None:
        return None
    costs = _costs(raw, bpp)
    chosen = pillow_choice(costs)
    chosen_avg = pillow_choice(costs, average=True)
    rows = np.arange(h)
    worse = costs[rows, stored] > np.minimum(costs[rows, chosen], costs[rows, chosen_avg])
    return {"rows": h, "stored": stored, "chosen": chosen,
            "match": float(max((stored == chosen).mean(), (stored == chosen_avg).mean())),
            "worse": float(worse.mean()),
            "used": sorted(set(stored.tolist()))}


def looks_like_hidden_bits(result: dict | None) -> bool:
    """The candidate rule measured in docs/accuracy.md: at least 32 rows, two or more filter
    types used (a fixed-filter encoder is not suspicious), and either 30-90% of rows agreeing
    with Pillow's choice, or under 30% agreeing with two filter types each on 20% of rows."""
    if not result or result["rows"] < MIN_ROWS:
        return False
    counts = np.bincount(result["stored"], minlength=5)
    if (counts > 0).sum() < 2:
        return False
    if 0.30 <= result["match"] < 0.90:
        return True
    return result["match"] < 0.30 and int((counts / counts.sum() >= 0.2).sum()) >= 2


def summary(path) -> dict:
    """What ``netsteg filters`` prints for one file."""
    with open(path, "rb") as f:
        r = check(f.read())
    if r is None:
        return {"file": str(path), "checked": False,
                "reason": "not an 8-bit, non-interlaced, decodable PNG within the size limit"}
    counts = np.bincount(r["stored"], minlength=5)
    return {"file": str(path), "checked": True, "rows": r["rows"],
            "rows_matching_pillow": round(r["match"], 4),
            "filters_used": {FILTERS[i]: int(n) for i, n in enumerate(counts) if n},
            "looks_like_hidden_bits": looks_like_hidden_bits(r)}
