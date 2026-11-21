"""Filter-byte check (opt-in, `netsteg filters`): stored row filters vs Pillow's own choice.

It is deliberately NOT part of the pipeline (see docs/accuracy.md for why it is off);
the last test guards that.
"""
import io
import json
import struct
import zlib

import numpy as np
import pytest
from PIL import Image

from netsteg import cli, pipeline
from netsteg.demo.capture import Capture, http_get
from netsteg.detection import filters


def _photo(seed=7, n=96, mode="RGB", **save):
    from conftest import make_photo_png
    im = Image.open(io.BytesIO(make_photo_png(seed, n=n))).convert(mode)
    b = io.BytesIO()
    im.save(b, "PNG", **save)
    return b.getvalue()


def _chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)


def _reencode(data, pick):
    """Re-encode an 8-bit RGB/L PNG choosing each row's filter with pick(row, pillow_choice, costs)."""
    w, h, _, ctype, _ = filters._ihdr(data)
    bpp = filters._CHANNELS[ctype]
    raw = filters._raw_rows(data, w, h, ctype)
    costs = filters._costs(raw, bpp)
    best = filters.pillow_choice(costs)
    x = raw.astype(np.int16)
    up = np.vstack([np.zeros((1, x.shape[1]), np.int16), x[:-1]])
    left = np.hstack([np.zeros((h, bpp), np.int16), x[:, :-bpp]])
    ul = np.hstack([np.zeros((h, bpp), np.int16), up[:, :-bpp]])
    p = left + up - ul
    pa, pb, pc = abs(p - left), abs(p - up), abs(p - ul)
    paeth = np.where((pa <= pb) & (pa <= pc), left, np.where(pb <= pc, up, ul))
    filtered = [x, x - left, x - up, x - (left + up) // 2, x - paeth]
    rows = b""
    for i in range(h):
        f = pick(i, int(best[i]), costs[i])
        rows += bytes([f]) + (filtered[f][i] & 0xFF).astype(np.uint8).tobytes()
    out = (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, ctype, 0, 0, 0))
           + _chunk(b"IDAT", zlib.compress(rows, 9)) + _chunk(b"IEND", b""))
    assert np.array_equal(np.asarray(Image.open(io.BytesIO(out))), np.asarray(Image.open(io.BytesIO(data))))
    return out


def _second_best_on_bit(seed=1):
    rng = np.random.default_rng(seed)

    def pick(i, best, costs):
        if rng.integers(2) == 0:
            return best
        c = costs.copy()
        c[best] = 1 << 60
        return int(np.argmin(c))
    return pick


@pytest.mark.parametrize("mode", ["RGB", "L", "RGBA"])
def test_pillow_saved_images_match_pillows_choice_on_every_row(mode):
    r = filters.check(_photo(mode=mode))
    assert r["match"] == 1.0 and not filters.looks_like_hidden_bits(r)


def test_pillow_optimize_uses_average_and_still_matches():
    r = filters.check(_photo(optimize=True))
    assert r["match"] == 1.0 and not filters.looks_like_hidden_bits(r)


def test_bits_in_the_choice_between_best_and_second_best_filter_are_noted():
    r = filters.check(_reencode(_photo(), _second_best_on_bit()))
    assert 0.3 <= r["match"] < 0.9 and filters.looks_like_hidden_bits(r)


def test_bits_as_sub_or_up_are_noted():
    rng = np.random.default_rng(2)
    r = filters.check(_reencode(_photo(), lambda i, b, c: 1 + int(rng.integers(2))))
    assert filters.looks_like_hidden_bits(r)


def test_a_fixed_filter_encoder_is_not_noted():
    # e.g. macOS screenshots: Sub on every row, so few rows match Pillow, but nothing varies
    r = filters.check(_reencode(_photo(), lambda i, b, c: 1))
    assert r["match"] < 0.3 and r["used"] == [1] and not filters.looks_like_hidden_bits(r)


def test_too_few_rows_is_not_noted():
    r = filters.check(_reencode(_photo(n=16), _second_best_on_bit()))
    assert r["rows"] == 16 and not filters.looks_like_hidden_bits(r)


@pytest.mark.parametrize("data", [
    b"not a png",
    b"\x89PNG\r\n\x1a\n",
    _photo()[:200],                                        # cut off inside IDAT
])
def test_unreadable_input_is_not_checked(data):
    assert filters.check(data) is None


def test_sixteen_bit_and_interlaced_are_not_checked():
    b = io.BytesIO()
    Image.fromarray(np.arange(64 * 64, dtype=np.uint16).reshape(64, 64)).save(b, "PNG")
    assert filters.check(b.getvalue()) is None
    assert filters.check(_photo()) is not None
    raw = bytearray(_photo())
    raw[28] = 1                                            # interlace flag in IHDR
    assert filters.check(bytes(raw)) is None


def test_cli_prints_one_line_per_file_and_json(tmp_path, capsys):
    clean, hidden = tmp_path / "clean.png", tmp_path / "hidden.png"
    clean.write_bytes(_photo())
    hidden.write_bytes(_reencode(_photo(), _second_best_on_bit()))
    (tmp_path / "x.txt").write_bytes(b"text")
    assert cli.main(["filters", str(clean), str(hidden), str(tmp_path / "x.txt")]) == 0
    out = capsys.readouterr().out.splitlines()
    assert "100% match" in out[0] and "hidden bits" not in out[0]
    assert "looks like hidden bits" in out[1]
    assert "not checked" in out[2] and "not part of any score" in out[3]
    assert cli.main(["filters", "--json", str(hidden)]) == 0
    res = json.loads(capsys.readouterr().out)
    assert res[0]["looks_like_hidden_bits"] is True and res[0]["rows"] == 96


def test_pipeline_never_runs_the_filter_check(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("filter check called from the pipeline")
    monkeypatch.setattr(filters, "check", boom)
    cap = Capture()
    http_get(cap, "10.20.0.114", "203.0.113.10", "cdn.example", "/a.png", _reencode(_photo(), _second_best_on_bit()))
    s = pipeline.run_triage(cap.write(tmp_path / "f.pcap"), tmp_path / "run")
    assert s["artifacts"] == 1
    assert not any("filter" in n for n in s["notes"])
