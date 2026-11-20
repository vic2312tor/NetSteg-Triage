"""The pixel-bomb test reads only IHDR, and never touches images the benchmark uses."""
import struct

import pytest

from netsteg.detection.pixels import MAX_PIXELS, check_file, pixel_bomb, pixel_bomb_file, PixelBomb


def header(w, h, depth=8, colour=2):
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">IIBBBBB", w, h, depth, colour, 0, 0, 0)


@pytest.mark.parametrize("w, h", [(512, 512), (1000, 1000), (1, 1_000_000)])
def test_up_to_a_megapixel_is_always_analysed(w, h):
    assert pixel_bomb(header(w, h), file_size=1) is None        # whatever it compresses to


def test_ratio_rule_above_a_megapixel():
    raw = 2000 * 1000 * 3
    assert pixel_bomb(header(2000, 1000), file_size=raw // 100) is None        # exactly 100x: allowed
    reason = pixel_bomb(header(2000, 1000), file_size=raw // 100 - 1)
    assert reason and "2000x1000" in reason and "times its" in reason


def test_pixel_limit_regardless_of_file_size():
    reason = pixel_bomb(header(MAX_PIXELS + 1, 1, depth=1, colour=0), file_size=10**9)
    assert reason and "limit" in reason and "could not run" in reason


@pytest.mark.parametrize("data", [b"", b"GIF89a" + b"\0" * 40, b"\x89PNG\r\n\x1a\n" + b"\0" * 25])
def test_not_a_png_header_is_left_to_the_layers(data):
    assert pixel_bomb(data, file_size=len(data)) is None


def test_file_helpers(tmp_path):
    p = tmp_path / "b.png"
    p.write_bytes(header(5000, 5000) + b"\0" * 100)
    assert pixel_bomb_file(p) and pixel_bomb_file(tmp_path / "missing.png") is None
    with pytest.raises(PixelBomb, match="pixel bomb"):
        check_file(p)
