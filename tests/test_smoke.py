from netsteg import __version__
from netsteg.cli import main
from netsteg.extraction.png import PNG_SIGNATURE, is_png, sha256_hex


def test_version():
    assert __version__ == "0.1.0"


def test_png_signature():
    assert is_png(PNG_SIGNATURE + b"rest")
    assert not is_png(b"GIF89a")


def test_sha256_known_value():
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_cli_help_runs():
    assert main([]) == 0
