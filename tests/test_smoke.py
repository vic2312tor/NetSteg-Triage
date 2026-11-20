from netsteg import __version__
from netsteg.cli import main
from netsteg.extraction.png import PNG_SIGNATURE, is_png, sha256_hex


def test_version_agrees_everywhere(capsys):
    """pyproject, netsteg.__version__, `netsteg --version`, the portal footer, releases.py,
    the top CHANGELOG entry and the README badge all name the same version."""
    import re
    from pathlib import Path

    import pytest

    from netsteg import releases
    from netsteg import web_pages as wp

    root = Path(__file__).resolve().parents[1]
    pyproject = re.search(r'^version = "([^"]+)"', (root / "pyproject.toml").read_text(), re.M).group(1)
    assert pyproject == __version__

    with pytest.raises(SystemExit):
        main(["--version"])
    assert capsys.readouterr().out.strip() == f"netsteg {__version__}"

    footer = wp.render(wp._FOOTER, version=__version__)
    assert f"NetSteg-Triage · v{__version__}</span>" in footer

    entry = releases.RELEASES[0]
    assert entry["version"] == __version__ and releases.current() is entry
    assert entry["status"] == "released" and entry["tag"] == f"v{__version__}"
    assert releases.latest_release() is entry

    changelog = re.search(r"^## (\S+)", (root / "CHANGELOG.md").read_text(), re.M).group(1)
    assert changelog == __version__
    assert f"badge/version-{__version__}-" in (root / "README.md").read_text()


def test_png_signature():
    assert is_png(PNG_SIGNATURE + b"rest")
    assert not is_png(b"GIF89a")


def test_sha256_known_value():
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_cli_help_runs():
    assert main([]) == 0
