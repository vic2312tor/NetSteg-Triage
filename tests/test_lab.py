import csv
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_sample_manifest_matches_files(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "lab" / "make_sample_images.py"),
                    "--count", "12", "--out", str(tmp_path)], check=True)
    rows = list(csv.DictReader((tmp_path / "manifest.csv").read_text().splitlines()))
    assert len(rows) == 12
    for r in rows:
        data = (tmp_path / "images" / r["filename"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == r["sha256"]
        assert data[:8] == b"\x89PNG\r\n\x1a\n"
    # every 10th image carries bytes after IEND (structural stego variant)
    stego = [r for r in rows if r["method"] == "post_iend"]
    assert stego and all(r["label"] == "1" for r in stego)
    data = (tmp_path / "images" / stego[0]["filename"]).read_bytes()
    assert not data.endswith(b"IEND\xaeB`\x82")


def test_sample_generation_is_reproducible(tmp_path):
    for d in ("a", "b"):
        subprocess.run([sys.executable, str(ROOT / "lab" / "make_sample_images.py"),
                        "--count", "5", "--out", str(tmp_path / d), "--seed", "7"], check=True)
    a = (tmp_path / "a" / "manifest.csv").read_text()
    b = (tmp_path / "b" / "manifest.csv").read_text()
    assert a == b
