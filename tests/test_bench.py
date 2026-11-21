"""`netsteg bench`: per-stage timings and whole-run throughput, written to a JSON file."""
import json

import numpy as np
from PIL import Image

from netsteg import bench
from netsteg.extraction.artifacts import extract_pngs


def _png(path, n=64, seed=0, mode="RGB"):
    rng = np.random.default_rng(seed)
    Image.fromarray(rng.integers(0, 256, (n, n, 3)).astype(np.uint8)).convert(mode).save(path)
    return path


def test_stage_times_cover_each_layer(tmp_path):
    t = bench.stage_times(_png(tmp_path / "a.png"))
    assert {"structural", "alpha", "decode", "chi_square", "rs", "spa"} <= set(t) and "tiles" not in t
    assert all(v >= 0 for v in t.values())


def test_large_image_is_timed_as_tiles(tmp_path):
    big = tmp_path / "big.png"
    Image.new("RGB", (1100, 1000), (90, 120, 150)).save(big)
    t = bench.stage_times(big)
    assert "tiles" in t and "chi_square" not in t


def test_summarise_gives_median_p95_and_share():
    s = bench.summarise({"rs": [1.0, 2.0, 3.0], "spa": [1.0, 1.0, 1.0]})
    assert s["rs"]["median_ms"] == 2.0 and s["rs"]["p95_ms"] >= 2.9
    assert abs(s["rs"]["share"] - 6 / 9) < 1e-3 and list(s) == ["rs", "spa"]


def test_repeated_capture_carries_copies(tmp_path):
    pcap = bench.repeated_capture(tmp_path / "r.pcap", icons=3, copies=4, size=32)
    arts = extract_pngs(pcap, tmp_path / "x")
    assert len(arts) == 12 and len({a["sha256"] for a in arts}) == 3


def test_run_writes_results(tmp_path):
    work = tmp_path / "work"
    pcap = bench.repeated_capture(work / "capture" / "demo_traffic.pcap", icons=2, copies=2, size=32)
    assert pcap.exists()
    folder = tmp_path / "sweep"
    folder.mkdir()
    _png(folder / "one.png", 48, 1)
    out = tmp_path / "bench.json"
    r = bench.run(work, folder, out=out, repeated=(2, 3), log=lambda *_: None)
    saved = json.loads(out.read_text())
    assert set(saved["sets"]) == {"demo_capture", "repeated_2x3", "demo_sweep"}
    rep = saved["sets"]["repeated_2x3"]["run"]
    assert rep["images"] == 6 and rep["distinct_sha256"] == 2 and rep["images_per_s"] > 0
    assert "extraction" in saved["sets"]["demo_capture"]["stages"]
    assert "demo_sweep:" in bench.table(r)


def test_cli_bench(tmp_path, capsys):
    from netsteg.cli import main
    work = tmp_path / "work"
    bench.repeated_capture(work / "capture" / "demo_traffic.pcap", icons=2, copies=1, size=32)
    out = tmp_path / "b.json"
    assert main(["bench", "--work", str(work), "--folder", str(tmp_path / "none"), "--icons", "2",
                 "--copies", "2", "--out", str(out)]) == 0
    assert "repeated_2x2" in json.loads(out.read_text())["sets"] and "Saved" in capsys.readouterr().out
