"""RQ1 carving evaluation: impairment and byte-exact scoring."""
import json

import pytest

pytest.importorskip("skimage")      # the demo captures use scikit-image sample photos ([demo] extra)

from netsteg.carving_eval import impair, run_carving_eval


def test_clean_capture_is_recovered_exactly_and_loss_hurts(tmp_path):
    r = run_carving_eval(tmp_path / "carving", reps=1, loss=(0.0, 0.05), reorder=(0.2,), log=lambda m: None)
    by = {(x["condition"], x["loss"], x["reorder"]): x for x in r["results"]}
    assert by[("loss", 0.0, 0.0)]["protocol-aware"]["total"] == 1.0
    assert by[("loss", 0.0, 0.0)]["carving only"]["total"] < 1.0          # base64 mail, chunked HTTP need the parsers
    assert by[("reorder", 0.0, 0.2)]["protocol-aware"]["total"] == 1.0    # reassembly sorts by sequence number
    assert by[("loss", 0.05, 0.0)]["protocol-aware"]["total"] < 0.5
    s = json.loads((tmp_path / "carving" / "summary.json").read_text())
    assert s["images"] == 16 and "SMB2 read" in (tmp_path / "carving" / "summary.md").read_text()


def test_impair_drops_only_data_segments(tmp_path):
    from netsteg.demo import run as demo
    pcap, _ = demo.build_capture(tmp_path, seed=1, log=lambda m: None)
    st = impair(pcap, tmp_path / "x.pcap", loss=1.0)
    assert st["dropped"] > 0 and st["kept"] == st["frames"] - st["dropped"] and st["kept"] > 0   # handshakes stay
