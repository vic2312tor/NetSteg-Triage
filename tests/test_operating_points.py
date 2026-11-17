"""Per-layer operating points (T-005 in code) and the fired-only fusion rule."""
import json

import numpy as np
import pytest

from netsteg.scoring import operating_points as op
from netsteg.scoring.fusion import fuse


def det(aid, layer, score):
    return {"artifact_id": aid, "layer": layer, "score": score,
            "payload_estimate": None, "flags": [], "explanation": ""}


def test_fit_threshold_leaves_target_fraction_of_clean_above():
    rng = np.random.default_rng(0)
    clean = {"rs": list(rng.uniform(0, 0.5, 400)), "structural": [0.0] * 400}
    m = op.fit(clean, target_fpr=0.01)
    t = m["layers"]["rs"]["threshold"]
    assert np.mean(np.array(clean["rs"]) > t) <= 0.01
    assert "structural" not in m["layers"]          # structural evidence is never rescaled
    assert m["warnings"] == []


def test_too_few_clean_images_is_warned():
    m = op.fit({"spa": [0.1] * 20}, target_fpr=0.01)
    assert m["warnings"] and "need 100" in m["warnings"][0]


def test_rescale_puts_threshold_on_fire_point_and_is_monotonic():
    assert op.rescale(0.3, 0.3) == pytest.approx(0.5)
    assert op.rescale(0.0, 0.3) == 0.0
    assert op.rescale(0.15, 0.3) < 0.5 <= op.rescale(0.31, 0.3)
    xs = np.linspace(0, 1, 51)
    ys = [op.rescale(x, 0.4) for x in xs]
    assert all(b >= a for a, b in zip(ys, ys[1:])) and ys[-1] == pytest.approx(1.0)


def test_apply_keeps_raw_score_and_skips_unknown_layers():
    model = op.fit({"rs": [0.2] * 100})
    out = op.apply([det("A", "rs", 0.2), det("A", "structural", 1.0)], model)
    assert out[0]["raw_score"] == 0.2 and out[0]["score"] == pytest.approx(0.5)
    assert out[1] == det("A", "structural", 1.0)


def test_save_load_round_trip_and_rejects_other_json(tmp_path):
    p = op.save(op.fit({"ml": [0.1] * 100}), tmp_path / "t.json")
    assert op.load(p)["layers"]["ml"]["threshold"] == pytest.approx(0.1)
    (tmp_path / "x.json").write_text(json.dumps({"type": "something-else"}))
    with pytest.raises(ValueError):
        op.load(tmp_path / "x.json")


def test_many_sub_threshold_scores_do_not_add_up_to_an_alert():
    # Four layers each a little raised on a clean photo: none fired, so it stays low.
    recs = fuse([det("A", "chi_square", 0.45), det("A", "rs", 0.45),
                 det("A", "spa", 0.45), det("A", "ml", 0.45)])
    assert recs[0]["tier"] == "low" and recs[0]["fired_layers"] == []


def test_operating_points_decide_what_fires():
    model = op.fit({"rs": [0.05] * 100, "spa": [0.05] * 100})
    without = fuse([det("A", "rs", 0.3), det("A", "spa", 0.3)])[0]
    with_op = fuse([det("A", "rs", 0.3), det("A", "spa", 0.3)], operating_points=model)[0]
    assert without["fired_layers"] == []
    assert set(with_op["fired_layers"]) == {"rs", "spa"} and with_op["tier"] == "high"


def test_unfired_scores_still_order_the_low_tier():
    recs = {r["artifact_id"]: r for r in fuse([det("A", "rs", 0.1), det("B", "rs", 0.4)])}
    assert recs["B"]["rank"] < recs["A"]["rank"]
    assert recs["B"]["tier"] == recs["A"]["tier"] == "low"
