"""Tests for the rule-based score fusion (T-026)."""
import pytest

from netsteg.scoring.fusion import (
    STRUCTURAL_FLOOR,
    fuse,
    load_detections,
    write_triage,
)


def det(aid, layer, score, **extra):
    return {"artifact_id": aid, "layer": layer, "score": score,
            "payload_estimate": None, "flags": [], "explanation": "", **extra}


def test_structural_hit_is_decisive():
    recs = fuse([det("A-000001", "structural", 1.0, flags=["data_after_iend"])])
    r = recs[0]
    assert r["suspicion"] >= STRUCTURAL_FLOOR
    assert r["tier"] == "high"
    assert "structural" in r["fired_layers"]


def test_two_weak_layers_agree_beats_either_alone():
    one = fuse([det("A", "chi_square", 0.5)])[0]["suspicion"]
    both = fuse([det("A", "chi_square", 0.5), det("A", "spa", 0.5)])[0]["suspicion"]
    assert both > one                      # noisy-OR rewards agreement
    assert both < 1.0


def test_clean_artifact_is_low_and_ranks_last():
    recs = fuse([
        det("A-clean", "chi_square", 0.0), det("A-clean", "spa", 0.0),
        det("A-hot", "ml", 0.95),
    ])
    by_id = {r["artifact_id"]: r for r in recs}
    assert by_id["A-clean"]["tier"] == "low"
    assert by_id["A-clean"]["rank"] == 2          # after the hot one
    assert by_id["A-hot"]["rank"] == 1


def test_ranking_is_deterministic_on_ties():
    # equal suspicion -> ordered by artifact_id
    recs = fuse([det("A-002", "ml", 0.8), det("A-001", "ml", 0.8)])
    assert [r["artifact_id"] for r in recs] == ["A-001", "A-002"]
    assert [r["rank"] for r in recs] == [1, 2]


def test_fired_layers_uses_threshold():
    recs = fuse([det("A", "rs", 0.9), det("A", "spa", 0.1)])
    assert recs[0]["fired_layers"] == ["rs"]     # spa below fire threshold


def test_tiers_follow_thresholds():
    # rs score 0.6 * weight 0.85 = 0.51 -> medium band
    med = fuse([det("A", "rs", 0.6)])[0]
    assert med["tier"] == "medium"
    low = fuse([det("A", "rs", 0.2)])[0]
    assert low["tier"] == "low"


def test_provenance_carried_from_artifacts():
    artifacts = [{"artifact_id": "A-000001", "sha256": "deadbeef",
                  "pcap_sha256": "cafe", "stream_id": 42, "protocol": "http",
                  "src": "203.0.113.10:80", "dst": "10.20.0.114:49159", "uri": "/images/a.png"}]
    r = fuse([det("A-000001", "ml", 0.9)], artifacts=artifacts)[0]
    assert r["sha256"] == "deadbeef"
    # src/dst fill the report's Source and Destination columns.
    assert r["provenance"] == {"pcap_sha256": "cafe", "stream_id": 42, "protocol": "http",
                               "src": "203.0.113.10:80", "dst": "10.20.0.114:49159",
                               "filename": "/images/a.png"}


def test_strongest_score_kept_when_layer_repeats():
    r = fuse([det("A", "rs", 0.2), det("A", "rs", 0.9)])[0]
    # should behave as a single 0.9 rs, not 0.2
    assert r["suspicion"] == pytest.approx(round(0.85 * 0.9, 4))


def test_round_trip_jsonl(tmp_path):
    recs = fuse([det("A", "ml", 0.9)])
    p = write_triage(recs, tmp_path / "triage.jsonl")
    assert load_detections(p)[0]["artifact_id"] == "A"


# ---- rule 2b: supporting layers (chi-square, ML) need RS or SPA to agree

def test_supporting_layer_alone_is_held_not_escalated():
    for layer in ("chi_square", "ml"):
        r = fuse([det("A", layer, 0.99), det("A", "rs", 0.1), det("A", "spa", 0.1)])[0]
        assert r["fired_layers"] == [] and r["held_layers"] == [layer]
        assert r["tier"] == "low"


def test_supporting_layer_counts_once_rs_or_spa_fired():
    alone = fuse([det("A", "spa", 0.6)])[0]
    backed = fuse([det("A", "spa", 0.6), det("A", "chi_square", 0.9), det("A", "ml", 0.8)])[0]
    assert backed["fired_layers"] == ["chi_square", "ml", "spa"] and backed["held_layers"] == []
    assert backed["suspicion"] > alone["suspicion"] and backed["tier"] == "high"


def test_held_layer_still_orders_the_low_tier():
    recs = {r["artifact_id"]: r for r in fuse([det("A", "chi_square", 0.95), det("B", "rs", 0.1)])}
    assert recs["A"]["tier"] == recs["B"]["tier"] == "low"
    assert recs["A"]["rank"] < recs["B"]["rank"]


def test_structural_hit_is_not_affected_by_rule_2b():
    r = fuse([det("A", "structural", 1.0), det("A", "chi_square", 0.9)])[0]
    assert r["tier"] == "high" and "structural" in r["fired_layers"] and r["held_layers"] == ["chi_square"]


def test_rule_2b_can_be_switched_off():
    r = fuse([det("A", "chi_square", 0.9)], supporting_layers=())[0]
    assert r["fired_layers"] == ["chi_square"] and r["suspicion"] == pytest.approx(0.72)
