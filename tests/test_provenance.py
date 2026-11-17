"""Tests for manifest reconciliation and per-artifact provenance (T-020)."""
import hashlib
import json

import pytest

from netsteg.extraction.provenance import (
    load_manifest,
    match_manifest,
    reconcile,
    score_against_manifest,
)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# Three "images" by content; their hashes are the join key.
SHA_A, SHA_B, SHA_C = _sha(b"alpha"), _sha(b"bravo"), _sha(b"charlie")


def _manifest_csv(tmp_path):
    p = tmp_path / "manifest.csv"
    p.write_text(
        "image_id,cover_id,method,payload_bpp,label,split,protocol,sha256\n"
        f"img_a,cov_a,lsb_replacement,0.20,1,train,http,{SHA_A}\n"
        f"img_b,cov_b,cover,,0,test,http,{SHA_B}\n"
        f"img_c,cov_c,lsb_matching,0.10,1,train,smtp,{SHA_C}\n"
    )
    return p


def _records(*shas):
    return [{"artifact_id": f"A-{i:06d}", "protocol": "http", "sha256": s}
            for i, s in enumerate(shas, start=1)]


def test_load_manifest_csv_coerces_types(tmp_path):
    rows = load_manifest(_manifest_csv(tmp_path))
    assert rows[0]["label"] == 1 and isinstance(rows[0]["label"], int)
    assert rows[0]["payload_bpp"] == pytest.approx(0.20)
    assert rows[1]["payload_bpp"] in (None, "")  # empty stays empty, not 0.0


def test_load_manifest_jsonl(tmp_path):
    p = tmp_path / "m.jsonl"
    p.write_text(json.dumps({"image_id": "x", "sha256": SHA_A.upper(), "label": 1}) + "\n")
    rows = load_manifest(p)
    assert rows[0]["sha256"] == SHA_A          # lower-cased on load
    assert rows[0]["label"] == 1


def test_load_manifest_requires_keys(tmp_path):
    p = tmp_path / "bad.csv"
    p.write_text("image_id,notes\nfoo,bar\n")
    with pytest.raises(ValueError):
        load_manifest(p)


def test_reconcile_recovered_missed_spurious():
    rows = load_manifest_rows()
    # recovered A and C exactly, plus one artifact not in the manifest (spurious)
    records = _records(SHA_A, SHA_C, _sha(b"noise"))
    rec = reconcile(records, rows)
    assert rec["sent"] == 3
    assert rec["recovered"] == 2
    assert set(rec["exact"]) == {"img_a", "img_c"}
    assert rec["missed"] == ["img_b"]
    assert rec["spurious"] == ["A-000003"]
    assert rec["recovery_rate"] == pytest.approx(2 / 3, abs=1e-4)


def load_manifest_rows():
    return [
        {"image_id": "img_a", "sha256": SHA_A, "label": 1},
        {"image_id": "img_b", "sha256": SHA_B, "label": 0},
        {"image_id": "img_c", "sha256": SHA_C, "label": 1},
    ]


def test_match_manifest_tags_each_artifact(tmp_path):
    records = _records(SHA_A, _sha(b"noise"))
    rec = match_manifest(records, _manifest_csv(tmp_path))
    hit, miss = records
    assert hit["manifest_match"]["matched"] is True
    assert hit["manifest_match"]["image_id"] == "img_a"
    assert hit["manifest_match"]["label"] == 1
    assert hit["manifest_match"]["method"] == "lsb_replacement"
    assert miss["manifest_match"] == {"matched": False}
    assert rec["recovery_rate"] == pytest.approx(1 / 3, abs=1e-4)


def test_duplicate_recoveries_reported():
    rows = load_manifest_rows()
    records = _records(SHA_A, SHA_A)   # same image carved twice
    rec = reconcile(records, rows)
    assert rec["recovered"] == 1       # counts the manifest image once
    assert set(rec["duplicate_recoveries"]) == {"A-000001", "A-000002"}


def test_transfer_log_limits_to_sent(tmp_path):
    manifest = _manifest_csv(tmp_path)
    log = tmp_path / "transfer.csv"
    log.write_text("image_id,status\nimg_a,ok\nimg_b,failed\nimg_c,ok\n")
    # img_b failed to send, so a clean run that misses it should not be penalised.
    records = _records(SHA_A, SHA_C)
    rec = match_manifest(records, manifest, transfer_log=log)
    assert rec["sent"] == 2
    assert rec["missed"] == []
    assert rec["recovery_rate"] == pytest.approx(1.0)


def test_score_against_manifest_backcompat_shape(tmp_path):
    manifest = _manifest_csv(tmp_path)
    records = _records(SHA_A)           # only the http image img_a recovered
    sc = score_against_manifest(records, manifest, protocol="http")
    assert sc == {"sent": 2, "exact": 1, "missed": ["img_b"], "spurious": []}
    assert isinstance(sc["exact"], int)
