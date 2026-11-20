"""The audit chain must survive someone who can edit the case folder.

A plain SHA-256 chain proves nothing against that person: they edit an entry and recompute
every hash after it with the published formula. Each link is therefore an HMAC-SHA256 under a
per-install key kept outside the case folder (``$NETSTEG_HOME/audit.key``, default
``~/.netsteg``). The tests below play the attacker with only the case folder in hand.

The autouse fixture in tests/conftest.py points NETSTEG_HOME at a fresh temporary folder, so no
test reads or writes the developer's real key.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys

import pytest

from netsteg import auth, cli

GENESIS = "0" * 64


def _plain_rechain(lines: list[str], start: int = 0) -> list[str]:
    """What an attacker without the key can do: keep ``lines[:start]`` and recompute a plain SHA-256
    chain from entry ``start`` on, using the published formula."""
    out = list(lines[:start])
    prev = json.loads(lines[start - 1])["hash"] if start else GENESIS
    for line in lines[start:]:
        rec = json.loads(line)
        body = {k: v for k, v in rec.items() if k not in ("prev", "hash")}
        rec["prev"] = prev
        rec["hash"] = hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()
        prev = rec["hash"]
        out.append(json.dumps(rec))
    return out


def _case(tmp_path, n=4):
    case = tmp_path / "case"
    case.mkdir()
    for i in range(n):
        auth.audit(case, "victor", "decision", artifact_id=f"U-{i}", decision="escalated")
    return case


def test_edit_one_entry_and_recompute_plain_hashes_is_caught_at_that_entry(tmp_path):
    case = _case(tmp_path)
    log = case / "audit.jsonl"
    lines = log.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["decision"] = "dismissed"                       # the attacker's edit
    lines[1] = json.dumps(rec)
    log.write_text("\n".join(_plain_rechain(lines, start=1)) + "\n")
    v = auth.verify_audit(case)
    assert not v["ok"] and v["status"] == "broken"
    assert v["broken_at"] == 2, v


def test_edit_and_rekey_with_a_fresh_key_is_caught(tmp_path):
    """Rebuilding the whole chain under the attacker's own key fails on this install's key."""
    case = _case(tmp_path)
    log = case / "audit.jsonl"
    lines = log.read_text().splitlines()
    good_key = auth.audit_key_path().read_bytes()
    os.environ["NETSTEG_HOME"] = str(tmp_path / "attacker")
    auth._KEYS.clear()
    rec = json.loads(lines[0])
    rec["user"] = "mallory"
    log.write_text("")
    for r in [rec] + [json.loads(x) for x in lines[1:]]:
        auth.audit(case, r["user"], r["action"], **{k: v for k, v in r.items()
                                                     if k not in ("time", "user", "action", "prev", "hash", "mac", "kid")})
    assert auth.audit_key_path().read_bytes() != good_key
    v = auth.verify_audit(case, key=good_key)
    assert not v["ok"] and v["broken_at"] == 1 and "key" in v["reason"]


def test_delete_last_entry_is_caught_by_the_anchor(tmp_path):
    case = _case(tmp_path)
    anchor = auth.verify_audit(case)["head"]
    log = case / "audit.jsonl"
    lines = log.read_text().splitlines()
    log.write_text("\n".join(lines[:-1]) + "\n")
    assert auth.verify_audit(case)["ok"]                # without an anchor a truncated chain still links up
    v = auth.verify_audit(case, anchor=anchor)
    assert not v["ok"] and v["status"] == "anchor_missing" and "anchor" in v["reason"]


def test_anchor_noted_earlier_still_verifies_after_more_entries(tmp_path):
    case = _case(tmp_path)
    anchor = auth.verify_audit(case)["head"]
    auth.audit(case, "victor", "case_report")
    v = auth.verify_audit(case, anchor=anchor.upper() + "  ")
    assert v["ok"] and v["anchor"]["found_at"] == 4 and v["anchor"]["after"] == 1


def test_wrong_key_fails(tmp_path):
    case = _case(tmp_path)
    v = auth.verify_audit(case, key=b"\x01" * 32)
    assert not v["ok"] and v["broken_at"] == 1 and "key" in v["reason"]


def test_unkeyed_chain_from_before_this_change_is_readable_and_labelled(tmp_path):
    case = tmp_path / "old"
    case.mkdir()
    lines = [json.dumps({"time": "2026-11-01T00:00:00+00:00", "user": "u", "action": a}) for a in ("login", "scan")]
    (case / "audit.jsonl").write_text("\n".join(_plain_rechain(lines)) + "\n")
    v = auth.verify_audit(case)
    assert v["status"] == "unkeyed" and not v["ok"] and v["broken_at"] is None
    assert v["unkeyed"] == 2 and v["keyed"] == 0 and v["head"] != GENESIS


def test_old_case_continued_after_upgrade_protects_its_unkeyed_prefix(tmp_path):
    case = tmp_path / "old"
    case.mkdir()
    lines = [json.dumps({"time": "t", "user": "u", "action": a}) for a in ("login", "scan")]
    (case / "audit.jsonl").write_text("\n".join(_plain_rechain(lines)) + "\n")
    auth.audit(case, "u", "decision")
    v = auth.verify_audit(case)
    assert v["ok"] and v["status"] == "ok" and v["unkeyed"] == 2 and v["keyed"] == 1
    # rewriting the unkeyed prefix (and its plain hashes) breaks the first keyed link
    log = case / "audit.jsonl"
    cur = log.read_text().splitlines()
    first = json.loads(cur[0])
    first["user"] = "mallory"
    log.write_text("\n".join(_plain_rechain([json.dumps(first), cur[1]]) + [cur[2]]) + "\n")
    v = auth.verify_audit(case)
    assert not v["ok"] and v["broken_at"] == 3


def test_downgrading_keyed_entries_to_plain_is_caught(tmp_path):
    case = _case(tmp_path)
    log = case / "audit.jsonl"
    lines = log.read_text().splitlines()
    # convert only the last entry to a plain link: an unkeyed entry after keyed ones
    last = json.loads(lines[-1])
    last.pop("mac", None)
    last.pop("kid", None)
    prev = json.loads(lines[-2])["hash"]
    body = {k: v for k, v in last.items() if k not in ("prev", "hash")}
    last["hash"] = hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()
    log.write_text("\n".join(lines[:-1] + [json.dumps(last)]) + "\n")
    v = auth.verify_audit(case)
    assert not v["ok"] and v["broken_at"] == 4
    # converting every entry yields an "older unkeyed chain", never OK, and the anchor no longer matches
    anchor = json.loads(lines[-1])["hash"]
    stripped = []
    for x in lines:
        r = json.loads(x)
        r.pop("mac", None)
        r.pop("kid", None)
        stripped.append(json.dumps(r))
    log.write_text("\n".join(_plain_rechain(stripped)) + "\n")
    assert auth.verify_audit(case)["status"] == "unkeyed"
    assert auth.verify_audit(case, anchor=anchor)["status"] == "anchor_missing"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_key_lives_outside_the_case_with_mode_0600(tmp_path):
    case = _case(tmp_path, n=1)
    key = auth.audit_key_path()
    assert key.is_file() and case not in key.parents
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert stat.S_IMODE(key.parent.stat().st_mode) == 0o700
    raw = key.read_bytes()
    assert len(raw) == 32
    for f in case.rglob("*"):
        if f.is_file():
            data = f.read_bytes()
            assert raw not in data and raw.hex().encode() not in data


def test_key_is_created_once_and_reused(tmp_path):
    _case(tmp_path, n=1)
    k1 = auth.audit_key_path().read_bytes()
    auth._KEYS.clear()                                   # as a new process would
    (tmp_path / "again").mkdir()
    _case(tmp_path / "again", n=1)
    assert auth.audit_key_path().read_bytes() == k1


def test_a_key_file_of_the_wrong_size_is_refused(tmp_path):
    auth.audit_key_path().parent.mkdir(parents=True, exist_ok=True)
    auth.audit_key_path().write_bytes(b"short")
    with pytest.raises(ValueError, match="audit key"):
        auth.audit(tmp_path, "u", "login")


# ---- netsteg audit verify <case>
def test_cli_verify_ok_prints_the_head_and_exits_0(tmp_path, capsys):
    case = _case(tmp_path)
    head = auth.verify_audit(case)["head"]
    assert cli.main(["audit", "verify", str(case)]) == 0
    out = capsys.readouterr().out
    assert "OK" in out and head in out
    assert auth.audit_key_path().read_bytes().hex() not in out


def test_cli_verify_reports_the_first_broken_entry_and_exits_1(tmp_path, capsys):
    case = _case(tmp_path)
    log = case / "audit.jsonl"
    lines = log.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["user"] = "mallory"
    log.write_text("\n".join(_plain_rechain(lines[:2] + [json.dumps(rec)] + lines[3:], start=2)) + "\n")
    assert cli.main(["audit", "verify", str(case)]) == 1
    out = capsys.readouterr().out
    assert "BROKEN at entry 3 of 4" in out


def test_cli_verify_with_anchor_catches_a_deleted_last_entry(tmp_path, capsys):
    case = _case(tmp_path)
    anchor = auth.verify_audit(case)["head"]
    log = case / "audit.jsonl"
    log.write_text("\n".join(log.read_text().splitlines()[:-1]) + "\n")
    assert cli.main(["audit", "verify", str(case), "--anchor", anchor]) == 1
    assert "anchor" in capsys.readouterr().out.lower()


def test_cli_verify_labels_an_older_unkeyed_chain_and_exits_2(tmp_path, capsys):
    case = tmp_path / "old"
    case.mkdir()
    (case / "audit.jsonl").write_text(_plain_rechain([json.dumps({"time": "t", "user": "u", "action": "login"})])[0] + "\n")
    assert cli.main(["audit", "verify", str(case)]) == 2
    assert "older unkeyed chain" in capsys.readouterr().out.lower()


def test_cli_verify_with_a_copied_key_file(tmp_path, capsys):
    case = _case(tmp_path)
    other = tmp_path / "other.key"
    other.write_bytes(b"\x02" * 32)
    assert cli.main(["audit", "verify", str(case), "--key", str(other)]) == 1
    assert "key" in capsys.readouterr().out


# ---- the head is shown where an analyst can copy it
def test_case_report_and_footer_show_the_chain_head(tmp_path, serve):
    import urllib.request

    from netsteg.scan_server import ScanSession, make_handler
    s = ScanSession(tmp_path / "s")
    base = serve(make_handler(s))
    auth.audit(s.root, "victor", "scan")
    home = urllib.request.urlopen(base + "/").read().decode()
    head = auth.audit_head(s.root)
    assert f"Audit chain head {head}" in home                  # footer on every portal page
    case = urllib.request.urlopen(base + "/case").read().decode()   # viewing it adds a case_report entry
    v = auth.verify_audit(s.root)
    assert v["ok"] and "Audit chain intact." in case and v["head"] in case
    assert "--anchor" in case


def test_case_report_labels_an_older_unkeyed_chain(tmp_path, serve):
    import urllib.request

    from netsteg.scan_server import ScanSession, make_handler
    s = ScanSession(tmp_path / "s")
    lines = [json.dumps({"time": "t", "user": "u", "action": "login"})]
    (s.root / "audit.jsonl").write_text(_plain_rechain(lines)[0] + "\n")
    v = auth.verify_audit(s.root)
    assert v["status"] == "unkeyed"
    # the page itself appends a keyed case_report entry, which then protects the old prefix
    case = urllib.request.urlopen(serve(make_handler(s)) + "/case").read().decode()
    assert "Audit chain intact." in case and "before keyed chaining" in case


def test_case_template_unkeyed_and_broken_wording(tmp_path):
    from netsteg import web_pages as wp
    from netsteg.scan_server import ScanSession
    s = ScanSession(tmp_path / "s")
    (s.root / "audit.jsonl").write_text(_plain_rechain([json.dumps({"time": "t", "user": "u", "action": "login"})])[0] + "\n")
    ctx = s.case_context()
    assert ctx["chain"]["status"] == "unkeyed"
    page = wp.render(wp.CASE, active="case", prepared_by="u", generated="now", **ctx)
    assert "Older unkeyed chain." in page and 'class="chain warn"' in page and ctx["chain"]["head"] in page
    ctx["chain"] = {**ctx["chain"], "ok": False, "status": "broken", "broken_at": 1, "reason": "contents were changed"}
    page = wp.render(wp.CASE, active="case", prepared_by="u", generated="now", **ctx)
    assert "Audit chain broken at entry 1:" in page and "Chain head" not in page


def test_entry_larger_than_the_tail_window_keeps_the_chain(tmp_path):
    # _last_hash read only the last 64 KB: after a 100 KB entry it found no complete line,
    # started the next entry from the genesis hash, and the chain was broken by NetSteg itself.
    from netsteg import auth
    auth.audit(tmp_path, "victor", "first")
    auth.audit(tmp_path, "victor", "big", note="x" * 100_000)
    big_hash = auth.audit_head(tmp_path)
    auth.audit(tmp_path, "victor", "after")
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert json.loads(lines[-1])["prev"] == big_hash
    assert auth.verify_audit(tmp_path)["status"] == "ok"


def test_last_hash_skips_a_cut_off_final_line(tmp_path):
    from netsteg import auth
    auth.audit(tmp_path, "victor", "big", note="y" * 150_000)
    head = json.loads((tmp_path / "audit.jsonl").read_text().splitlines()[-1])["hash"]
    with open(tmp_path / "audit.jsonl", "ab") as f:
        f.write(b'{"time": "cut off by a crash')
    assert auth.audit_head(tmp_path) == head
