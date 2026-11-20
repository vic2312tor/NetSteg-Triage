"""Tamper-evident audit log, network view, detection limits and the evaluation page."""
import json
import threading
import urllib.request

from netsteg import auth
from netsteg.scan_server import ScanSession, make_handler
from netsteg.verdict import host_of, is_internal
from test_forensics import photo


def test_audit_chain_detects_edit_delete_and_reorder(tmp_path):
    for i in range(4):
        auth.audit(tmp_path, "victor", "decision", artifact_id=f"U-{i}")
    v = auth.verify_audit(tmp_path)
    assert v["ok"] and v["chained"] == 4 and v["head"] != auth.GENESIS
    log = tmp_path / "audit.jsonl"
    good = log.read_text().splitlines()

    edited = [json.loads(x) for x in good]
    edited[1]["user"] = "mallory"
    log.write_text("\n".join(json.dumps(r) for r in edited) + "\n")
    v = auth.verify_audit(tmp_path)
    assert not v["ok"] and v["broken_at"] == 2 and "changed" in v["reason"]

    log.write_text("\n".join(good[:1] + good[2:]) + "\n")            # delete line 2
    assert auth.verify_audit(tmp_path)["broken_at"] == 2
    log.write_text("\n".join([good[0], good[2], good[1], good[3]]) + "\n")
    assert not auth.verify_audit(tmp_path)["ok"]


def test_audit_chain_accepts_legacy_prefix(tmp_path):
    (tmp_path / "audit.jsonl").write_text(json.dumps({"time": "t", "user": "u", "action": "login"}) + "\n")
    auth.audit(tmp_path, "u", "scan")
    v = auth.verify_audit(tmp_path)
    assert v["ok"] and v["legacy"] == 1 and v["chained"] == 1


def test_internal_addresses():
    assert host_of("10.0.0.5:80") == "10.0.0.5" and host_of("[fe80::1]:443") == "fe80::1"
    assert is_internal("192.168.1.2:5") and is_internal("198.51.100.7:80") is False
    assert is_internal("local file") is None


def test_network_context_groups_flows(tmp_path):
    s = ScanSession(tmp_path / "s")
    s.scan("up.png", photo(1))                                     # an upload: no network flow
    s.artifacts.append({**s.artifacts[0], "artifact_id": "U-9", "sha256": "f" * 64, "protocol": "ftp",
                        "src": "10.0.0.5:5000", "dst": "203.0.113.9:21"})
    s.render()
    n = s.network_context()
    assert [h["ip"] for h in n["hosts"]] == ["10.0.0.5", "203.0.113.9"]
    e = n["edges"][0]
    assert e["outbound"] and e["proto"] == "FTP" and len(e["images"]) == 1


def test_limits_evaluation_network_and_case_pages(tmp_path, results_root):
    from http.server import ThreadingHTTPServer
    s = ScanSession(tmp_path / "s")
    s.scan("a.png", photo(5, 128))
    sha = s.artifacts[0]["sha256"]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        lim = json.loads(urllib.request.urlopen(f"{base}/file/{sha}/limits").read())
        rep = next(x for x in lim["series"] if x["method"] == "lsb_replacement")
        assert len(rep["points"]) == len(lim["rates"]) and rep["points"][-1]["tier"] != "low"
        assert rep["points"][-1]["suspicion"] > rep["points"][0]["suspicion"]
        assert 'data-tab="limits"' in urllib.request.urlopen(f"{base}/file/{sha}").read().decode()
        ev = urllib.request.urlopen(base + "/evaluation").read().decode()
        assert all(f"RQ{i}" in ev for i in range(1, 6))
        assert "No network flows yet" in urllib.request.urlopen(base + "/network").read().decode()
        case = urllib.request.urlopen(base + "/case").read().decode()
        assert "Audit chain intact" in case
        assert json.loads(urllib.request.urlopen(base + "/api/audit/verify").read())["ok"]
    finally:
        httpd.shutdown()
        httpd.server_close()
