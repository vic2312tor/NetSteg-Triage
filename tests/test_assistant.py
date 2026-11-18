"""The offline assistant: file recognition, intents, grounding in session data, API route."""
import json
import threading
import urllib.request

from netsteg.assistant import Assistant
from netsteg.scan_server import ScanSession, make_handler
from test_forensics import photo, zip_after_iend


def session(tmp_path):
    s = ScanSession(tmp_path / "s")
    s.scan("holiday.png", photo(3))
    s.scan("quarterly_chart.png", zip_after_iend())
    return s


def test_recognises_files_by_name_id_rank_hash_and_context(tmp_path):
    s = session(tmp_path)
    A = Assistant(s)
    zipa = next(a for a in s.artifacts if a["filename"] == "quarterly_chart.png")
    assert A.find("why is quarterly_chart flagged") is zipa
    assert A.find(f"explain {zipa['artifact_id'].lower()}") is zipa
    assert A.find(f"look at {zipa['sha256'][:10]}") is zipa
    assert A.find("explain #1") is zipa                    # the structural hit ranks first
    assert A.find("why was this flagged?", ctx_sha=zipa["sha256"]) is zipa
    assert A.find("what did you find") is None


def test_answers_are_grounded(tmp_path):
    s = session(tmp_path)
    A = Assistant(s)
    r = A.ask("what is hidden in quarterly_chart?")
    assert r["intent"] == "file_payload" and "secret_plan.txt" in r["answer"] and r["links"][0]["href"].endswith("#payload")
    r = A.ask("why is quarterly_chart high")
    assert r["intent"] == "file_explain" and "High" in r["answer"] and "T1027.003" in r["answer"]
    assert A.ask("what did you find?")["intent"] == "overview"
    assert "2" in A.ask("what did you find?")["answer"]
    assert A.ask("what should I look at first")["intent"] == "first"
    assert A.ask("any hidden files?")["intent"] == "payloads"
    assert A.ask("did anything leave the network")["intent"] == "network"
    assert A.ask("how do I add MFA?")["intent"] == "howto"
    assert "Rule 2b" in A.ask("what is rule 2b")["answer"]
    assert "0.8%" in A.ask("how accurate is it?")["answer"]
    assert A.ask("is the audit log intact?")["intent"] == "audit"
    u = A.ask("purple elephants")
    assert u["intent"] == "unknown" and u["suggest"]


def test_empty_session_and_api(tmp_path):
    from http.server import ThreadingHTTPServer
    s = ScanSession(tmp_path / "e")
    assert "Nothing has been scanned" in Assistant(s).ask("what did you find?")["answer"]
    s.scan("quarterly_chart.png", zip_after_iend())
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        req = urllib.request.Request(base + "/api/assistant", data=json.dumps({"q": "what is hidden in it", "sha": s.artifacts[0]["sha256"]}).encode(),
                                     headers={"Content-Type": "application/json"})
        r = json.loads(urllib.request.urlopen(req).read())
        assert "secret_plan.txt" in r["answer"]
        assert 'id="nsaFab"' in urllib.request.urlopen(base + "/").read().decode()
        assert "assistant_query" in (tmp_path / "e" / "audit.jsonl").read_text()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_downloads_page_and_source_zip(tmp_path):
    import zipfile as zf
    from http.server import ThreadingHTTPServer

    from netsteg import __version__, releases
    assert releases.current()["version"] == __version__          # every version has a changelog entry
    s = ScanSession(tmp_path / "d")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        page = urllib.request.urlopen(base + "/downloads").read().decode()
        assert f"Running v{__version__}" in page and "v0.9-demo" in page and "Install on another computer" in page
        r = urllib.request.urlopen(base + "/downloads/source.zip")
        assert f"NetSteg-Triage-{__version__}.zip" in r.headers["Content-Disposition"]
        import io
        names = zf.ZipFile(io.BytesIO(r.read())).namelist()
        assert any(n.endswith("src/netsteg/scan_server.py") for n in names)
        assert not any(n.endswith((".pcap", ".joblib", "users.json", "audit.jsonl")) for n in names)
        assert "source_download" in (tmp_path / "d" / "audit.jsonl").read_text()
    finally:
        httpd.shutdown()
        httpd.server_close()
