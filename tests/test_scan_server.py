"""`netsteg scan`: the local upload-and-scan page."""
import io
from pathlib import Path
import json
import threading
import urllib.error
import urllib.request

import numpy as np
import pytest
from PIL import Image

from netsteg.dataset.embed import embed
from netsteg.scan_server import ScanSession, make_handler


def photo_png(seed, n=96):
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:n, 0:n]
    a = np.clip((x * 1.3 + y * 0.7)[..., None] + rng.normal(0, 3, (n, n, 3)) + [0, 25, 50], 0, 255)
    b = io.BytesIO()
    Image.fromarray(a.astype(np.uint8)).save(b, "PNG")
    return b.getvalue()


def test_session_scans_ranks_dedupes_and_rejects(tmp_path):
    s = ScanSession(tmp_path / "s")
    cover = photo_png(1)
    assert "U-000001" in s.scan("clean.png", cover)
    s.scan("hidden.png", embed(photo_png(2), "lsb_replacement", 0.8, seed=3))
    assert "already scanned" in s.scan("again.png", cover)
    with pytest.raises(ValueError):
        s.scan("photo.jpg", b"\xff\xd8\xff\xe0 not a png")
    triage = [json.loads(x) for x in (tmp_path / "s" / "triage.jsonl").read_text().splitlines()]
    assert len(triage) == 2
    html = (tmp_path / "s" / "report.html").read_text()
    assert 'id="drop"' in html and "hidden.png" in html
    # The session survives a restart.
    assert len(ScanSession(tmp_path / "s").artifacts) == 2
    s.reset()
    assert s.artifacts == [] and not list((tmp_path / "s" / "artifacts").iterdir())


def test_http_upload_and_cross_site_refusal(tmp_path):
    from http.server import ThreadingHTTPServer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ScanSession(tmp_path / "s")))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        req = urllib.request.Request(base + "/api/scan", data=photo_png(4), method="POST",
                                     headers={"X-Filename": "a%20b.png"})
        assert "scan as U-000001" in json.loads(urllib.request.urlopen(req).read())["message"]
        page = urllib.request.urlopen(base + "/dashboard").read().decode()
        assert "a b.png" in page
        assert urllib.request.urlopen(base + "/artifacts/U-000001.png").read().startswith(b"\x89PNG")
        with pytest.raises(urllib.error.HTTPError) as e:          # path traversal
            urllib.request.urlopen(base + "/../../etc/passwd")
        assert e.value.code == 404
        bad = urllib.request.Request(base + "/api/reset", data=b"", method="POST",
                                     headers={"Origin": "https://evil.example"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(bad)
        assert e.value.code == 403
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_users_store_hashes_and_checks(tmp_path):
    from netsteg.auth import UserStore

    st = UserStore(tmp_path / "users.json")
    with pytest.raises(ValueError):
        st.add("victor", "short")
    st.add("victor", "correct horse battery")
    raw = (tmp_path / "users.json").read_text()
    assert "correct horse" not in raw                      # only a salted hash is stored
    again = UserStore(tmp_path / "users.json")
    assert again.check("victor", "correct horse battery")
    assert not again.check("victor", "wrong password!")
    assert not again.check("nobody", "correct horse battery")


def test_sign_in_is_required_and_actions_are_attributed(tmp_path):
    import http.cookiejar
    from http.server import ThreadingHTTPServer
    from urllib.parse import urlencode

    from netsteg.auth import UserStore

    users = UserStore(tmp_path / "s" / "users.json")
    from netsteg.auth import Sessions

    users.add("victor", "correct horse battery")
    sess = ScanSession(tmp_path / "s")
    clock = [0.0]                                    # sign-in backoff runs on this clock, not real time
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(sess, users, Sessions(clock=lambda: clock[0])))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    jar = http.cookiejar.CookieJar()
    web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    try:
        assert "Sign in" in web.open(base + "/").read().decode()          # redirected to the login page
        with pytest.raises(urllib.error.HTTPError) as e:
            web.open(urllib.request.Request(base + "/api/scan", data=photo_png(5), method="POST"))
        assert e.value.code == 401
        with pytest.raises(urllib.error.HTTPError) as e:
            web.open(base + "/login", data=urlencode({"user": "victor", "password": "nope-nope"}).encode())
        assert e.value.code == 401
        clock[0] += 1                                # wait out the 1 s backoff after a wrong password
        page = web.open(base + "/login", data=urlencode({"user": "victor", "password": "correct horse battery"}).encode())
        assert 'id="fileInput"' in page.read().decode()
        web.open(urllib.request.Request(base + "/api/scan", data=photo_png(5), method="POST",
                                        headers={"X-Filename": "x.png"}))
        rec = json.loads(web.open(urllib.request.Request(
            base + "/api/decision", method="POST", headers={"Content-Type": "application/json"},
            data=json.dumps({"id": "U-000001", "decision": "escalated", "note": "check"}).encode())).read())
        assert rec["by"] == "victor" and rec["decision"] == "escalated"
        st = json.loads(web.open(base + "/api/state").read())
        assert st["user"] == "victor" and st["decisions"]["U-000001"]["note"] == "check"
        assert sess.artifacts[0]["scanned_by"] == "victor"
        log = [json.loads(x) for x in (tmp_path / "s" / "audit.jsonl").read_text().splitlines()]
        assert [x["action"] for x in log] == ["sign_in_failed", "sign_in", "scan", "decision"]
        web.open(urllib.request.Request(base + "/logout", data=b"", method="POST"))
        with pytest.raises(urllib.error.HTTPError) as e:
            web.open(base + "/api/state")
        assert e.value.code == 401
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_first_account_can_be_created_from_the_page(tmp_path):
    import http.cookiejar
    from http.server import ThreadingHTTPServer
    from urllib.parse import urlencode

    from netsteg.auth import UserStore

    users = UserStore(tmp_path / "s" / "users.json")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(ScanSession(tmp_path / "s"), users))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    try:
        st = json.loads(web.open(base + "/api/state").read())
        assert st["login"] is False and st["can_setup"] is True
        assert "Set up sign-in" in web.open(base + "/").read().decode()
        assert "Set up sign-in" in web.open(base + "/dashboard").read().decode()
        with pytest.raises(urllib.error.HTTPError):          # mismatched confirmation
            web.open(base + "/setup", data=urlencode({"user": "victor", "password": "abcdefgh1",
                                                      "password2": "different1"}).encode())
        page = web.open(base + "/setup", data=urlencode({"user": "victor", "password": "abcdefgh1",
                                                         "password2": "abcdefgh1"}).encode()).read().decode()
        assert 'id="fileInput"' in page
        assert json.loads(web.open(base + "/api/state").read())["user"] == "victor"
        assert UserStore(tmp_path / "s" / "users.json").check("victor", "abcdefgh1")
        # Once an account exists, /setup cannot add another one.
        fresh = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        assert "Sign in" in fresh.open(base + "/setup").read().decode()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_scan_types_run_the_right_layers_and_upgrade(tmp_path):
    s = ScanSession(tmp_path / "s")
    assert s.available_types() == ["quick", "standard"]          # no model loaded: Deep is off
    with pytest.raises(ValueError, match="Deep scan needs"):
        s.scan("a.png", photo_png(8), scan_type="deep")
    with pytest.raises(ValueError, match="unknown scan type"):
        s.scan("a.png", photo_png(8), scan_type="turbo")
    hidden = embed(photo_png(9), "lsb_replacement", 0.8, seed=2)
    assert "Quick scan as U-000001" in s.scan("h.png", hidden, scan_type="quick")
    assert {d["layer"] for d in s.detections} == {"structural"}
    assert "upgraded to a Standard scan" in s.scan("h.png", hidden, scan_type="standard")
    assert {d["layer"] for d in s.detections} == {"structural", "chi_square", "rs", "spa"}
    assert len(s.detections) == 4                                   # structural not run twice
    assert "already scanned" in s.scan("h.png", hidden, scan_type="quick")
    assert s.artifacts[0]["scan_type"] == "standard"
    assert "STANDARD" in (tmp_path / "s" / "report.html").read_text()


def test_sweep_finds_pngs_skips_system_tiny_and_own_folder(tmp_path, monkeypatch):
    import time

    from netsteg.structural_variants import make_variant

    home = tmp_path / "home"
    (home / "Pictures" / "trip").mkdir(parents=True)
    (home / "Library" / "Icons").mkdir(parents=True)
    (home / "Tool.app" / "Contents").mkdir(parents=True)
    (home / ".cache").mkdir()
    (home / "Pictures" / "a.png").write_bytes(photo_png(20))
    (home / "Pictures" / "trip" / "b.PNG").write_bytes(make_variant(photo_png(21), "post_iend"))
    (home / "Pictures" / "tiny.png").write_bytes(photo_png(22, n=16))
    (home / "Pictures" / "notes.txt").write_text("x")
    (home / "Pictures" / "fake.png").write_bytes(b"not really a png")
    for skipped in ("Library/Icons/i.png", "Tool.app/Contents/c.png", ".cache/h.png"):
        (home / skipped).write_bytes(photo_png(23))
    s = ScanSession(home / "scan_session")                       # session inside the swept folder
    # Completion must not be visible before its audit event is persisted.
    from netsteg import auth
    audit_original = auth.audit
    completion_states = []
    def audit_checked(root, user, action, **kwargs):
        if action == "sweep_done":
            completion_states.append(s.sweep_state["running"])
        return audit_original(root, user, action, **kwargs)
    monkeypatch.setattr(auth, "audit", audit_checked)
    s.sweep_start(str(home), "quick", user="victor")
    for _ in range(100):
        if not s.sweep_state["running"]:
            break
        time.sleep(0.05)
    st = s.sweep_state
    assert not st["running"] and st["scanned"] == 2 and st["skipped_small"] == 1
    assert sorted(a["filename"] for a in s.artifacts) == ["a.png", "b.PNG"]
    assert st["high"] == 1                                       # the post-IEND payload
    assert all(a["protocol"] == "disk" and a["scan_type"] == "quick" for a in s.artifacts)
    with pytest.raises(ValueError):
        s.sweep_start(str(tmp_path / "nope"), "quick")
    log = (home / "scan_session" / "audit.jsonl").read_text()
    assert "sweep_start" in log and "sweep_done" in log
    assert completion_states == [True]


def test_landing_file_report_search_and_rescan(tmp_path):
    import hashlib as _h
    from http.server import ThreadingHTTPServer

    sess = ScanSession(tmp_path / "s")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(sess))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    hidden = embed(photo_png(30), "lsb_replacement", 0.8, seed=4)
    sha = _h.sha256(hidden).hexdigest()
    try:
        home = urllib.request.urlopen(base + "/").read().decode()
        assert "Choose file" in home and "SEARCH" in home and "FOLDER" in home
        req = urllib.request.Request(base + "/api/scan", data=hidden, method="POST",
                                     headers={"X-Filename": "evil.png", "X-Scan-Type": "quick"})
        r = json.loads(urllib.request.urlopen(req).read())
        assert r["report"] == f"/file/{sha}"
        page = urllib.request.urlopen(base + r["report"]).read().decode()
        assert "evil.png" in page and "DETECTION" in page and "Not run" in page and "Rescan (Standard)" in page
        md5 = _h.md5(hidden).hexdigest()
        assert urllib.request.urlopen(base + f"/search?q={md5}").geturl().endswith(f"/file/{sha}")
        assert "1 result" in urllib.request.urlopen(base + "/search?q=evil").read().decode()
        assert "No matches" in urllib.request.urlopen(base + "/search?q=nothing-here").read().decode()
        resc = urllib.request.Request(base + "/api/rescan", method="POST", headers={"Content-Type": "application/json"},
                                      data=json.dumps({"id": "U-000001", "scan_type": "standard"}).encode())
        assert "upgraded" in json.loads(urllib.request.urlopen(resc).read())["message"]
        rep = json.loads(urllib.request.urlopen(base + f"/file/{sha}.json").read())
        assert rep["hashes"]["md5"] == md5 and rep["triage"]["tier"] in ("high", "medium")
        assert any(L["key"] == "rs" and L["ran"] for L in rep["layers"])
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(base + "/file/" + "0" * 64)
        assert e.value.code == 404
        assert "Full report" in urllib.request.urlopen(base + "/dashboard").read().decode()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_signup_support_favicon_and_themes(tmp_path):
    import http.cookiejar
    from http.server import ThreadingHTTPServer
    from urllib.parse import urlencode

    from netsteg.auth import UserStore

    users = UserStore(tmp_path / "s" / "users.json")
    from netsteg.auth import Sessions

    users.add("admin", "correct horse battery", role="admin")
    sess = ScanSession(tmp_path / "s")
    clock = [0.0]
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(sess, users, Sessions(clock=lambda: clock[0]),
                                                               allow_signup=True))       # off by default
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    try:
        login = web.open(base + "/login").read().decode()
        assert "Create an account" in login and 'data-theme-set="night"' in login
        assert urllib.request.urlopen(base + "/favicon.svg").read().startswith(b"<svg")
        support = urllib.request.urlopen(base + "/support").read().decode()       # no sign-in needed
        assert "How can we help?" in support and "issues/new" in support and "Sign-in: on" in support
        with pytest.raises(urllib.error.HTTPError):                               # name taken
            web.open(base + "/signup", data=urlencode({"user": "admin", "password": "abcdefgh1",
                                                       "password2": "abcdefgh1"}).encode())
        clock[0] += 1                                # a taken name counts as a probe: 1 s backoff
        page = web.open(base + "/signup", data=urlencode({"user": "owen", "password": "abcdefgh1",
                                                          "password2": "abcdefgh1"}).encode()).read().decode()
        assert "Choose file" in page and "owen" in page
        assert UserStore(tmp_path / "s" / "users.json").users["owen"]["role"] == "analyst"
        assert "account_created" in (tmp_path / "s" / "audit.jsonl").read_text()
        dash = web.open(base + "/dashboard").read().decode()
        assert 'data-theme="night"' in dash and "nsl-ring" in dash                 # themes + repo logo
    finally:
        httpd.shutdown()
        httpd.server_close()

    off = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(sess, users, allow_signup=False))
    threading.Thread(target=off.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{off.server_address[1]}"
    try:
        page = urllib.request.urlopen(base + "/signup").read().decode()             # redirected to sign-in
        assert "Create an account" not in page and "netsteg users add" in page
    finally:
        off.shutdown()
        off.server_close()


def test_file_report_has_verdict_tab_and_json(tmp_path):
    import hashlib as _h
    from http.server import ThreadingHTTPServer

    from netsteg.structural_variants import make_variant

    sess = ScanSession(tmp_path / "s")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(sess))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    data = make_variant(photo_png(40), "post_iend")
    try:
        urllib.request.urlopen(urllib.request.Request(base + "/api/scan", data=data, method="POST",
                                                      headers={"X-Filename": "x.png", "X-Scan-Type": "quick"}))
        sha = _h.sha256(data).hexdigest()
        page = urllib.request.urlopen(base + f"/file/{sha}").read().decode()
        assert 'data-tab="verdict"' in page and "Hidden data likely" in page and "Decisive" in page
        v = json.loads(urllib.request.urlopen(base + f"/file/{sha}.json").read())["verdict"]
        assert v["tone"] == "high" and v["estimated_hidden_bytes"] > 0
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_sweep_skips_netsteg_generated_folders(tmp_path):
    from netsteg.scan_server import ScanSession, is_generated
    home = tmp_path / "home"
    (home / "photos").mkdir(parents=True)
    (home / "NetSteg-Triage" / "demo_run" / "train").mkdir(parents=True)
    (home / "NetSteg-Triage" / "results" / "bossbase" / "work").mkdir(parents=True)
    ds = home / "data" / "dataset"
    ds.mkdir(parents=True)
    (ds / "dataset_summary.json").write_text("{}")
    assert is_generated(home / "NetSteg-Triage" / "demo_run") and is_generated(ds)
    assert is_generated(home / "NetSteg-Triage" / "results" / "bossbase" / "work")
    assert not is_generated(home / "photos")
    s = ScanSession(tmp_path / "s")
    s.sweep_state = {"folders": 0}
    seen = [p.parent.name for p in s._walk(home, False)]
    assert s.sweep_state.get("skipped_generated") == 3 and seen == []
