"""Portal issue 4: the admin role. ``setup`` makes "admin" and sign-up makes "analyst", but on main nothing
checked it: any analyst who signed themselves up could wipe the case (``/api/reset``) or sweep the disk.
"""
import json
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from urllib.parse import urlencode

import pytest

from _portal import portal

PW = "correct horse battery"


class Web:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def login(self, name):
        self.op.open(self.base + "/login", data=urlencode({"user": name, "password": PW}).encode(), timeout=10)
        return self

    def get(self, path):
        return self.op.open(self.base + path, timeout=10).read().decode()

    def post(self, path, obj=None):
        req = urllib.request.Request(self.base + path, data=json.dumps(obj or {}).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            r = self.op.open(req, timeout=10)
            return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")


@pytest.fixture
def two_users(tmp_path):
    from netsteg.auth import UserStore

    users = UserStore(tmp_path / "s" / "users.json")
    users.add("boss", PW, role="admin")
    users.add("ana", PW, role="analyst")
    return users


ADMIN_ONLY = [("/api/reset", {}), ("/api/sweep", {"path": "~/nowhere-netsteg-test"}), ("/api/sweep/cancel", {})]


@pytest.mark.parametrize("path,body", ADMIN_ONLY)
def test_analyst_is_refused_admin_actions(tmp_path, two_users, path, body):
    with portal(tmp_path / "s", two_users) as (port, s, _h):
        keep = tmp_path / "s" / "artifacts" / "keep.png"
        keep.write_bytes(b"x")
        code, j = Web(port).login("ana").post(path, body)
        assert code == 403, (code, j)
        assert "administrator" in j["error"]
        assert keep.exists() and not s.sweep_state.get("running")
    log = [json.loads(x) for x in (tmp_path / "s" / "audit.jsonl").read_text().splitlines()]
    denied = [x for x in log if x["action"] == "denied"]
    assert denied and denied[-1]["user"] == "ana" and denied[-1]["request"] == path


def test_admin_may_reset_and_sees_controls(tmp_path, two_users):
    with portal(tmp_path / "s", two_users) as (port, _s, _h):
        boss = Web(port).login("boss")
        assert boss.post("/api/sweep/cancel")[0] == 200
        assert boss.post("/api/reset")[0] == 200
        st = json.loads(boss.get("/api/state"))
        assert st["role"] == "admin" and st["admin"] is True
        assert 'data-tab="folder"' in boss.get("/")
        ana = Web(port).login("ana")
        st = json.loads(ana.get("/api/state"))
        assert st["role"] == "analyst" and st["admin"] is False
        home = ana.get("/")
        assert 'data-tab="folder"' not in home and 'id="sweepGo"' not in home
        assert 'id="clearAll"' in ana.get("/dashboard")      # static report: hidden by script from /api/state


def test_no_accounts_changes_nothing(tmp_path):
    with portal(tmp_path / "s") as (port, _s, _h):
        web = Web(port)
        assert web.post("/api/sweep/cancel")[0] == 200
        assert web.post("/api/reset")[0] == 200
        assert json.loads(web.get("/api/state"))["admin"] is True
        assert 'data-tab="folder"' in web.get("/")


def test_cli_role_command(tmp_path, two_users, capsys):
    from netsteg.auth import UserStore
    from netsteg.cli import main

    work = str(tmp_path / "s")
    assert main(["users", "role", "ana", "admin", "--work", work]) == 0
    assert UserStore(tmp_path / "s" / "users.json").users["ana"]["role"] == "admin"
    assert main(["users", "role", "ana", "analyst", "--work", work]) == 0
    assert UserStore(tmp_path / "s" / "users.json").users["ana"]["role"] == "analyst"
    assert main(["users", "role", "ana", "root", "--work", work]) == 2
    assert main(["users", "role", "nobody", "admin", "--work", work]) == 2
    assert main(["users", "role", "ana", "--work", work]) == 2
    assert "admin|analyst" in capsys.readouterr().err


def test_password_reset_keeps_role_and_first_cli_account_is_admin(tmp_path, monkeypatch):
    import io

    from netsteg.auth import UserStore
    from netsteg.cli import main

    work = str(tmp_path / "w")
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    main(["users", "add", "first", "--work", work, "--password-stdin"])
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    main(["users", "add", "second", "--work", work, "--password-stdin"])
    monkeypatch.setattr("sys.stdin", io.StringIO("another password\n"))
    main(["users", "add", "first", "--work", work, "--password-stdin"])     # password reset
    u = UserStore(tmp_path / "w" / "users.json").users
    assert u["first"]["role"] == "admin" and u["second"]["role"] == "analyst"


def test_demo_portal_keeps_the_copied_role(tmp_path, monkeypatch):
    from netsteg.auth import UserStore
    from netsteg.demo.run import prepare_portal

    monkeypatch.chdir(tmp_path)
    src = UserStore(tmp_path / "scan_session" / "users.json")
    src.add("boss", PW, role="admin")
    src.add("ana", PW, role="analyst")
    cap = tmp_path / "demo_run" / "capture"
    cap.mkdir(parents=True)
    (cap / "demo_traffic.pcap").write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
    portal_dir = prepare_portal(tmp_path / "demo_run", log=lambda *a: None)
    copied = UserStore(portal_dir / "users.json").users
    assert copied["boss"]["role"] == "admin" and copied["ana"]["role"] == "analyst"
    with portal(portal_dir, UserStore(portal_dir / "users.json")) as (port, _s, _h):
        assert Web(port).login("boss").post("/api/sweep/cancel")[0] == 200
        assert Web(port).login("ana").post("/api/sweep/cancel")[0] == 403


def test_self_signup_is_off_by_default(tmp_path, two_users):
    """Once accounts exist, nobody can give themselves one unless the portal was started with --allow-signup."""
    from _portal import raw_request
    with portal(tmp_path / "s", two_users) as (port, _s, _h):
        login = raw_request(port, "GET", "/login").text
        assert "Create an account" not in login and "netsteg users add" in login
        assert raw_request(port, "GET", "/signup").headers.get("location") == "/login"
        r = raw_request(port, "POST", "/signup", body=b"user=mallory&password=abcdefgh1&password2=abcdefgh1")
        assert r.status in (401, 404) and "mallory" not in two_users.users
    assert "mallory" not in type(two_users)(tmp_path / "s" / "users.json").users
    with portal(tmp_path / "s", two_users, allow_signup=True) as (port, _s, _h):
        assert "Create an account" in raw_request(port, "GET", "/login").text


def test_first_run_setup_page_stays(tmp_path):
    from _portal import raw_request

    from netsteg.auth import UserStore
    users = UserStore(tmp_path / "s" / "users.json")              # no accounts yet
    with portal(tmp_path / "s", users) as (port, _s, _h):
        assert "Create the first account" in raw_request(port, "GET", "/setup").text
        r = raw_request(port, "POST", "/setup", body=b"user=first&password=abcdefgh1&password2=abcdefgh1")
        assert r.status == 303 and users.users["first"]["role"] == "admin"


@pytest.mark.parametrize("argv,expect", [([], False), (["--allow-signup"], True), (["--no-signup"], False)])
def test_scan_cli_signup_flag(monkeypatch, argv, expect):
    import netsteg.scan_server as ss
    from netsteg.cli import main
    seen = {}
    monkeypatch.setattr(ss, "serve", lambda *a, **k: seen.update(k))
    assert main(["scan", "--no-browser", *argv]) == 0
    assert seen["allow_signup"] is expect
