"""Portal issue 5: sign-in limits.

On main the only brake was ``time.sleep()`` inside the request thread, starting after 4 failures per
address and capped at 8 s. Ten parallel connections guessed ten times as fast, each guess held a server
thread asleep, one-time codes were never limited per pending sign-in, and nothing counted per user name.
"""
import json
import re
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from urllib.parse import urlencode

import pytest

from _portal import portal, raw_request

PW = "correct horse battery"


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class Web:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def post(self, path, **form):
        try:
            r = self.op.open(urllib.request.Request(self.base + path, data=urlencode(form).encode()), timeout=10)
            return r.status, r.geturl(), r.read().decode(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.read().decode(), dict(e.headers)


@pytest.fixture
def users(tmp_path):
    from netsteg.auth import UserStore
    u = UserStore(tmp_path / "s" / "users.json")
    u.add("victor", PW, role="admin")
    return u


def audit(tmp_path):
    p = tmp_path / "s" / "audit.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_request_thread_never_sleeps(tmp_path, users, monkeypatch):
    slept = []
    monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))
    with portal(tmp_path / "s", users) as (port, _s, _h):
        for _ in range(6):
            code, *_ = Web(port).post("/login", user="victor", password="wrong-guess")
            assert code in (401, 429)
    assert not slept, slept


def test_second_guess_is_refused_with_retry_after(tmp_path, users):
    with portal(tmp_path / "s", users) as (port, _s, _h):
        web = Web(port)
        code, _, body, _h1 = web.post("/login", user="victor", password="wrong-guess")
        assert code == 401 and "Wrong user name or password" in body
        code, _, body, hdr = web.post("/login", user="victor", password=PW)     # even the right one waits
        assert code == 429, code
        assert int(hdr["Retry-After"]) >= 1
        assert "Too many" in body


def test_backoff_doubles_and_caps_at_five_minutes(tmp_path, users):
    from netsteg import auth
    clock = Clock()
    with portal(tmp_path / "s", users, auth.Sessions(clock=clock)) as (port, _s, _h):
        web, waits = Web(port), []
        for _ in range(12):
            code, _, _, _ = web.post("/login", user="victor", password="wrong-guess")
            assert code == 401
            code, _, _, hdr = web.post("/login", user="victor", password="wrong-guess")
            assert code == 429
            waits.append(int(hdr["Retry-After"]))
            clock.advance(waits[-1])
        assert waits[:6] == [1, 2, 4, 8, 16, 32]
        assert max(waits) == 300 and waits[-1] == 300
        code, _, _, _ = web.post("/login", user="victor", password=PW)
        assert code == 200                                       # success after waiting
    fails = [x for x in audit(tmp_path) if x["action"] == "sign_in_failed"]
    assert len(fails) == 12 and fails[0]["attempted_user"] == "victor" and fails[-1]["locked_for"] == 300


def test_limit_is_per_user_and_per_address(tmp_path, users):
    from netsteg import auth
    clock = Clock()
    s = auth.Sessions(clock=clock)
    s.throttle.fail("user:victor", "addr:10.0.0.1")
    assert s.throttle.wait("user:victor", "addr:10.0.0.2") == 1          # same user, other address
    assert s.throttle.wait("user:alice", "addr:10.0.0.1") == 1           # same address, other user
    assert s.throttle.wait("user:alice", "addr:10.0.0.2") == 0
    clock.advance(1)
    assert s.throttle.wait("user:victor", "addr:10.0.0.1") == 0
    for _ in range(3):
        s.throttle.fail("user:mallory")
    s.throttle.clear("user:mallory")
    assert s.throttle.wait("user:mallory") == 0
    for _ in range(8):                                                  # a name under attack: locked 128 s
        s.throttle.fail("user:target")
        clock.advance(0.5)
    for i in range(20_000):                                             # memory stays bounded
        s.throttle.fail(f"user:u{i}")
        clock.advance(0.001)
    assert len(s.throttle._k) <= auth.Throttle.MAX_KEYS
    assert s.throttle.wait("user:target") > 100                         # spraying names did not evict it


def test_unknown_user_and_wrong_password_look_the_same(tmp_path, users):
    from netsteg import auth
    clock = Clock()
    with portal(tmp_path / "s", users, auth.Sessions(clock=clock)) as (port, _s, _h):
        out = {}
        for name in ("victor", "nobody-here"):
            t0 = time.perf_counter()
            code, _, body, _ = Web(port).post("/login", user=name, password="wrong-guess")
            out[name] = (code, re.sub(r'nonce="[^"]+"', "", body), time.perf_counter() - t0)
            clock.advance(10)
        (c1, b1, t1), (c2, b2, t2) = out["victor"], out["nobody-here"]
        assert c1 == c2 == 401 and b1 == b2
        assert max(t1, t2) < 3 * min(t1, t2) + 0.05, (t1, t2)            # both pay for one password hash
        # locked out the same way too
        for name in ("victor", "nobody-here"):
            Web(port).post("/login", user=name, password="wrong-guess")
            code, _, body, hdr = Web(port).post("/login", user=name, password="wrong-guess")
            out[name] = (code, re.sub(r'nonce="[^"]+"|\d+', "N", body), "Retry-After" in hdr)
            clock.advance(100)
        assert out["victor"] == out["nobody-here"] and out["victor"][0] == 429
    names = [x.get("attempted_user") for x in audit(tmp_path) if x["action"] == "sign_in_failed"]
    assert "victor" in names and "nobody-here" in names


def _mfa_user(users):
    from netsteg import auth
    sec = users.mfa_begin("victor")
    return users.mfa_enable("victor", auth.totp(sec))     # recovery codes (the TOTP step is now used up)


def test_five_wrong_codes_send_you_back_to_the_password(tmp_path, users):
    from netsteg import auth
    codes = _mfa_user(users)
    clock = Clock()
    with portal(tmp_path / "s", users, auth.Sessions(clock=clock)) as (port, _s, _h):
        web = Web(port)
        code, url, _, _ = web.post("/login", user="victor", password=PW)
        assert url.endswith("/login/mfa")
        for i in range(5):
            code, url, body, _ = web.post("/login/mfa", code="000000" if i % 2 else "dead-beef-cafe")
            clock.advance(400)                                        # step past any backoff
        assert code == 401 and "password again" in body
        # the pending sign-in is gone: even the right code no longer works
        code, url, body, _ = web.post("/login/mfa", code=codes[0])
        assert "/login" in url and 'name="password"' in body
    fails = [x for x in audit(tmp_path) if x["action"] == "mfa_failed"]
    assert len(fails) == 5 and all(x["user"] == "victor" for x in fails)


def test_wrong_code_backs_off(tmp_path, users):
    _mfa_user(users)
    with portal(tmp_path / "s", users) as (port, _s, _h):
        web = Web(port)
        web.post("/login", user="victor", password=PW)
        assert web.post("/login/mfa", code="000000")[0] == 401
        code, _, _, hdr = web.post("/login/mfa", code="000000")
        assert code == 429 and int(hdr["Retry-After"]) >= 1


def test_account_page_code_checks_back_off(tmp_path, users):
    from netsteg import auth
    codes = _mfa_user(users)
    clock = Clock()
    with portal(tmp_path / "s", users, auth.Sessions(clock=clock)) as (port, _s, _h):
        web = Web(port)
        web.post("/login", user="victor", password=PW)
        assert web.post("/login/mfa", code=codes[0])[0] == 200
        assert web.post("/account/mfa/recovery", code="000000")[0] == 400
        code, _, _, hdr = web.post("/account/mfa/recovery", code="000000")
        assert code == 429 and "Retry-After" in hdr
        clock.advance(2)
        assert web.post("/account/mfa/disable", password="wrong-guess", code="000000")[0] == 400
        assert web.post("/account/password", current="wrong", new="x" * 9, new2="x" * 9, code="1")[0] == 429
    acts = [x["action"] for x in audit(tmp_path)]
    assert acts.count("account_check_failed") >= 2


def test_429_is_cheap_no_password_hash(tmp_path, users, monkeypatch):
    """A refused attempt must not cost a PBKDF2 run, or the refusal itself becomes a CPU burner."""
    from netsteg import auth
    clock = Clock()
    with portal(tmp_path / "s", users, auth.Sessions(clock=clock)) as (port, _s, _h):
        Web(port).post("/login", user="victor", password="wrong-guess")
        calls = []
        real = auth._hash
        monkeypatch.setattr(auth, "_hash", lambda *a, **k: calls.append(1) or real(*a, **k))
        r = raw_request(port, "POST", "/login", body=b"user=victor&password=again")
        assert r.status == 429 and not calls


def test_wrong_password_storm_against_one_user_does_not_block_another(tmp_path, users):
    """Every browser on this computer is 127.0.0.1: an address counter there would lock out everyone."""
    users.add("owen", PW, role="analyst")
    with portal(tmp_path / "s", users) as (port, _s, _h):
        codes = [Web(port).post("/login", user="victor", password=f"guess-{i}")[0] for i in range(20)]
        assert codes.count(401) >= 1 and codes.count(429) >= 15        # victor is backed off
        code, url, body, _ = Web(port).post("/login", user="owen", password=PW)
        assert code == 200 and not url.endswith("/login"), (code, url)   # owen signs in at once
        assert Web(port).post("/login", user="victor", password=PW)[0] == 429   # victor still waits


@pytest.mark.parametrize("addr,loop", [("127.0.0.1", True), ("127.8.9.10", True), ("::1", True),
                                       ("::ffff:127.0.0.1", True), ("10.0.0.5", False), ("::ffff:10.0.0.5", False),
                                       ("fe80::1%lo0", False), ("not-an-ip", False)])
def test_loopback_detection(addr, loop):
    from netsteg.scan_server import _is_loopback
    assert _is_loopback(addr) is loop
