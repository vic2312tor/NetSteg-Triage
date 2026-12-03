"""Proxied-host mode (NETSTEG_ALLOWED_HOST): the portal served behind ngrok, Caddy or nginx on a VPS.

The server still binds 127.0.0.1 only; the proxy connects locally. Unset, nothing changes. Set, the listed
names are accepted too, and the proxy's X-Forwarded-Proto / X-Forwarded-For are believed only from a
loopback peer. The right-most X-Forwarded-For entry is the one our proxy wrote; entries to its left come
from the client (ngrok and nginx append), so a guesser cannot rotate or forge them to dodge the limit.
"""
import threading
from contextlib import contextmanager
from http.server import ThreadingHTTPServer

import pytest

from _portal import portal, raw_request

SAME = {"Sec-Fetch-Site": "same-origin"}


@pytest.fixture
def users(tmp_path):
    from netsteg.auth import UserStore

    u = UserStore(tmp_path / "s" / "users.json")
    u.add("victor", "correct horse battery", role="admin")
    return u


@contextmanager
def remote_peer_portal(root, users, sessions, peer="203.0.113.50", **kw):
    """A portal whose handler sees every connection as coming from ``peer`` (not loopback)."""
    from netsteg.scan_server import ScanSession, make_handler

    base = make_handler(ScanSession(root), users, sessions, **kw)

    class Remote(base):
        def __init__(self, request, addr, server):
            super().__init__(request, (peer, addr[1]), server)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Remote)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()


def login(port, host, headers=None, user="victor", password="wrong"):
    return raw_request(port, "POST", "/login", host=host, headers={**SAME, **(headers or {})},
                       body=f"user={user}&password={password}".encode())


# -- parsing ---------------------------------------------------------------------------------------------

def test_parse_allowed_hosts():
    from netsteg.scan_server import allowed_hosts_from, host_allowed

    assert allowed_hosts_from(None) == allowed_hosts_from("") == allowed_hosts_from(" , ") == ()
    a = allowed_hosts_from(" MyApp.ngrok-free.dev. , .tunnel.example.org")
    assert a == ("myapp.ngrok-free.dev", ".tunnel.example.org")
    assert host_allowed("myapp.ngrok-free.dev", a)
    assert host_allowed("x.tunnel.example.org", a) and host_allowed("a.b.tunnel.example.org", a)
    assert not host_allowed("tunnel.example.org", a)            # a dot entry means subdomains only
    assert not host_allowed("eviltunnel.example.org", a)
    assert not host_allowed("myapp.ngrok-free.dev.evil.example", a)
    for bad in ("*", ".", ".com", "a b", "http://x.example", "x.example:443", "x.example/path", "*.example.com"):
        with pytest.raises(ValueError):
            allowed_hosts_from(bad)


# -- default: unchanged ----------------------------------------------------------------------------------

def test_default_is_localhost_only(tmp_path, monkeypatch):
    monkeypatch.delenv("NETSTEG_ALLOWED_HOST", raising=False)
    with portal(tmp_path / "s") as (port, _s, _h):
        assert raw_request(port, "GET", "/api/state").status == 200
        assert raw_request(port, "GET", "/api/state", host="myapp.ngrok-free.dev").status == 421
        r = raw_request(port, "POST", "/api/reset", headers={"Origin": "https://myapp.ngrok-free.dev",
                                                             "Sec-Fetch-Site": "same-origin"})
        assert r.status == 403


def test_empty_env_is_localhost_only(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSTEG_ALLOWED_HOST", "")
    with portal(tmp_path / "s") as (port, _s, _h):
        assert raw_request(port, "GET", "/api/state", host="myapp.ngrok-free.dev").status == 421


def test_default_ignores_forwarded_headers(tmp_path, monkeypatch, users):
    from netsteg import auth

    monkeypatch.delenv("NETSTEG_ALLOWED_HOST", raising=False)
    sessions = auth.Sessions()
    with portal(tmp_path / "s", users, sessions) as (port, _s, _h):
        r = login(port, f"127.0.0.1:{port}", {"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"},
                  password="correct horse battery")
    assert r.status == 303 and "Secure" not in r.headers["set-cookie"]
    assert not any(k.startswith("addr:") for k in sessions.throttle._k)


# -- allowed hosts ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("host", ["myapp.ngrok-free.dev", "myapp.ngrok-free.dev:443", "MYAPP.ngrok-free.dev:8080",
                                  "abc.tunnel.example.org", "a.b.tunnel.example.org:80", "{local}"])
def test_allowed_hosts_accepted(tmp_path, monkeypatch, host):
    monkeypatch.setenv("NETSTEG_ALLOWED_HOST", "myapp.ngrok-free.dev,.tunnel.example.org")
    with portal(tmp_path / "s") as (port, _s, _h):
        r = raw_request(port, "GET", "/api/state", host=host.format(local=f"127.0.0.1:{port}"))
    assert r.status == 200, r


@pytest.mark.parametrize("host", ["evil.example", "tunnel.example.org", "other.ngrok-free.dev",
                                  "myapp.ngrok-free.dev.evil.example", "myapp.ngrok-free.dev@evil.example",
                                  "myapp.ngrok-free.dev, evil.example", "evil.example:{port}", "", None])
def test_other_hosts_still_rejected(tmp_path, monkeypatch, host):
    monkeypatch.setenv("NETSTEG_ALLOWED_HOST", "myapp.ngrok-free.dev,.tunnel.example.org")
    with portal(tmp_path / "s") as (port, _s, _h):
        h = host.format(port=port) if host is not None else None
        for method, target in (("GET", "/"), ("GET", "/api/state"), ("POST", "/api/reset")):
            assert raw_request(port, method, target, host=h).status == 421, (method, h)


@pytest.mark.parametrize("origin, proto, ok", [
    ("https://myapp.ngrok-free.dev", None, True),
    ("http://myapp.ngrok-free.dev:8080", None, True),
    ("https://myapp.ngrok-free.dev", "https", True),
    ("http://myapp.ngrok-free.dev", "https", False),      # the proxy says the browser used https
    ("https://evil.example", None, False),
    ("https://abc.tunnel.example.org", None, False),        # allowed, but not the host this request went to
    ("ftp://myapp.ngrok-free.dev", None, False),
    ("myapp.ngrok-free.dev", None, False),
])
def test_origin_for_allowed_host(tmp_path, monkeypatch, origin, proto, ok):
    monkeypatch.setenv("NETSTEG_ALLOWED_HOST", "myapp.ngrok-free.dev,.tunnel.example.org")
    with portal(tmp_path / "s") as (port, _s, _h):
        headers = {"Origin": origin, **SAME, **({"X-Forwarded-Proto": proto} if proto else {})}
        r = raw_request(port, "POST", "/api/reset", host="myapp.ngrok-free.dev", headers=headers)
    assert (r.status != 403) == ok, r


def test_cross_site_still_refused_on_allowed_host(tmp_path, monkeypatch):
    monkeypatch.setenv("NETSTEG_ALLOWED_HOST", "myapp.ngrok-free.dev")
    with portal(tmp_path / "s") as (port, _s, _h):
        r = raw_request(port, "POST", "/api/reset", host="myapp.ngrok-free.dev",
                        headers={"Origin": "https://myapp.ngrok-free.dev", "Sec-Fetch-Site": "cross-site"})
    assert r.status == 403


# -- forwarded headers -----------------------------------------------------------------------------------

def test_secure_cookie_under_https(tmp_path, monkeypatch, users):
    monkeypatch.setenv("NETSTEG_ALLOWED_HOST", "myapp.ngrok-free.dev")
    with portal(tmp_path / "s", users) as (port, _s, _h):
        fwd = {"X-Forwarded-For": "198.51.100.7"}
        r = login(port, "myapp.ngrok-free.dev", {**fwd, "X-Forwarded-Proto": "https"}, password="correct horse battery")
        assert r.status == 303 and "; Secure" in r.headers["set-cookie"] and "HttpOnly" in r.headers["set-cookie"]
        token = r.headers["set-cookie"].split(";")[0]
        r = raw_request(port, "POST", "/logout", host="myapp.ngrok-free.dev",
                        headers={**SAME, **fwd, "X-Forwarded-Proto": "https", "Cookie": token})
        assert "; Secure" in r.headers["set-cookie"] and "Max-Age=0" in r.headers["set-cookie"]
        r = login(port, "myapp.ngrok-free.dev", {**fwd, "X-Forwarded-Proto": "http"}, password="correct horse battery")
        assert r.status == 303 and "Secure" not in r.headers["set-cookie"]


def test_forwarded_headers_ignored_from_non_loopback_peer(tmp_path, monkeypatch, users):
    from netsteg import auth

    monkeypatch.setenv("NETSTEG_ALLOWED_HOST", "myapp.ngrok-free.dev")
    sessions = auth.Sessions()
    with remote_peer_portal(tmp_path / "s", users, sessions) as port:
        r = login(port, "myapp.ngrok-free.dev", {"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"},
                  password="correct horse battery")
        assert r.status == 303 and "Secure" not in r.headers["set-cookie"]
        login(port, "myapp.ngrok-free.dev", {"X-Forwarded-For": "198.51.100.7"})
    keys = set(sessions.throttle._k)
    assert "addr:203.0.113.50" in keys and "addr:198.51.100.7" not in keys


def test_rate_limit_uses_forwarded_client_ip(tmp_path, monkeypatch, users):
    from netsteg import auth

    monkeypatch.setenv("NETSTEG_ALLOWED_HOST", "myapp.ngrok-free.dev")
    sessions = auth.Sessions()
    with portal(tmp_path / "s", users, sessions) as (port, _s, _h):
        # The client wrote 10.9.9.9 (and could rotate it); our proxy appended 198.51.100.7.
        assert login(port, "myapp.ngrok-free.dev", {"X-Forwarded-For": "10.9.9.9, 198.51.100.7"}).status == 401
        assert "addr:198.51.100.7" in sessions.throttle._k
        assert "addr:10.9.9.9" not in sessions.throttle._k
        # Same remote address, another user name and a new forged left entry: still throttled.
        r = login(port, "myapp.ngrok-free.dev", {"X-Forwarded-For": "10.1.1.1, 198.51.100.7"}, user="alice")
        assert r.status == 429 and r.headers["retry-after"]
        # A remote client claiming to be loopback is not exempt either.
        assert login(port, "myapp.ngrok-free.dev", {"X-Forwarded-For": "127.0.0.1"}, user="bob").status == 401
        assert "addr:127.0.0.1" in sessions.throttle._k
        # Garbage in the forwarded IP still counts as remote.
        login(port, "myapp.ngrok-free.dev", {"X-Forwarded-For": "not-an-ip"}, user="carol")
        assert "addr:unparseable-forwarded-for" in sessions.throttle._k
        # A browser on this computer (no proxy in between) keeps the loopback exemption.
        before = {k for k in sessions.throttle._k if k.startswith("addr:")}
        login(port, f"127.0.0.1:{port}", user="dave")
        assert {k for k in sessions.throttle._k if k.startswith("addr:")} == before


def test_forwarded_ip_forms():
    from netsteg.scan_server import _forwarded_ip

    assert _forwarded_ip("198.51.100.7") == "198.51.100.7"
    assert _forwarded_ip(" 198.51.100.7:5678 ") == "198.51.100.7"
    assert _forwarded_ip("[2001:db8::1]:443") == "2001:db8::1"
    assert _forwarded_ip("2001:DB8::1") == "2001:db8::1"
    assert _forwarded_ip("unknown") is None and _forwarded_ip("") is None
