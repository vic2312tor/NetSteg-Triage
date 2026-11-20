"""Portal issue 2: DNS rebinding. A malicious site re-points its own name at 127.0.0.1 and then reads the
portal as "same origin". The browser still sends ``Host: evil.example``, so only the server can refuse it.

Reproduced on main: ``GET /`` with ``Host: evil.example`` answered 200 with the evidence page (no accounts),
and ``POST /api/reset`` with that Host and no Origin header cleared the case.
"""
import pytest

from _portal import portal, raw_request


@pytest.mark.parametrize("host", ["evil.example", "evil.example:{port}", "127.0.0.1", "localhost",
                                  "127.0.0.1:1", "localhost:1", "127.0.0.2:{port}", "127.0.0.1.evil.example:{port}",
                                  "[::1]", "0.0.0.0:{port}", "", None, "127.0.0.1:{port}@evil.example",
                                  "127.0.0.1:{port}, evil.example"])
def test_foreign_host_gets_421_without_accounts(tmp_path, host):
    with portal(tmp_path / "s") as (port, s, _h):
        h = host.format(port=port) if host is not None else None
        for method, target in (("GET", "/"), ("GET", "/api/state"), ("GET", "/dashboard"), ("GET", "/report.csv"),
                               ("GET", "/no-such-page"), ("POST", "/api/reset"), ("POST", "/api/scan")):
            r = raw_request(port, method, target, host=h, body=b"x" if method == "POST" else b"")
            assert r.status == 421, (method, target, h, r)
            assert b"Local scan" not in r.body


def test_reset_through_rebinding_does_not_clear_the_case(tmp_path):
    with portal(tmp_path / "s") as (port, s, _h):
        (tmp_path / "s" / "artifacts" / "keep.png").write_bytes(b"x")
        r = raw_request(port, "POST", "/api/reset", host="evil.example")
        assert r.status == 421
        assert (tmp_path / "s" / "artifacts" / "keep.png").exists()


def test_foreign_host_gets_421_with_accounts(tmp_path):
    from netsteg.auth import UserStore

    users = UserStore(tmp_path / "s" / "users.json")
    users.add("boss", "correct horse battery", role="admin")
    with portal(tmp_path / "s", users) as (port, _s, _h):
        for method, target in (("GET", "/login"), ("POST", "/login"), ("GET", "/"), ("GET", "/support")):
            r = raw_request(port, method, target, host="evil.example",
                            body=b"user=boss&password=x" if method == "POST" else b"")
            assert r.status == 421, (method, target, r)


@pytest.mark.parametrize("host", ["127.0.0.1:{port}", "localhost:{port}", "[::1]:{port}", "LOCALHOST:{port}"])
def test_own_names_are_accepted(tmp_path, host):
    with portal(tmp_path / "s") as (port, _s, _h):
        r = raw_request(port, "GET", "/api/state", host=host.format(port=port))
    assert r.status == 200, r
