"""Portal issue 3: the request body length on every POST.

Reproduced on main:
* ``Content-Length: abc`` raised ValueError inside the handler: no answer at all, a traceback on the terminal.
* ``Content-Length: -1`` skipped the size check and became ``rfile.read(-1)``: the server read until the
  client hung up, with no limit, so one request could stream gigabytes into memory or hold a thread forever.
* A client that announced 100 bytes and sent 10 held a server thread forever (no socket timeout).
"""
import time

import pytest

from _portal import portal, raw_request

POSTS = ["/api/scan", "/api/decision", "/api/sweep", "/api/rescan", "/api/assistant", "/api/reset",
         "/api/sweep/cancel", "/logout", "/no-such-endpoint"]


@pytest.mark.parametrize("path", POSTS)
@pytest.mark.parametrize("value", ["abc", "-1", "-99999999", "1e3", "0x10", " 12abc", "+2", "2, 2"])
def test_bad_content_length_is_400(tmp_path, path, value):
    with portal(tmp_path / "s") as (port, _s, _h):
        r = raw_request(port, "POST", path, headers={"Content-Length": value}, body=b"{}", close_after_send=False)
    assert r.status == 400, (path, value, r)


def test_negative_length_does_not_read_until_hangup(tmp_path):
    """The client never closes its side; main blocked in read(-1) until the test's socket timed out."""
    with portal(tmp_path / "s") as (port, _s, _h):
        t0 = time.time()
        r = raw_request(port, "POST", "/api/decision", headers={"Content-Length": "-1"},
                        body=b'{"id": "U-000001"}', close_after_send=False, timeout=4)
    assert r.status == 400 and time.time() - t0 < 3


@pytest.mark.parametrize("path", ["/api/scan", "/api/decision", "/login"])
def test_over_limit_is_413(tmp_path, path):
    from netsteg.scan_server import MAX_BYTES
    with portal(tmp_path / "s") as (port, _s, _h):
        r = raw_request(port, "POST", path, headers={"Content-Length": str(MAX_BYTES + 1)}, close_after_send=False)
    assert r.status == 413, r


def test_small_endpoints_refuse_big_bodies_instead_of_truncating(tmp_path):
    with portal(tmp_path / "s") as (port, _s, _h):
        r = raw_request(port, "POST", "/api/decision", headers={"Content-Length": str(10 * 2**20)},
                        close_after_send=False)
    assert r.status == 413, r


def test_short_body_times_out_instead_of_holding_a_thread(tmp_path):
    with portal(tmp_path / "s") as (port, _s, handler):
        handler.timeout = 1                        # the real default is 30 s
        t0 = time.time()
        r = raw_request(port, "POST", "/api/scan", headers={"Content-Length": "100"}, body=b"0123456789",
                        close_after_send=False, timeout=6)
        took = time.time() - t0
    assert took < 4, took
    assert r.status in (408, None), r              # 408 when the socket can still be written to


def test_short_body_then_hangup_is_400(tmp_path):
    with portal(tmp_path / "s") as (port, s, _h):
        r = raw_request(port, "POST", "/api/scan", headers={"Content-Length": "100"}, body=b"0123456789")
        assert r.status == 400, r
        assert not s.artifacts


def test_exact_body_still_works(tmp_path):
    import json
    with portal(tmp_path / "s") as (port, _s, _h):
        r = raw_request(port, "POST", "/api/decision", headers={"Content-Type": "application/json"},
                        body=json.dumps({"id": "U-000404", "decision": "escalated"}).encode())
        assert r.status == 400 and "unknown artifact" in r.text     # reached the handler
        r = raw_request(port, "POST", "/api/sweep/cancel")      # no body at all
        assert r.status == 200, r
