"""Portal issue 6: security headers on every response, and no inline script without the response's nonce.

On main the pages sent X-Frame-Options and nosniff only: no Content-Security-Policy, no Referrer-Policy,
so any HTML injection would run as script, and evidence URLs (file hashes) leaked in the Referer header.
"""
import io
import re
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from urllib.parse import urlencode

import numpy as np
import pytest
from PIL import Image

from _portal import portal, raw_request

PW = "correct horse battery"
PAGES = ["/", "/index.html", "/dashboard", "/report.html", "/search?q=nothing", "/network", "/evaluation", "/case",
         "/account", "/downloads", "/support", "/file/{sha}", "/no-such-file"]
PUBLIC = ["/login", "/signup", "/support", "/favicon.svg"]


def png_bytes(seed=1):
    rng = np.random.default_rng(seed)
    b = io.BytesIO()
    Image.fromarray(rng.integers(0, 256, (48, 48, 3), dtype=np.uint8)).save(b, "PNG")
    return b.getvalue()


def csp_of(headers):
    return {d.split()[0]: d.split()[1:] for d in (x.strip() for x in headers.get("content-security-policy", "").split(";")) if d}


def check_headers(r, where):
    h = r.headers
    csp = csp_of(h)
    assert csp, (where, "no Content-Security-Policy")
    assert csp["default-src"] == ["'self'"], where
    assert csp["frame-ancestors"] == ["'none'"], where
    assert csp["base-uri"] == ["'none'"], where
    assert csp["form-action"] == ["'self'"], where
    assert csp.get("object-src") == ["'none'"], where
    assert csp.get("connect-src") == ["'self'"], where       # nothing leaves this computer from a page
    assert "'unsafe-inline'" not in csp.get("script-src", []) and "'unsafe-eval'" not in csp.get("script-src", []), where
    assert h.get("referrer-policy") == "no-referrer", where
    assert h.get("cache-control") == "no-store", where
    assert h.get("x-content-type-options") == "nosniff", where
    return csp


def check_inline(r, csp, where):
    html = r.text
    nonces = [x[len("'nonce-"):-1] for x in csp.get("script-src", []) if x.startswith("'nonce-")]
    tags = re.findall(r"<script\b[^>]*>", html, re.I)
    for t in tags:
        if re.search(r"\bsrc=", t):
            continue
        m = re.search(r'\bnonce="([^"]+)"', t)
        assert m and nonces and m.group(1) == nonces[0], (where, t)
    assert not re.findall(r"<[a-z][^>]*\son[a-z]+\s*=", html, re.I), (where, "inline event handler")
    assert "javascript:" not in html.lower(), where
    # no script talks to another host (links that open in a new tab are fine: the analyst clicks them)
    assert not re.search(r"""(fetch|XMLHttpRequest|sendBeacon|WebSocket|EventSource)\s*\(\s*['"`]?(https?:|wss?:|//)""", html), where
    return nonces[0] if nonces else None


@pytest.fixture
def signed_in(tmp_path):
    from netsteg.auth import UserStore
    users = UserStore(tmp_path / "s" / "users.json")
    users.add("boss", PW, role="admin")
    return users


def test_every_page_has_the_headers_and_nonced_scripts(tmp_path, signed_in):
    with portal(tmp_path / "s", signed_in) as (port, session, _h):
        session.scan("a.png", png_bytes())
        sha = session.artifacts[0]["sha256"]
        op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        base = f"http://127.0.0.1:{port}"
        op.open(base + "/login", data=urlencode({"user": "boss", "password": PW}).encode(), timeout=10)
        jar = next(h for h in op.handlers if isinstance(h, urllib.request.HTTPCookieProcessor)).cookiejar
        cookie = "; ".join(f"{c.name}={c.value}" for c in jar)
        seen_nonces = set()
        for p in PAGES:
            r = raw_request(port, "GET", p.format(sha=sha), headers={"Cookie": cookie})
            assert r.status in (200, 404), (p, r)
            csp = check_headers(r, p)
            if "text/html" in r.headers.get("content-type", ""):
                n = check_inline(r, csp, p)
                if n:
                    assert n not in seen_nonces, "nonce reused"
                    seen_nonces.add(n)
        assert len(seen_nonces) >= 8
        for p in (f"/file/{sha}.json", "/api/state", f"/artifacts/{session.artifacts[0]['artifact_id']}.png",
                  "/report.csv", "/api/audit"):
            check_headers(raw_request(port, "GET", p, headers={"Cookie": cookie}), p)
        # errors, redirects and refusals carry them too
        check_headers(raw_request(port, "POST", "/api/scan", headers={"Content-Length": "abc"}), "400")
        check_headers(raw_request(port, "GET", "/", host="evil.example"), "421")
        check_headers(raw_request(port, "GET", "/"), "303 to login")
        check_headers(raw_request(port, "BREW", "/"), "501")


def test_public_pages_without_accounts_and_with(tmp_path, signed_in):
    with portal(tmp_path / "s", signed_in) as (port, _s, _h):
        for p in PUBLIC + ["/login/mfa", "/setup"]:
            r = raw_request(port, "GET", p)
            csp = check_headers(r, p)
            if "text/html" in r.headers.get("content-type", ""):
                check_inline(r, csp, p)
    with portal(tmp_path / "open") as (port, _s, _h):
        for p in ["/", "/dashboard", "/setup", "/support", "/network", "/case"]:
            r = raw_request(port, "GET", p)
            csp = check_headers(r, p)
            if "text/html" in r.headers.get("content-type", ""):
                check_inline(r, csp, p)


def test_report_written_to_disk_has_no_server_nonce(tmp_path):
    """The standalone report (netsteg triage, opened from disk) must not carry nonce markers."""
    from netsteg.reporter import TriageReporter
    out = TriageReporter([]).to_html(tmp_path / "r.html", title="t")
    assert "nonce=" not in out.read_text(encoding="utf-8")


@pytest.mark.parametrize("origin,site,ok", [
    ("null", "same-origin", True),          # what Firefox and Chrome send for the portal's own POSTs under no-referrer
    (None, "same-origin", True),
    ("http://127.0.0.1:{port}", "same-origin", True),
    (None, None, True),                     # scripts and command-line clients send neither
    ("null", None, False),                  # a sandboxed iframe in a browser without Sec-Fetch-Site
    ("null", "cross-site", False),          # a sandboxed iframe on another site
    (None, "cross-site", False),
    ("http://127.0.0.1:1", "same-site", False),   # another port on this computer
    ("http://127.0.0.1:1", None, False),
    ("https://evil.example", None, False),
    ("http://127.0.0.1:{port}", "cross-site", False),
])
def test_cross_site_posts_are_refused_and_own_posts_pass(tmp_path, origin, site, ok):
    with portal(tmp_path / "s") as (port, _s, _h):
        hdr = {}
        if origin is not None:
            hdr["Origin"] = origin.format(port=port)
        if site is not None:
            hdr["Sec-Fetch-Site"] = site
        r = raw_request(port, "POST", "/api/sweep/cancel", headers=hdr)
    assert (r.status == 200) == ok and (ok or r.status == 403), r


def test_downloads_page_does_not_contact_github(tmp_path):
    """The release list comes from releases.py; checking GitHub is a link the analyst clicks, in a new tab."""
    with portal(tmp_path / "s") as (port, _s, _h):
        r = raw_request(port, "GET", "/downloads")
    assert r.status == 200
    assert "api.github.com" not in r.text and "api.github.com" not in r.headers["content-security-policy"]
    link = re.search(r'<a[^>]*id="chkBtn"[^>]*>', r.text).group(0)
    assert 'href="https://github.com/' in link and 'target="_blank"' in link and "noreferrer" in link
    assert "Check GitHub for updates" in r.text
