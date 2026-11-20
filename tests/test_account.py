"""Accounts: TOTP (RFC 6238 vectors), enrolment, two-step sign-in, replay, recovery codes, password change."""
import base64
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

from netsteg import auth
from netsteg.scan_server import ScanSession, make_handler

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode().rstrip("=")


def test_totp_rfc6238_vectors():
    # RFC 6238 appendix B (SHA-1), last 6 of the 8 digits
    for t, want in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")):
        assert auth.totp(RFC_SECRET, t) == want


def test_totp_window_and_replay():
    s = auth.totp_secret()
    now = 1_700_000_000
    code = auth.totp(s, now - 30)                       # one step old: accepted (clock drift)
    step = auth.totp_match(s, code, at=now)
    assert step is not None
    assert auth.totp_match(s, code, after_step=step, at=now) is None      # replay refused
    assert auth.totp_match(s, auth.totp(s, now - 120), at=now) is None    # too old
    assert auth.totp_match(s, "12ab56", at=now) is None


def test_store_enrol_recovery_and_disable(tmp_path):
    st = auth.UserStore(tmp_path / "users.json")
    st.add("victor", "correct horse")
    sec = st.mfa_begin("victor")
    assert not st.has_mfa("victor") and st.mfa_enable("victor", "000000") is None or st.has_mfa("victor")
    codes = st.mfa_enable("victor", auth.totp(sec))
    assert st.has_mfa("victor") and len(codes) == auth.N_RECOVERY
    raw = (tmp_path / "users.json").read_text()
    assert all(c not in raw for c in codes)            # only hashes are stored
    assert st.mfa_check("victor", codes[0].upper()) == "recovery"
    assert st.mfa_check("victor", codes[0]) is None    # single use
    st.add("victor", "new password 1")                 # admin reset keeps MFA
    assert st.has_mfa("victor") and "salt" not in st.get("victor")
    assert st.mfa_disable("victor") and not st.has_mfa("victor")


class Client:
    def __init__(self, base):
        self.base = base
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def get(self, path):
        return self.op.open(self.base + path).read().decode()

    def post(self, path, **form):
        try:
            r = self.op.open(urllib.request.Request(self.base + path, data=urllib.parse.urlencode(form).encode()))
            return r.geturl(), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.geturl(), e.read().decode()


def test_mfa_sign_in_flow(tmp_path):
    from http.server import ThreadingHTTPServer
    s = ScanSession(tmp_path / "s")
    users = auth.UserStore(tmp_path / "s" / "users.json")
    users.add("victor", "correct horse", role="admin")
    clock = [0.0]                                               # sign-in backoff clock
    sessions = auth.Sessions(clock=lambda: clock[0])
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(s, users, sessions))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        c = Client(base)
        url, _ = c.post("/login", user="victor", password="correct horse")
        home = c.get("/")
        assert 'class="hmenu appmenu"' in home and "Manage account" in home and "Add MFA" in home
        _, page = c.post("/account/mfa/start")
        secret = re.search(r'class="secret">([A-Z2-7 ]+)<', page).group(1).replace(" ", "")
        assert "<svg" in page                                   # QR code
        _, page = c.post("/account/mfa/enable", code=auth.totp(secret))
        codes = re.findall(r"<code>([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})</code>", page)
        assert len(codes) == 8 and users.has_mfa("victor")
        assert "Two-factor sign-in on" in c.get("/account")

        c2 = Client(base)                                       # a new browser
        url, _ = c2.post("/login", user="victor", password="correct horse")
        assert url.endswith("/login/mfa")
        url, body = c2.post("/login/mfa", code="000000")
        assert "not valid" in body
        clock[0] += 1                                           # wait out the 1 s backoff
        url, _ = c2.post("/login/mfa", code=codes[1])
        assert not url.endswith("/login") and "Manage account" in c2.get("/")
        assert users.get("victor")["recovery_left"] == 7

        c3 = Client(base)                                       # no password step: no code page
        assert "Enter your code" not in c3.get("/login/mfa")

        _, body = c2.post("/account/password", current="correct horse", new="battery staple", new2="battery staple", code=codes[2])
        assert "Password changed" in body and users.check("victor", "battery staple")
        log = (tmp_path / "s" / "audit.jsonl").read_text()
        assert "mfa_enabled" in log and "password_changed" in log and auth.verify_audit(tmp_path / "s")["ok"]
    finally:
        httpd.shutdown()
        httpd.server_close()
