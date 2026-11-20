"""Analyst accounts and sign-in for ``netsteg scan``.

* Accounts live in ``users.json`` in the scan folder. Passwords are never stored:
  only a random salt and a PBKDF2-HMAC-SHA256 hash (600,000 iterations).
* Signing in gives a random session token in an HttpOnly, SameSite=Strict cookie.
  Sessions live in memory and expire after ``SESSION_HOURS`` or on sign-out, so a
  restart signs everyone out.
* Repeated wrong passwords from one address are slowed down.
* Roles: "admin" (the first account) and "analyst". Only an admin may clear the case or sweep folders.
* Optional two-factor sign-in (TOTP, RFC 6238) with any authenticator app, plus
  single-use recovery codes stored only as SHA-256 hashes.
* Every sign-in, scan, reset and decision is appended to ``audit.jsonl`` with the
  analyst's name, so the record shows who handled which evidence and when.

This protects a page on one analyst's laptop or a lab machine. It is not a
substitute for running the tool on a properly secured server.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ITERATIONS = 600_000
SESSION_HOURS = 8
MIN_PASSWORD = 8
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,32}$")
ROLES = ("admin", "analyst")


def _hash(password: str, salt: bytes, iterations: int = ITERATIONS) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class UserStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.users: dict = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.users, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def __bool__(self) -> bool:
        return bool(self.users)

    def add(self, name: str, password: str, role: str | None = None) -> None:
        """Add an account, or reset an existing one's password. ``role=None`` keeps the existing role
        (a new account becomes an analyst)."""
        if not NAME_RE.match(name):
            raise ValueError("user name: 2-32 letters, digits, dot, dash or underscore")
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
        keep = self.users.get(name, {})        # resetting a password keeps two-factor settings and role
        role = role or keep.get("role") or "analyst"
        if role not in ROLES:
            raise ValueError(f"role must be one of: {', '.join(ROLES)}")
        salt = secrets.token_bytes(16)
        self.users[name] = {**keep, "salt": salt.hex(), "hash": _hash(password, salt), "iterations": ITERATIONS,
                            "role": role, "created": keep.get("created", now_iso())}
        self._save()

    def role(self, name: str | None) -> str | None:
        u = self.users.get(name or "")
        return None if u is None else u.get("role", "analyst")

    def is_admin(self, name: str | None) -> bool:
        return self.role(name) == "admin"

    def set_role(self, name: str, role: str) -> None:
        if role not in ROLES:
            raise ValueError(f"role must be one of: {', '.join(ROLES)}")
        if name not in self.users:
            raise ValueError(f"no account named {name}")
        self.users[name]["role"] = role
        self._save()

    def remove(self, name: str) -> bool:
        found = self.users.pop(name, None) is not None
        if found:
            self._save()
        return found

    def get(self, name: str) -> dict:
        u = dict(self.users.get(name) or {})
        for k in ("salt", "hash", "mfa_secret", "mfa_pending", "recovery"):
            u.pop(k, None)
        u["mfa"] = self.has_mfa(name)
        u["recovery_left"] = len((self.users.get(name) or {}).get("recovery") or [])
        return u

    def touch(self, name: str) -> None:
        if name in self.users:
            self.users[name]["last_login"] = now_iso()
            self._save()

    def set_password(self, name: str, old: str, new: str) -> None:
        if not self.check(name, old):
            raise ValueError("current password is wrong")
        if len(new) < MIN_PASSWORD:
            raise ValueError(f"new password must be at least {MIN_PASSWORD} characters")
        salt = secrets.token_bytes(16)
        self.users[name].update(salt=salt.hex(), hash=_hash(new, salt), iterations=ITERATIONS, password_changed=now_iso())
        self._save()

    # -- two-factor
    def has_mfa(self, name: str) -> bool:
        return bool((self.users.get(name) or {}).get("mfa_secret"))

    def mfa_begin(self, name: str) -> str:
        """Start enrolment: a new secret, kept pending until the user proves their app has it."""
        sec = totp_secret()
        self.users[name]["mfa_pending"] = sec
        self._save()
        return sec

    def mfa_pending(self, name: str) -> str | None:
        return (self.users.get(name) or {}).get("mfa_pending")

    def _new_recovery(self, name: str) -> list[str]:
        codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(N_RECOVERY)]
        self.users[name]["recovery"] = [_code_hash(c) for c in codes]
        return codes

    def mfa_enable(self, name: str, code: str) -> list[str] | None:
        """Confirm enrolment with a code from the app. Returns the recovery codes (shown once)."""
        u = self.users.get(name) or {}
        sec = u.get("mfa_pending")
        step = totp_match(sec, code) if sec else None
        if step is None:
            return None
        u.update(mfa_secret=sec, mfa_since=now_iso(), mfa_last_step=step)
        u.pop("mfa_pending", None)
        codes = self._new_recovery(name)
        self._save()
        return codes

    def mfa_check(self, name: str, code: str) -> str | None:
        """'totp' or 'recovery' if ``code`` is valid (a recovery code is used up), else None."""
        u = self.users.get(name) or {}
        sec = u.get("mfa_secret")
        if not sec:
            return None
        step = totp_match(sec, code, u.get("mfa_last_step", -1))
        if step is not None:
            u["mfa_last_step"] = step
            self._save()
            return "totp"
        h = _code_hash(code or "")
        rec = u.get("recovery") or []
        for i, x in enumerate(rec):
            if hmac.compare_digest(x, h):
                rec.pop(i)
                self._save()
                return "recovery"
        return None

    def mfa_regenerate(self, name: str, code: str) -> list[str] | None:
        if self.mfa_check(name, code) is None:
            return None
        codes = self._new_recovery(name)
        self._save()
        return codes

    def mfa_disable(self, name: str) -> bool:
        u = self.users.get(name)
        if not u or not u.get("mfa_secret"):
            return False
        for k in ("mfa_secret", "mfa_pending", "mfa_since", "mfa_last_step", "recovery"):
            u.pop(k, None)
        self._save()
        return True

    def check(self, name: str, password: str) -> bool:
        u = self.users.get(name)
        if u is None:
            _hash(password, b"\0" * 16)            # same work either way: no timing hint
            return False
        got = _hash(password, bytes.fromhex(u["salt"]), u.get("iterations", ITERATIONS))
        return hmac.compare_digest(got, u["hash"])


# ---- two-factor authentication (TOTP, RFC 6238; HOTP, RFC 4226)
TOTP_STEP = 30
TOTP_DIGITS = 6
ISSUER = "NetSteg"
N_RECOVERY = 8


def totp_secret() -> str:
    import base64
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret: str, counter: int) -> str:
    import base64
    import struct
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** TOTP_DIGITS).zfill(TOTP_DIGITS)


def totp(secret: str, at: float | None = None) -> str:
    return _hotp(secret, int((time.time() if at is None else at) // TOTP_STEP))


def totp_match(secret: str, code: str, after_step: int = -1, at: float | None = None, window: int = 1) -> int | None:
    """Return the matching time step (allowing ±``window`` steps of clock drift), or None.

    Steps at or before ``after_step`` are refused, so a code cannot be replayed.
    """
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{%d}" % TOTP_DIGITS, code):
        return None
    now = int((time.time() if at is None else at) // TOTP_STEP)
    for step in range(now - window, now + window + 1):
        if step > after_step and hmac.compare_digest(_hotp(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, user: str) -> str:
    from urllib.parse import quote
    return (f"otpauth://totp/{quote(ISSUER)}:{quote(user)}?secret={secret}&issuer={quote(ISSUER)}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}")


def qr_svg(text: str) -> str | None:
    """An inline SVG QR code, or None if the optional ``segno`` package is missing."""
    try:
        import segno
    except ImportError:
        return None
    import io
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="svg", scale=5, border=2, xmldecl=False, svgns=True,
                                     dark="#0b1220", light="#ffffff")
    return buf.getvalue().decode()


def _code_hash(code: str) -> str:
    return hashlib.sha256(re.sub(r"[\s-]", "", code).lower().encode()).hexdigest()


class Sessions:
    def __init__(self, hours: float = SESSION_HOURS):
        self.ttl = hours * 3600
        self._s: dict[str, tuple[str, float]] = {}
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def create(self, user: str) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._s[token] = (user, time.time() + self.ttl)
        return token

    def user(self, token: str | None) -> str | None:
        if not token:
            return None
        with self._lock:
            v = self._s.get(token)
            if v is None or v[1] < time.time():
                self._s.pop(token, None)
                return None
            return v[0]

    def create_pending(self, user: str, minutes: float = 5) -> str:
        """A short-lived token for someone who passed the password step but not the code yet."""
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._pending = getattr(self, "_pending", {})
            self._pending[token] = (user, time.time() + minutes * 60)
        return token

    def pending_user(self, token: str | None, consume: bool = False) -> str | None:
        with self._lock:
            p = getattr(self, "_pending", {})
            v = p.get(token or "")
            if v is None or v[1] < time.time():
                p.pop(token or "", None)
                return None
            if consume:
                p.pop(token, None)
            return v[0]

    def end_user(self, user: str, keep: str | None = None) -> int:
        """Sign ``user`` out everywhere except the session ``keep`` (after a password change)."""
        with self._lock:
            gone = [t for t, (u, _) in self._s.items() if u == user and t != keep]
            for t in gone:
                self._s.pop(t, None)
        return len(gone)

    def end(self, token: str | None) -> None:
        with self._lock:
            self._s.pop(token or "", None)

    def failure_delay(self, addr: str) -> float:
        """Seconds to wait before answering, growing with recent failures from ``addr``."""
        with self._lock:
            recent = [t for t in self._fails.get(addr, []) if t > time.time() - 300]
            self._fails[addr] = recent
            return min(8.0, 0.5 * (2 ** max(0, len(recent) - 3))) if len(recent) > 3 else 0.0

    def failed(self, addr: str) -> None:
        with self._lock:
            self._fails.setdefault(addr, []).append(time.time())


_AUDIT_LOCK = threading.Lock()
GENESIS = "0" * 64


def _entry_hash(prev: str, rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k not in ("prev", "hash")}
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


def _last_hash(path: Path) -> str:
    if not path.exists():
        return GENESIS
    with open(path, "rb") as f:                      # read only the tail: the log can grow large
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - 65536))
        lines = [x for x in f.read().splitlines() if x.strip()]
    for line in reversed(lines):
        try:
            return json.loads(line).get("hash") or GENESIS
        except json.JSONDecodeError:
            continue
    return GENESIS


def audit(root: str | Path, user: str | None, action: str, **fields) -> None:
    """Append one entry, chained to the one before by SHA-256 (tamper-evident, like a ledger)."""
    path = Path(root) / "audit.jsonl"
    with _AUDIT_LOCK:
        prev = _last_hash(path)
        rec = {"time": now_iso(), "user": user, "action": action, **fields}
        rec["prev"], rec["hash"] = prev, _entry_hash(prev, rec)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")


def verify_audit(root: str | Path) -> dict:
    """Recompute the chain. Any edited, deleted, inserted or reordered entry breaks it at that line."""
    path = Path(root) / "audit.jsonl"
    out = {"ok": True, "entries": 0, "chained": 0, "legacy": 0, "broken_at": None, "reason": "", "head": GENESIS}
    if not path.exists():
        return out
    prev = None
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        out["entries"] += 1
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return {**out, "ok": False, "broken_at": n, "reason": "line is not valid JSON"}
        if "hash" not in rec:
            if prev is not None:
                return {**out, "ok": False, "broken_at": n, "reason": "unchained entry inside the chain"}
            out["legacy"] += 1                     # written before chaining existed
            continue
        expect_prev = GENESIS if prev is None else prev
        if rec.get("prev") != expect_prev:
            return {**out, "ok": False, "broken_at": n, "reason": "does not follow the entry before it (deleted, inserted or reordered)"}
        if _entry_hash(rec["prev"], rec) != rec["hash"]:
            return {**out, "ok": False, "broken_at": n, "reason": "contents were changed after it was written"}
        prev = rec["hash"]
        out["chained"] += 1
    out["head"] = prev or GENESIS
    return out


from netsteg.theme import THEME_CSS, THEME_HEAD, THEME_SWITCH, logo as _logo  # noqa: E402

_AUTH_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg · __TITLE__</title>
""" + THEME_HEAD + """
<style>
""" + THEME_CSS + """
* { box-sizing: border-box; }
body { margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text);
       font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; padding:4rem 1rem 2rem; }
.corner { position:fixed; top:1rem; right:1rem; display:flex; gap:.6rem; align-items:center; }
.corner a { color:var(--muted); font-size:.85rem; text-decoration:none; } .corner a:hover { color:var(--text); }
.card { width:min(400px,100%); }
.brand { display:flex; flex-direction:column; align-items:center; gap:.7rem; margin-bottom:1.4rem; }
.brand b { font-size:1.35rem; letter-spacing:.04em; } .brand b span { color:var(--accent); }
form { background:var(--surface); border:1px solid var(--border); border-radius:14px; padding:1.75rem;
       box-shadow:0 12px 32px rgb(var(--shadow-rgb) / .18); }
h1 { margin:0 0 .3rem; font-size:1.2rem; } p { margin:0 0 1.3rem; color:var(--muted); font-size:.86rem; line-height:1.45; }
label { display:block; font-size:.74rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin:0 0 .35rem; }
input { width:100%; padding:.7rem .8rem; margin-bottom:1rem; border-radius:8px; border:1px solid var(--border-2);
        background:var(--input); color:var(--text); font:inherit; }
input:focus { outline:none; border-color:var(--accent); box-shadow:0 0 0 3px rgb(var(--accent-rgb) / .15); }
button[type=submit] { width:100%; padding:.75rem; border-radius:8px; border:1px solid var(--accent-2); background:var(--accent-2);
         color:var(--on-accent); font:inherit; font-weight:700; cursor:pointer; }
button[type=submit]:hover { filter:brightness(1.08); }
.err { color:var(--high-text); font-size:.85rem; margin:-.25rem 0 1rem; min-height:1em; }
.alt { margin-top:1.1rem; text-align:center; font-size:.86rem; color:var(--muted); }
.alt a { color:var(--accent); text-decoration:none; font-weight:600; } .alt a:hover { text-decoration:underline; }
.foot { margin-top:1.25rem; color:var(--muted); font-size:.74rem; text-align:center; }
code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.82em; }
</style></head><body>
<div class="corner"><a href="/support">Support</a>""" + THEME_SWITCH + """</div>
<main class="card">
  <div class="brand">""" + _logo(64) + """<b>NET<span>STEG</span></b></div>
  <form method="post" action="__ACTION__" autocomplete="on">
    <h1>__HEADING__</h1>
    <p>__INTRO__</p>
    <label for="u">User name</label><input id="u" name="user" autocomplete="username" required autofocus
      pattern="[A-Za-z0-9._\\-]{2,32}" title="2-32 letters, digits, dot, dash or underscore">
    __FIELDS__
    <div class="err">__ERROR__</div>
    <button type="submit">__BUTTON__</button>
  </form>
  <div class="alt">__ALT__</div>
  <div class="foot">NetSteg-Triage · M.S. Cybersecurity Capstone · Group 6</div>
</main></body></html>
"""

_PW = ('<label for="p">Password</label><input id="p" name="password" type="password" '
       'autocomplete="current-password" required>')
_NEW_PW = ('<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="new-password" '
           'required minlength="8" placeholder="At least 8 characters">\n    <label for="p2">Confirm password</label>'
           '<input id="p2" name="password2" type="password" autocomplete="new-password" required minlength="8">')


def _page(title, action, heading, intro, fields, button, alt=""):
    return (_AUTH_PAGE.replace("__TITLE__", title).replace("__ACTION__", action).replace("__HEADING__", heading)
            .replace("__INTRO__", intro).replace("__FIELDS__", fields).replace("__BUTTON__", button)
            .replace("__ALT__", alt))


MFA_PAGE = _page("Two-factor sign-in", "/login/mfa", "Enter your code",
                 "Open your authenticator app and enter the 6-digit code for NetSteg. Lost your phone? "
                 "Enter one of your recovery codes instead.",
                 '<label for="c">Authentication code</label><input id="c" name="code" inputmode="numeric" '
                 'autocomplete="one-time-code" required autofocus placeholder="123 456" maxlength="20" '
                 'style="font-size:1.35rem;letter-spacing:.3em;text-align:center">',
                 "Verify and sign in", "<a href=\"/login\">Use a different account</a>")
# the MFA page has no user-name field
MFA_PAGE = re.sub(r'<label for="u">User name</label><input id="u".*?>\n', "", MFA_PAGE, flags=re.S)

LOGIN_PAGE = _page("Sign in", "/login", "Sign in",
                   "Sign in to scan evidence. Every scan and decision is recorded under your name.",
                   _PW, "Sign in", "New to NetSteg? <a href=\"/signup\">Create an account</a>")
LOGIN_PAGE_NO_SIGNUP = _page("Sign in", "/login", "Sign in",
                             "Sign in to scan evidence. Every scan and decision is recorded under your name.",
                             _PW, "Sign in", "Need an account? Ask your administrator to run "
                                             "<code>netsteg users add &lt;name&gt;</code>.")
SETUP_PAGE = _page("Set up sign-in", "/setup", "Create the first account",
                   "This becomes the administrator account. From then on everyone signs in, and every scan and "
                   "decision is recorded under their name.", _NEW_PW, "Create account and sign in")
SIGNUP_PAGE = _page("Create account", "/signup", "Create your account",
                    "Analyst accounts live on this computer only. Your scans, decisions and notes are recorded "
                    "under this name in the audit log.", _NEW_PW, "Create account",
                    "Already have an account? <a href=\"/login\">Sign in</a>")
