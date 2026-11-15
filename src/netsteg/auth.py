"""Analyst accounts and sign-in for ``netsteg scan``.

* Accounts live in ``users.json`` in the scan folder. Passwords are never stored:
  only a random salt and a PBKDF2-HMAC-SHA256 hash (600,000 iterations).
* Signing in gives a random session token in an HttpOnly, SameSite=Strict cookie.
  Sessions live in memory and expire after ``SESSION_HOURS`` or on sign-out, so a
  restart signs everyone out.
* Repeated wrong passwords from one address are slowed down.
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

    def add(self, name: str, password: str, role: str = "analyst") -> None:
        if not NAME_RE.match(name):
            raise ValueError("user name: 2-32 letters, digits, dot, dash or underscore")
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
        salt = secrets.token_bytes(16)
        self.users[name] = {"salt": salt.hex(), "hash": _hash(password, salt), "iterations": ITERATIONS,
                            "role": role, "created": self.users.get(name, {}).get("created", now_iso())}
        self._save()

    def remove(self, name: str) -> bool:
        found = self.users.pop(name, None) is not None
        if found:
            self._save()
        return found

    def check(self, name: str, password: str) -> bool:
        u = self.users.get(name)
        if u is None:
            _hash(password, b"\0" * 16)            # same work either way: no timing hint
            return False
        got = _hash(password, bytes.fromhex(u["salt"]), u.get("iterations", ITERATIONS))
        return hmac.compare_digest(got, u["hash"])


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
