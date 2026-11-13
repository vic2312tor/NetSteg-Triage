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


def audit(root: str | Path, user: str | None, action: str, **fields) -> None:
    rec = {"time": now_iso(), "user": user, "action": action, **fields}
    with open(Path(root) / "audit.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetSteg Scan · Sign in</title>
<style>
  :root { --bg:#0b0f19; --card:#151d30; --text:#f8fafc; --muted:#94a3b8; --border:#243049; --accent:#38bdf8; --high:#ef4444; }
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text);
         font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; padding:1rem; }
  form { width:min(380px,100%); background:var(--card); border:1px solid var(--border); border-radius:12px; padding:2rem; }
  h1 { margin:0 0 .3rem; font-size:1.4rem; } p { margin:0 0 1.5rem; color:var(--muted); font-size:.88rem; }
  label { display:block; font-size:.78rem; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); margin:0 0 .35rem; }
  input { width:100%; padding:.7rem .8rem; margin-bottom:1rem; border-radius:6px; border:1px solid var(--border);
          background:#0f1626; color:var(--text); font:inherit; }
  input:focus { outline:none; border-color:var(--accent); }
  button { width:100%; padding:.75rem; border-radius:6px; border:1px solid var(--accent); background:rgba(56,189,248,.12);
           color:var(--accent); font:inherit; font-weight:700; cursor:pointer; }
  .err { color:var(--high); font-size:.85rem; margin:-.25rem 0 1rem; min-height:1em; }
  .foot { margin-top:1.25rem; color:var(--muted); font-size:.75rem; text-align:center; }
</style></head><body>
<form method="post" action="/login" autocomplete="on">
  <h1>NetSteg Scan</h1>
  <p>Sign in to scan evidence. Every scan and decision is recorded under your name.</p>
  <label for="u">User name</label><input id="u" name="user" autocomplete="username" required autofocus>
  <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
  <div class="err">__ERROR__</div>
  <button type="submit">Sign in</button>
  <div class="foot">M.S. Cybersecurity Capstone · Group 6</div>
</form></body></html>
"""


SETUP_PAGE = LOGIN_PAGE.replace("<title>NetSteg Scan · Sign in</title>", "<title>NetSteg Scan · Set up sign-in</title>") \
    .replace('<form method="post" action="/login" autocomplete="on">', '<form method="post" action="/setup" autocomplete="off">') \
    .replace("<p>Sign in to scan evidence. Every scan and decision is recorded under your name.</p>",
             "<p>Create the first analyst account. From then on everyone must sign in, and every scan "
             "and decision is recorded under their name. Add teammates later with <code>netsteg users add</code>.</p>") \
    .replace('autocomplete="current-password" required>',
             'autocomplete="new-password" required minlength="8">\n  <label for="p2">Confirm password</label>'
             '<input id="p2" name="password2" type="password" autocomplete="new-password" required minlength="8">') \
    .replace('<button type="submit">Sign in</button>', '<button type="submit">Create account and sign in</button>')
