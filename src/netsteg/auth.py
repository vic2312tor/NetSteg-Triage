"""Analyst accounts and sign-in for ``netsteg scan``.

* Accounts live in ``users.json`` in the scan folder. Passwords are never stored:
  only a random salt and a PBKDF2-HMAC-SHA256 hash (600,000 iterations).
* Signing in gives a random session token in an HttpOnly, SameSite=Strict cookie.
  Sessions live in memory and expire after ``SESSION_HOURS`` or on sign-out, so a
  restart signs everyone out.
* Wrong passwords and codes are limited per user name (and per client address, except loopback) with exponential
  backoff (1 s, 2 s, 4 s ... up to 5 minutes): early attempts are refused with 429 and Retry-After,
  never by sleeping in the server. Five wrong codes send you back to the password step.
* Roles: "admin" (the first account) and "analyst". Only an admin may clear the case or sweep folders.
* Optional two-factor sign-in (TOTP, RFC 6238) with any authenticator app, plus
  single-use recovery codes stored only as SHA-256 hashes.
* Every sign-in, scan, reset and decision is appended to ``audit.jsonl`` with the
  analyst's name, so the record shows who handled which evidence and when. Each entry
  is chained to the one before by HMAC-SHA256 under a per-install key kept outside the
  case folder (``~/.netsteg/audit.key``); see ``verify_audit`` and SECURITY.md.

This protects a page on one analyst's laptop or a lab machine. It is not a
substitute for running the tool on a properly secured server.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl                       # POSIX: lock users.json across processes
except ImportError:                    # Windows: the in-process lock only
    fcntl = None

ITERATIONS = 600_000
SESSION_HOURS = 8
MIN_PASSWORD = 8
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,32}$")
ROLES = ("admin", "analyst")
MFA_TRIES = 5                     # wrong codes before the password has to be entered again


def _hash(password: str, salt: bytes, iterations: int = ITERATIONS) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AccountExists(ValueError):
    """``add(new=True)`` for a name that exists, or ``add(first=True)`` once any account exists."""


_STORE_LOCKS: dict[str, threading.Lock] = {}   # users.json path -> lock shared by every UserStore in the process
_STORE_LOCKS_GUARD = threading.Lock()


def _store_lock(path: Path) -> threading.Lock:
    key = os.path.realpath(path)
    with _STORE_LOCKS_GUARD:
        return _STORE_LOCKS.setdefault(key, threading.Lock())


class UserStore:
    """Accounts in ``users.json``, safe with the portal and ``netsteg users`` writing at the same time.

    Every change runs under one lock: a ``threading.Lock`` shared by all stores for that file in this
    process, plus an ``fcntl`` lock on ``users.json.lock`` across processes (skipped where there is no
    fcntl, i.e. Windows). Inside it the file is read again, the change is applied to that fresh copy, and
    the result is written to a 0600 temp file in the same folder, flushed and swapped in with
    ``os.replace``. So no change is lost, and a crash before the swap leaves the old file whole. Reads
    reload the file when it changed on disk, so the portal sees accounts added or removed by the CLI.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = _store_lock(self.path)
        self._sig = None
        self._users: dict = {}
        self._refresh()

    # -- reading
    def _stat(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        return (st.st_ino, st.st_size, st.st_mtime_ns)

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def _refresh(self) -> None:
        sig = self._stat()
        if sig != self._sig:
            self._users, self._sig = self._load(), sig

    @property
    def users(self) -> dict:
        """All accounts, as on disk now (reloaded when the file changed)."""
        self._refresh()
        return self._users

    # -- writing
    @contextlib.contextmanager
    def _locked(self):
        with self._lock:
            if fcntl is None:
                yield
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(f"{self.path}.lock", os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)                       # closing releases the lock

    @contextlib.contextmanager
    def _change(self):
        """``with self._change() as users:`` edit ``users`` (fresh from disk); it is saved if it changed.
        An exception inside leaves the file and this store as they were."""
        with self._locked():
            users = self._load()
            before = json.dumps(users, sort_keys=True)
            yield users
            if json.dumps(users, sort_keys=True) != before:
                self._write(users)
            self._users, self._sig = users, self._stat()

    def _write(self, users: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp")   # mode 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(users, indent=2) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        try:
            os.chmod(self.path, 0o600)             # mkstemp already made it 0600; keeps it so on odd umasks
        except OSError:
            pass

    def __bool__(self) -> bool:
        return bool(self.users)

    def add(self, name: str, password: str, role: str | None = None, *, new: bool = False, first: bool = False) -> None:
        """Add an account, or reset an existing one's password. ``role=None`` keeps the existing role
        (a new account becomes an analyst). ``new=True`` (sign-up) refuses a name that exists and
        ``first=True`` (first-run setup) refuses once any account exists, both checked under the lock,
        so a request racing another writer cannot reset someone's password or add a second admin."""
        if not NAME_RE.match(name):
            raise ValueError("user name: 2-32 letters, digits, dot, dash or underscore")
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
        if role is not None and role not in ROLES:
            raise ValueError(f"role must be one of: {', '.join(ROLES)}")
        salt = secrets.token_bytes(16)
        digest = _hash(password, salt)             # slow on purpose: done before taking the lock
        with self._change() as users:
            if first and users:
                raise AccountExists("accounts already exist: sign in instead")
            if new and name in users:
                raise AccountExists("that user name is taken")
            keep = users.get(name, {})             # resetting a password keeps two-factor settings and role
            users[name] = {**keep, "salt": salt.hex(), "hash": digest, "iterations": ITERATIONS,
                           "role": role or keep.get("role") or "analyst", "created": keep.get("created", now_iso())}

    def role(self, name: str | None) -> str | None:
        u = self.users.get(name or "")
        return None if u is None else u.get("role", "analyst")

    def is_admin(self, name: str | None) -> bool:
        return self.role(name) == "admin"

    def set_role(self, name: str, role: str) -> None:
        if role not in ROLES:
            raise ValueError(f"role must be one of: {', '.join(ROLES)}")
        with self._change() as users:
            if name not in users:
                raise ValueError(f"no account named {name}")
            users[name]["role"] = role

    def remove(self, name: str) -> bool:
        with self._change() as users:
            return users.pop(name, None) is not None

    def get(self, name: str) -> dict:
        raw = self.users.get(name) or {}
        u = dict(raw)
        for k in ("salt", "hash", "mfa_secret", "mfa_pending", "recovery"):
            u.pop(k, None)
        u["mfa"] = bool(raw.get("mfa_secret"))
        u["recovery_left"] = len(raw.get("recovery") or [])
        return u

    def touch(self, name: str) -> None:
        with self._change() as users:
            if name in users:
                users[name]["last_login"] = now_iso()

    def set_password(self, name: str, old: str, new: str) -> None:
        if not self.check(name, old):
            raise ValueError("current password is wrong")
        if len(new) < MIN_PASSWORD:
            raise ValueError(f"new password must be at least {MIN_PASSWORD} characters")
        salt = secrets.token_bytes(16)
        digest = _hash(new, salt)
        with self._change() as users:
            if name not in users:
                raise ValueError(f"no account named {name}")
            users[name].update(salt=salt.hex(), hash=digest, iterations=ITERATIONS, password_changed=now_iso())

    # -- two-factor
    def has_mfa(self, name: str) -> bool:
        return bool((self.users.get(name) or {}).get("mfa_secret"))

    def mfa_begin(self, name: str) -> str:
        """Start enrolment: a new secret, kept pending until the user proves their app has it."""
        sec = totp_secret()
        with self._change() as users:
            if name not in users:
                raise ValueError(f"no account named {name}")
            users[name]["mfa_pending"] = sec
        return sec

    def mfa_pending(self, name: str) -> str | None:
        return (self.users.get(name) or {}).get("mfa_pending")

    @staticmethod
    def _new_recovery(u: dict) -> list[str]:
        codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(N_RECOVERY)]
        u["recovery"] = [_code_hash(c) for c in codes]
        return codes

    def mfa_enable(self, name: str, code: str) -> list[str] | None:
        """Confirm enrolment with a code from the app. Returns the recovery codes (shown once)."""
        with self._change() as users:
            u = users.get(name) or {}
            sec = u.get("mfa_pending")
            step = totp_match(sec, code) if sec else None
            if step is None:
                return None
            u.update(mfa_secret=sec, mfa_since=now_iso(), mfa_last_step=step)
            u.pop("mfa_pending", None)
            return self._new_recovery(u)

    @staticmethod
    def _mfa_use(u: dict, code: str) -> str | None:
        """Check ``code`` against ``u`` and use it up (TOTP step or recovery code); called under the lock,
        so the same code cannot be accepted twice by two processes."""
        sec = u.get("mfa_secret")
        if not sec:
            return None
        step = totp_match(sec, code, u.get("mfa_last_step", -1))
        if step is not None:
            u["mfa_last_step"] = step
            return "totp"
        h = _code_hash(code or "")
        rec = u.get("recovery") or []
        for i, x in enumerate(rec):
            if hmac.compare_digest(x, h):
                rec.pop(i)
                return "recovery"
        return None

    def mfa_check(self, name: str, code: str) -> str | None:
        """'totp' or 'recovery' if ``code`` is valid (a recovery code is used up), else None."""
        with self._change() as users:
            return self._mfa_use(users.get(name) or {}, code)

    def mfa_regenerate(self, name: str, code: str) -> list[str] | None:
        with self._change() as users:
            u = users.get(name) or {}
            if self._mfa_use(u, code) is None:
                return None
            return self._new_recovery(u)

    def mfa_disable(self, name: str) -> bool:
        with self._change() as users:
            u = users.get(name)
            if not u or not u.get("mfa_secret"):
                return False
            for k in ("mfa_secret", "mfa_pending", "mfa_since", "mfa_last_step", "recovery"):
                u.pop(k, None)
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


class Throttle:
    """Failed sign-in checks per key ("user:<name>", "addr:<ip>") with exponential backoff.

    After the n-th failure a key is locked for 2**(n-1) seconds (1, 2, 4 ... capped at ``CAP``). Callers
    ask :meth:`wait` first and refuse with 429 + Retry-After while it is positive: nothing sleeps, so a
    guesser holds no server thread, and a refused attempt costs no password hash. Unknown user names are
    counted exactly like real ones, so a lockout says nothing about whether a name exists. A key with no
    failure for ``FORGET`` seconds starts again from 1 s. At most ``MAX_KEYS`` keys are kept; when full,
    the key dropped is an unlocked one with the fewest failures (then the oldest), so spraying throwaway
    names cannot push out a name that is under attack.
    """
    BASE, CAP, FORGET, MAX_KEYS = 1.0, 300.0, 3600.0, 10_000

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._k: dict[str, list[float]] = {}           # key -> [failures, locked_until, last_failure]
        self._lock = threading.Lock()

    def wait(self, *keys: str) -> int:
        """Whole seconds until every key may try again (0 = now)."""
        now = self.clock()
        with self._lock:
            w = max((self._k[k][1] - now for k in keys if k in self._k), default=0.0)
        return math.ceil(w) if w > 0 else 0

    def fail(self, *keys: str) -> int:
        """Record one failure against each key; returns the new lock in seconds."""
        now, lock = self.clock(), 0.0
        with self._lock:
            for k in keys:
                v = self._k.pop(k, None)
                if v is None or now - v[2] > self.FORGET:
                    v = [0, 0.0, now]
                v[0] += 1
                d = min(self.CAP, self.BASE * 2 ** min(v[0] - 1, 20))
                v[1], v[2] = now + d, now
                self._k[k] = v                          # re-inserted: dict order is oldest failure first
                lock = max(lock, d)
            while len(self._k) > self.MAX_KEYS:
                drop = min(self._k, key=lambda x: (self._k[x][1] > now, self._k[x][0], self._k[x][2]))
                self._k.pop(drop)
        return math.ceil(lock)

    def clear(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._k.pop(k, None)


class Sessions:
    def __init__(self, hours: float = SESSION_HOURS, clock=time.monotonic):
        self.ttl = hours * 3600
        self._s: dict[str, tuple[str, float]] = {}
        self._pending: dict[str, list] = {}
        self._lock = threading.Lock()
        self.throttle = Throttle(clock)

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
            now = time.time()
            for t in [t for t, v in self._pending.items() if v[1] < now]:
                self._pending.pop(t, None)
            self._pending[token] = [user, now + minutes * 60, 0]      # user, expiry, wrong codes
        return token

    def pending_user(self, token: str | None, consume: bool = False) -> str | None:
        with self._lock:
            p = self._pending
            v = p.get(token or "")
            if v is None or v[1] < time.time():
                p.pop(token or "", None)
                return None
            if consume:
                p.pop(token, None)
            return v[0]

    def pending_failed(self, token: str | None) -> int:
        """Count a wrong code against this half-finished sign-in. At ``MFA_TRIES`` it is ended, so the
        password has to be entered again. Returns the count so far."""
        with self._lock:
            v = self._pending.get(token or "")
            if v is None:
                return MFA_TRIES
            v[2] += 1
            if v[2] >= MFA_TRIES:
                self._pending.pop(token, None)
            return v[2]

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



_AUDIT_LOCK = threading.Lock()
GENESIS = "0" * 64
MAC = "hmac-sha256"                 # marks a keyed link; entries without it are the older plain SHA-256 chain
_KEYS: dict[str, bytes] = {}        # key file path -> key, so the file is read once per process


def netsteg_home() -> Path:
    """Per-install folder outside every case: ``$NETSTEG_HOME``, else ``~/.netsteg``."""
    return Path(os.environ.get("NETSTEG_HOME") or Path.home() / ".netsteg")


def audit_key_path() -> Path:
    return netsteg_home() / "audit.key"


def _read_key(path: Path) -> bytes:
    raw = path.read_bytes()
    if len(raw) != 32:
        raise ValueError(f"audit key {path} is {len(raw)} bytes, not 32: restore it from backup "
                         "(entries written under the old key can only be verified with it)")
    return raw


def load_audit_key(path: str | Path | None = None, create: bool = True) -> bytes:
    """The 32-byte audit key. Created on first use with ``secrets.token_bytes(32)`` in a 0700 folder,
    file mode 0600. It is never written to a case folder, logged or exported."""
    p = Path(path) if path else audit_key_path()
    if str(p) in _KEYS:
        return _KEYS[str(p)]
    if not p.exists() and create:
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        except FileExistsError:            # another process made it first: use theirs
            pass
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(secrets.token_bytes(32))
    key = _read_key(p)
    if os.name == "posix":                 # tighten a key copied in with looser permissions
        for target, mode in ((p, 0o600), (p.parent, 0o700)):
            try:
                if target.stat().st_mode & 0o077:
                    os.chmod(target, mode)
            except OSError:
                pass
    _KEYS[str(p)] = key
    return key


def key_id(key: bytes) -> str:
    """A short public fingerprint of the key, so "wrong key" can be told apart from "edited"."""
    return hashlib.sha256(b"netsteg-audit-key-id" + key).hexdigest()[:12]


def _body(rec: dict) -> bytes:
    return json.dumps({k: v for k, v in rec.items() if k not in ("prev", "hash")},
                      sort_keys=True, separators=(",", ":")).encode()


def _entry_hash(prev: str, rec: dict) -> str:
    """The older, unkeyed link: SHA-256 of the previous hash and the entry."""
    return hashlib.sha256(prev.encode() + _body(rec)).hexdigest()


def _entry_mac(key: bytes, prev: str, rec: dict) -> str:
    return hmac.new(key, prev.encode() + _body(rec), hashlib.sha256).hexdigest()


_TAIL_BLOCK = 65536


def _last_hash(path: Path) -> str:
    """The hash of the last complete entry, reading the file backwards 64 KB at a time.

    Only the tail is read (the log can grow large), but as far back as needed: one entry may be
    larger than a block, and a final line cut off by a crash is skipped for the one before it."""
    if not path.exists():
        return GENESIS
    with open(path, "rb") as f:
        pos = f.seek(0, os.SEEK_END)
        partial = b""                                # the start of a line whose beginning is not read yet
        while pos > 0:
            step = min(_TAIL_BLOCK, pos)
            pos -= step
            f.seek(pos)
            lines = (f.read(step) + partial).split(b"\n")
            partial = lines.pop(0) if pos else b""
            for line in reversed(lines):
                if not line.strip():
                    continue
                try:
                    return json.loads(line).get("hash") or GENESIS
                except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
                    continue
    return GENESIS


def audit_head(root: str | Path) -> str | None:
    """The newest link's hash (not re-verified; ``verify_audit`` does that), or None for an empty log."""
    h = _last_hash(Path(root) / "audit.jsonl")
    return None if h == GENESIS else h


def audit(root: str | Path, user: str | None, action: str, **fields) -> None:
    """Append one entry, chained to the one before by HMAC-SHA256 under this install's key.

    Without the key nobody can rewrite an entry and recompute the links after it."""
    path = Path(root) / "audit.jsonl"
    key = load_audit_key()
    with _AUDIT_LOCK:
        prev = _last_hash(path)
        rec = {"time": now_iso(), "user": user, "action": action, **fields, "mac": MAC, "kid": key_id(key)}
        rec["prev"], rec["hash"] = prev, _entry_mac(key, prev, rec)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")


def verify_audit(root: str | Path, anchor: str | None = None, key: bytes | str | Path | None = None) -> dict:
    """Recompute the chain. Any edited, deleted, inserted or reordered entry breaks it at that line.

    ``status`` is "ok", "empty", "broken", "unkeyed" (an older plain SHA-256 chain with no keyed entry:
    consistent, but anyone who could edit the folder could have rebuilt it) or "anchor_missing"
    (``anchor``, a head hash noted outside this computer earlier, is not in the chain: entries after it
    were removed or the chain was rebuilt). ``ok`` is True only for "ok" and "empty". ``key`` is the key
    bytes or a key file (default: this install's key)."""
    path = Path(root) / "audit.jsonl"
    out = {"ok": True, "status": "empty", "entries": 0, "chained": 0, "keyed": 0, "unkeyed": 0, "legacy": 0,
           "broken_at": None, "reason": "", "head": GENESIS, "anchor": None}
    if not path.exists():
        return out
    if key is None:
        key = load_audit_key(create=False) if audit_key_path().exists() else None
    elif not isinstance(key, bytes):
        key = load_audit_key(key, create=False)
    kid = key_id(key) if key else None

    lines = path.read_text(encoding="utf-8").splitlines()

    def broken(n, reason):
        return {**out, "ok": False, "status": "broken", "broken_at": n, "reason": reason,
                "entries": sum(1 for x in lines if x.strip())}

    prev, hashes = None, {}
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        out["entries"] += 1
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return broken(n, "line is not valid JSON")
        if not isinstance(rec, dict):
            return broken(n, "line is not an audit entry")
        if "hash" not in rec:
            if prev is not None:
                return broken(n, "unchained entry inside the chain")
            out["legacy"] += 1                     # written before chaining existed
            continue
        if rec.get("prev") != (GENESIS if prev is None else prev):
            return broken(n, "does not follow the entry before it (deleted, inserted or reordered)")
        if rec.get("mac") == MAC:
            if key is None:
                return broken(n, f"keyed entry, but this install has no audit key ({audit_key_path()}); "
                                 "verify with --key and a copy of the key that wrote it")
            if not hmac.compare_digest(_entry_mac(key, rec["prev"], rec), str(rec.get("hash"))):
                why = ("written under a different key (key id %s, this key %s): wrong key, or the chain was "
                       "rebuilt elsewhere" % (rec.get("kid"), kid)) if rec.get("kid") != kid else \
                      "contents were changed after it was written (or the key is wrong)"
                return broken(n, why)
            out["keyed"] += 1
        else:
            if out["keyed"]:
                return broken(n, "unkeyed entry after keyed ones (a keyed entry was rewritten without the key)")
            if _entry_hash(rec["prev"], rec) != rec["hash"]:
                return broken(n, "contents were changed after it was written")
            out["unkeyed"] += 1
        prev = rec["hash"]
        out["chained"] += 1
        hashes.setdefault(prev, n)
    out["head"] = prev or GENESIS
    if out["chained"]:
        out["status"] = "ok" if out["keyed"] else "unkeyed"
        out["ok"] = bool(out["keyed"])
        if not out["keyed"]:
            out["reason"] = ("older unkeyed chain: written before keyed chaining, so anyone who could edit the "
                             "case folder could have rebuilt it")
    if anchor:
        a = anchor.strip().lower()
        found = hashes.get(a)
        if found is None:
            return {**out, "ok": False, "status": "anchor_missing", "anchor": {"given": a, "found_at": None},
                    "reason": "the anchor you noted is not in this chain: entries after it were removed, "
                              "or the chain was rebuilt"}
        lines_after = sum(1 for v in hashes.values() if v > found)
        out["anchor"] = {"given": a, "found_at": found, "after": lines_after}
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
