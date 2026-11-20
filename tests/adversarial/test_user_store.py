"""users.json under concurrent writers: portal threads, the portal and `netsteg users` at once, a crash.

Every change is made under one lock (a threading.Lock in the process plus an fcntl lock on
``users.json.lock`` across processes; Windows skips fcntl), re-reads the file first, writes a
0600 temp file in the same folder and swaps it in with os.replace. So no change is lost, a
change made by another process is seen, and a crash leaves the old file whole.

PBKDF2 at 600,000 iterations would make these tests slow; ``fast_hash`` swaps in 1,000.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from netsteg import auth

SRC = str(Path(auth.__file__).resolve().parents[1])
FAST = ("import hashlib, netsteg.auth as a\n"
        "a._hash = lambda p, s, i=1000: hashlib.pbkdf2_hmac('sha256', p.encode(), s, 1000).hex()\n")


@pytest.fixture(autouse=True)
def fast_hash(monkeypatch):
    monkeypatch.setattr(auth, "_hash", lambda p, s, i=1000: hashlib.pbkdf2_hmac("sha256", p.encode(), s, 1000).hex())


def _run(code: str, *args: str, stdin: str | None = None, timeout: float = 30) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": SRC + os.pathsep + os.environ.get("PYTHONPATH", "")}
    return subprocess.run([sys.executable, "-c", FAST + code, *args], input=stdin, capture_output=True,
                          text=True, env=env, timeout=timeout)


def test_20_threads_adding_users_at_once_lose_none(tmp_path):
    path = tmp_path / "users.json"
    shared = auth.UserStore(path)
    errors, start = [], threading.Barrier(20)

    def add(i):
        try:
            start.wait()
            # half share the portal's one store, half use their own (like separate handlers)
            (shared if i % 2 else auth.UserStore(path)).add(f"user{i:02d}", "password1")
        except Exception as exc:                      # noqa: BLE001 - collected for the assertion
            errors.append(repr(exc))

    threads = [threading.Thread(target=add, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
    on_disk = json.loads(path.read_text())
    assert sorted(on_disk) == [f"user{i:02d}" for i in range(20)]
    assert sorted(shared.users) == sorted(on_disk)


def test_cli_add_while_the_server_changes_a_password_loses_neither(tmp_path):
    path = tmp_path / "users.json"
    server = auth.UserStore(path)                     # the portal loads users.json once, at start
    server.add("alice", "password1", role="admin")
    cli = _run("import sys; from netsteg import cli; sys.exit(cli.main(['users', 'add', 'bob', '--password-stdin', "
               "'--work', sys.argv[1]]))", str(tmp_path), stdin="password2\n")
    assert cli.returncode == 0, cli.stderr
    server.set_password("alice", "password1", "password3")      # the portal still has its old copy in memory
    again = auth.UserStore(path)
    assert again.check("alice", "password3"), "the server's password change was lost"
    assert again.check("bob", "password2"), "the CLI's new account was lost"
    assert server.check("bob", "password2"), "the server does not see the CLI's account"


def test_cli_remove_is_seen_by_the_running_server(tmp_path):
    path = tmp_path / "users.json"
    server = auth.UserStore(path)
    server.add("alice", "password1", role="admin")
    server.add("mallory", "password1")
    cli = _run("import sys; from netsteg import cli; sys.exit(cli.main(['users', 'remove', 'mallory', "
               "'--work', sys.argv[1]]))", str(tmp_path))
    assert cli.returncode == 0, cli.stderr
    assert not server.check("mallory", "password1"), "a removed account can still sign in"
    assert "mallory" not in server.users
    server.touch("alice")                                       # and a later server write does not bring it back
    assert "mallory" not in json.loads(path.read_text())


def test_processes_and_threads_writing_together_lose_nothing(tmp_path):
    path = tmp_path / "users.json"
    server = auth.UserStore(path)
    server.add("alice", "password1", role="admin")
    code = ("import sys; from netsteg.auth import UserStore\n"
            "for i in range(5):\n"
            "    UserStore(sys.argv[1]).add(f'p{sys.argv[2]}u{i}', 'password1')\n")
    env = {**os.environ, "PYTHONPATH": SRC + os.pathsep + os.environ.get("PYTHONPATH", "")}
    procs = [subprocess.Popen([sys.executable, "-c", FAST + code, str(path), str(k)], env=env) for k in range(4)]
    pw = "password1"
    for n in range(10):                                         # the portal changes alice's password meanwhile
        server.set_password("alice", pw, f"password-{n}")
        pw = f"password-{n}"
    for p in procs:
        assert p.wait(timeout=60) == 0
    final = auth.UserStore(path)
    assert sorted(final.users) == sorted(["alice"] + [f"p{k}u{i}" for k in range(4) for i in range(5)])
    assert final.check("alice", pw)


def test_a_crash_before_replace_leaves_the_old_file_intact(tmp_path, monkeypatch):
    path = tmp_path / "users.json"
    store = auth.UserStore(path)
    store.add("alice", "password1", role="admin")
    before = path.read_bytes()

    def crash(*_a, **_k):
        raise OSError("simulated crash before the swap")
    monkeypatch.setattr(auth.os, "replace", crash)
    with pytest.raises(OSError, match="simulated crash"):
        store.add("bob", "password2")
    monkeypatch.undo()
    assert path.read_bytes() == before                          # old file whole and unchanged
    assert sorted(p.name for p in tmp_path.iterdir() if p.name != "users.json.lock") == ["users.json"], \
        "temp file left behind"
    assert "bob" not in store.users, "the store reports a change that never reached the disk"
    store.touch("alice")                                        # the next good write does not smuggle bob in
    assert "bob" not in json.loads(path.read_text())


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_users_file_is_0600_from_the_moment_it_is_written(tmp_path, monkeypatch):
    path = tmp_path / "users.json"
    seen = []
    real = os.replace

    def spy(src, dst):
        seen.append(stat.S_IMODE(os.stat(src).st_mode))
        return real(src, dst)
    monkeypatch.setattr(auth.os, "replace", spy)
    old = os.umask(0o022)
    try:
        auth.UserStore(path).add("alice", "password1")
    finally:
        os.umask(old)
    assert seen and all(m == 0o600 for m in seen), [oct(m) for m in seen]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_without_fcntl_the_store_still_works(tmp_path, monkeypatch):
    """Windows has no fcntl: the in-process lock still applies and nothing crashes."""
    monkeypatch.setattr(auth, "fcntl", None)
    store = auth.UserStore(tmp_path / "users.json")
    store.add("alice", "password1")
    store.set_role("alice", "admin")
    assert auth.UserStore(tmp_path / "users.json").is_admin("alice")


def test_sign_up_cannot_overwrite_an_account_created_after_its_check(tmp_path):
    """The portal checks "name free?" and then adds. If another writer creates that name in between,
    a plain add() would reset that account's password; the check must happen under the lock."""
    path = tmp_path / "users.json"
    portal = auth.UserStore(path)
    portal.add("alice", "password1", role="admin")
    assert "bob" not in portal.users                            # the portal's check passes...
    auth.UserStore(path).add("bob", "bobs-own-pw")              # ...then bob is created elsewhere
    with pytest.raises(auth.AccountExists):
        portal.add("bob", "attacker-pw", role="analyst", new=True)
    assert auth.UserStore(path).check("bob", "bobs-own-pw")


def test_first_run_setup_cannot_add_a_second_admin(tmp_path):
    path = tmp_path / "users.json"
    a, b = auth.UserStore(path), auth.UserStore(path)           # two setup requests both saw no accounts
    a.add("first", "password1", role="admin", first=True)
    with pytest.raises(auth.AccountExists):
        b.add("second", "password1", role="admin", first=True)
    assert sorted(auth.UserStore(path).users) == ["first"]


class _StaleView(auth.UserStore):
    """A store whose reads miss accounts named in ``hide``: what a request sees when another writer
    creates them between its check and its write."""
    hide: set = set()

    @property
    def users(self) -> dict:
        return {k: v for k, v in super().users.items() if k not in self.hide}


def test_portal_sign_up_race_answers_taken_and_keeps_the_password(tmp_path):
    from _portal import portal, raw_request
    path = tmp_path / "s" / "users.json"
    path.parent.mkdir()
    auth.UserStore(path).add("alice", "password1", role="admin")
    auth.UserStore(path).add("bob", "bobs-own-pw")
    store = _StaleView(path)
    store.hide = {"bob"}
    with portal(tmp_path / "s", store, allow_signup=True) as (port, _s, _h):
        r = raw_request(port, "POST", "/signup", body=b"user=bob&password=attacker-pw&password2=attacker-pw")
    assert r.status != 303 and "taken" in r.text
    assert auth.UserStore(path).check("bob", "bobs-own-pw")


def test_portal_setup_race_sends_the_loser_to_sign_in(tmp_path):
    from _portal import portal, raw_request
    path = tmp_path / "s" / "users.json"
    path.parent.mkdir()
    auth.UserStore(path).add("first", "password1", role="admin")
    store = _StaleView(path)
    store.hide = {"first"}                                      # this request still sees an empty store
    with portal(tmp_path / "s", store) as (port, _s, _h):
        r = raw_request(port, "POST", "/setup", body=b"user=second&password=abcdefgh1&password2=abcdefgh1")
    assert r.status == 303 and r.headers.get("location") == "/login" and "set-cookie" not in r.headers
    assert sorted(auth.UserStore(path).users) == ["first"]
