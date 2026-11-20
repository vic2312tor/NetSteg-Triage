"""Helpers for the portal hardening tests: a live scan server on a free port and a raw-socket client.

Raw sockets matter: urllib and browsers normalise "..", so a traversal test through them proves nothing.
Every socket has a short timeout, so a test that would hang fails within seconds instead.
"""
from __future__ import annotations

import socket
import threading
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

TIMEOUT = 5.0


@contextmanager
def portal(root: Path, users=None, sessions=None, **kw):
    """Yield (port, session, handler_class) for a server on 127.0.0.1."""
    from netsteg.scan_server import ScanSession, make_handler

    session = ScanSession(root)
    handler = make_handler(session, users, sessions, **kw)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1], session, handler
    finally:
        httpd.shutdown()
        httpd.server_close()


class Response:
    def __init__(self, raw: bytes):
        self.raw = raw
        head, _, self.body = raw.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ", 2) if lines and lines[0] else []
        self.status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        self.headers: dict[str, str] = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            self.headers[k.strip().lower()] = v.strip()

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def __repr__(self):
        return f"<Response {self.status} {self.raw[:200]!r}>"


def raw_request(port: int, method: str, target: str, headers: dict | None = None, body: bytes = b"",
                host: str | None = "default", close_after_send: bool = True, timeout: float = TIMEOUT) -> Response:
    """Send exactly the bytes given (no normalisation) and read the whole answer."""
    lines = [f"{method} {target} HTTP/1.1"]
    if host == "default":
        host = f"127.0.0.1:{port}"
    if host is not None:
        lines.append(f"Host: {host}")
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    if body and not any(k.lower() == "content-length" for k in (headers or {})):
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    data = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(data)
        if close_after_send:
            s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            try:
                c = s.recv(65536)
            except (ConnectionResetError, TimeoutError):   # no answer in time counts as "no answer"
                break
            if not c:
                break
            chunks.append(c)
    return Response(b"".join(chunks))
