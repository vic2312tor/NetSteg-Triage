"""SMTP / MIME attachment extraction from reassembled TCP streams (WS1, task T-018).

For every message sent in an SMTP session this:

* follows the client's commands (MAIL FROM, RCPT TO, DATA) to find each message;
* takes the message up to the "<CRLF>.<CRLF>" terminator and removes dot-stuffing
  (RFC 5321, section 4.5.2);
* parses the MIME tree and decodes every part (Base64 or quoted-printable;
  Freed & Borenstein, 1996), including attachments inside forwarded messages.

A message with no terminator (capture cut off) yields parts marked "truncated".
A part whose transfer encoding cannot be reversed is "corrupt". Sessions that
switch to TLS with STARTTLS cannot be read and are reported, not guessed at.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser

from netsteg.extraction.tcp import Stream


@dataclass
class MailPart:
    stream_id: int
    client: str
    server: str
    first_ts: float
    message_index: int
    mail_from: str | None
    rcpt_to: list
    subject: str | None
    filename: str | None
    content_type: str
    transfer_encoding: str | None
    body: bytes
    status: str          # complete | truncated | corrupt
    note: str = ""


def _undot(msg: bytes) -> bytes:
    """Reverse SMTP dot-stuffing: a line starting with '..' had one '.' added by the sender."""
    return re.sub(rb"(?m)^\.\.", b".", msg)


def _messages(c2s: bytes):
    """Yield (mail_from, rcpt_list, raw_message, terminated, note) for each DATA in a session."""
    pos, mail_from, rcpts = 0, None, []
    while pos < len(c2s):
        eol = c2s.find(b"\r\n", pos)
        if eol < 0:
            return
        line = c2s[pos:eol]
        cmd = line[:10].upper()
        pos = eol + 2
        if cmd.startswith(b"MAIL FROM:"):
            mail_from, rcpts = line[10:].strip().decode("latin-1").strip("<>"), []
        elif cmd.startswith(b"RCPT TO:"):
            rcpts.append(line[8:].strip().decode("latin-1").strip("<>"))
        elif cmd.startswith(b"STARTTLS"):
            yield mail_from, rcpts, b"", False, "STARTTLS: rest of session encrypted, not readable"
            return
        elif cmd.startswith(b"BDAT"):
            yield mail_from, rcpts, b"", False, "BDAT (CHUNKING) not supported yet"
            return
        elif cmd.rstrip() == b"DATA":
            end = c2s.find(b"\r\n.\r\n", pos)
            if end < 0:
                yield mail_from, rcpts, c2s[pos:], False, "message has no end marker (capture cut off)"
                return
            yield mail_from, rcpts, c2s[pos:end + 2], True, ""
            pos = end + 5


def _decode_part(part) -> tuple[bytes, str | None]:
    """Decode one MIME part strictly, so damage is reported instead of silently skipped."""
    cte = (part.get("Content-Transfer-Encoding") or "").strip().lower()
    raw = part.get_payload(decode=False)
    if isinstance(raw, list):
        return b"", None
    if cte == "base64":
        text = re.sub(r"\s+", "", raw if isinstance(raw, str) else raw.decode("ascii", "replace"))
        try:
            return base64.b64decode(text, validate=True), None
        except (binascii.Error, ValueError) as exc:
            usable = text[: len(text) // 4 * 4]
            try:
                return base64.b64decode(usable), f"base64 decode failed: {exc}"
            except (binascii.Error, ValueError):
                return b"", f"base64 decode failed: {exc}"
    return part.get_payload(decode=True) or b"", None


def extract_smtp(stream: Stream) -> list[MailPart]:
    """Every non-container MIME part of every message sent in one SMTP session."""
    c2s, s2c = stream.c2s.data, stream.s2c.data
    if not (s2c.startswith(b"220") or c2s[:4].upper() in (b"EHLO", b"HELO")):
        return []
    parts = []
    for idx, (mail_from, rcpts, raw, terminated, note) in enumerate(_messages(c2s)):
        if not raw:
            parts.append(MailPart(stream.stream_id, stream.client, stream.server, stream.first_ts, idx,
                                  mail_from, rcpts, None, None, "", None, b"", "corrupt", note))
            continue
        msg = BytesParser(policy=policy.default).parsebytes(_undot(raw))
        subject = msg.get("Subject")
        for part in msg.walk():
            if part.is_multipart() or part.get_content_type() == "message/rfc822":
                continue
            body, err = _decode_part(part)
            status, why = "complete", ""
            if not terminated:
                status, why = "truncated", note
            elif err:
                status, why = "corrupt", err
            parts.append(MailPart(
                stream.stream_id, stream.client, stream.server, stream.first_ts, idx,
                mail_from, rcpts, str(subject) if subject else None, part.get_filename(),
                part.get_content_type(), part.get("Content-Transfer-Encoding"), body, status, why))
    return parts
