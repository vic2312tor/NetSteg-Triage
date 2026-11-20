"""FTP file extraction from reassembled TCP streams (WS1, task T-031, Tier 3).

FTP moves each file on its own *data* connection; the *control* connection
(normally port 21) only carries commands. To recover a file with its name this:

* finds control connections (port 21, or a "220" greeting followed by FTP commands);
* follows the client's commands and the server's replies to learn where each data
  connection will be opened: ``PASV`` / ``EPSV`` (server listens, the address is in
  the 227 / 229 reply) or ``PORT`` / ``EPRT`` (client listens);
* pairs every ``RETR`` (download), ``STOR`` / ``STOU`` / ``APPE`` (upload) with its
  data connection and takes that connection's bytes as the file.

The transfer's final reply decides the status: 226/250 with no missing bytes is
"complete"; a 4xx/5xx reply, a hole in the data stream, or a ``REST`` restart
offset makes it "truncated". Type A (ASCII) transfers are flagged because the
sender may have rewritten line endings, which would corrupt a binary file.

Not handled: FTPS. After a successful ``AUTH TLS`` the control channel is
encrypted, so nothing further in that session is read or guessed at.

Numbers on the control connection are hostile input: a REST offset, a PORT / EPRT
argument or a 227 / 229 reply must be plain ASCII digits in range, or it is
ignored and recorded as "malformed FTP command (possible evasion)". (Python's
``isdigit`` and ``\\d`` accept characters like "²" or Arabic-Indic digits, and
``int`` refuses strings over 4300 digits, so either used to crash extraction.)
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from netsteg.extraction.tcp import Direction, Stream

_TRANSFER = {"RETR": "download", "STOR": "upload", "STOU": "upload", "APPE": "upload"}
SYNTAX_FINDING = "malformed FTP command (possible evasion)"
_OCTET = r"(?<![0-9])([0-9]{1,3})"
_PASV = re.compile(r",".join([_OCTET] * 6) + r"(?![0-9])")
_EPSV = re.compile(r"\((.)\1\1([0-9]{1,5})\1\)")
_FTP_VERBS = re.compile(rb"(?im)^(USER|PASS|PASV|EPSV|PORT|EPRT|RETR|STOR|TYPE|QUIT|AUTH|FEAT|SYST) ?")


@dataclass
class FtpObject:
    stream_id: int            # the DATA connection (where the bytes are)
    control_stream_id: int
    client: str               # FTP client "ip:port" on the control connection
    server: str
    first_ts: float           # when the data connection opened
    command: str              # RETR | STOR | STOU | APPE
    direction: str            # download | upload
    filename: str | None
    user: str | None
    mode: str                 # passive | active
    transfer_type: str        # I (binary) | A (ASCII) | ...
    reply_code: int | None    # the server's final reply to the transfer command
    src: str                  # sender of the file bytes
    dst: str
    body: bytes
    status: str               # complete | truncated | corrupt
    note: str = ""
    stream_gaps: int = 0
    stream_conflicts: int = 0


def _host(addr: str) -> str:
    """'10.0.0.1:21' -> '10.0.0.1'; '[::1]:21' -> '::1'."""
    host = addr.rsplit(":", 1)[0]
    return host.strip("[]")


def _port(addr: str) -> int:
    return int(addr.rsplit(":", 1)[1])


def _is_control(s: Stream) -> bool:
    if _port(s.server) == 21:
        return True
    return s.s2c.data[:4] in (b"220 ", b"220-") and bool(_FTP_VERBS.search(s.c2s.data[:512]))


def _commands(c2s: bytes) -> list[tuple[str, str]]:
    """Client command lines as (VERB, argument). A final line with no CRLF is ignored."""
    out = []
    for line in c2s.split(b"\r\n")[:-1]:
        verb, _, arg = line.decode("utf-8", "replace").partition(" ")
        if verb:
            out.append((verb.upper(), arg.strip()))
    return out


def _replies(s2c: bytes) -> list[tuple[int, str]]:
    """Complete server replies as (code, text), multi-line replies joined (RFC 959, 4.2)."""
    out, lines, i = [], s2c.split(b"\r\n")[:-1], 0
    while i < len(lines):
        line = lines[i].decode("utf-8", "replace")
        if not re.match(r"^[0-9]{3}[ -]", line):
            i += 1
            continue
        code, text = int(line[:3]), [line[4:]]
        if line[3] == "-":                              # multi-line: ends at "<code><space>"
            i += 1
            while i < len(lines):
                nxt = lines[i].decode("utf-8", "replace")
                text.append(nxt[4:] if nxt.startswith(f"{code}") else nxt)
                if nxt.startswith(f"{code} "):
                    break
                i += 1
        out.append((code, "\n".join(text)))
        i += 1
    return out


class FtpSyntaxError(ValueError):
    """A number on the control connection that an honest client or server does not send."""


def _show(text: str) -> str:
    return repr(text[:40] + ("..." if len(text) > 40 else ""))


def _octets(values: list[str], what: str) -> list[int]:
    """Six PORT / 227 fields as integers 0-255 (plain ASCII digits only)."""
    out = []
    for v in values:
        v = v.strip()
        if not re.fullmatch(r"[0-9]{1,3}", v) or int(v) > 255:
            raise FtpSyntaxError(f"{what} field {_show(v)} is not a number from 0 to 255")
        out.append(int(v))
    return out


def _tcp_port(value: str, what: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 0 < int(value) <= 65535:
        raise FtpSyntaxError(f"{what} port {_show(value)} is not a number from 1 to 65535")
    return int(value)


def _passive_endpoint(code: int, text: str, server_host: str) -> tuple[str | None, int] | None:
    """Data endpoint from a 227 (PASV) or 229 (EPSV) reply, as (host or None, port).

    Raises FtpSyntaxError when the reply carries no well-formed address.
    """
    if code == 227:
        m = _PASV.search(text)
        if not m:
            raise FtpSyntaxError(f"227 reply {_show(text)} has no h1,h2,h3,h4,p1,p2 address")
        o = _octets(list(m.groups()), "227 reply")
        return ".".join(map(str, o[:4])), o[4] * 256 + o[5]
    if code == 229:
        m = _EPSV.search(text)
        if not m:
            raise FtpSyntaxError(f"229 reply {_show(text)} has no (|||port|) address")
        return server_host, _tcp_port(m.group(2), "229 reply")
    return None


def _active_endpoint(verb: str, arg: str) -> tuple[str | None, int]:
    """Data endpoint the client asked the server to connect to (PORT / EPRT).

    Raises FtpSyntaxError for an argument that is not a well-formed address.
    """
    if verb == "PORT":
        parts = arg.split(",")
        if len(parts) != 6:
            raise FtpSyntaxError(f"PORT argument {_show(arg)} does not have six fields")
        o = _octets(parts, "PORT")
        return ".".join(map(str, o[:4])), o[4] * 256 + o[5]
    fields = arg.strip(arg[0]).split(arg[0]) if len(arg) > 4 else []     # |1|10.0.0.5|40001|
    if len(fields) != 3:
        raise FtpSyntaxError(f"EPRT argument {_show(arg)} is not |protocol|address|port|")
    return fields[1], _tcp_port(fields[2], "EPRT")


def _find_data_stream(streams, used: set, control: Stream, endpoint, listener_host: str) -> Stream | None:
    """The first unused connection, opened after the control one, to the announced endpoint.

    The announced IP is not always the real one (NAT, or servers that reply
    0,0,0,0), so the listener's control-connection address is accepted too.
    """
    host, port = endpoint
    hosts = {listener_host} | ({host} if host else set())
    for s in streams:
        if s.stream_id in used or s.stream_id == control.stream_id or s.first_ts < control.first_ts:
            continue
        if _port(s.server) == port and _host(s.server) in hosts:
            return s
    return None


def _file_direction(data: Stream, sender_host: str) -> tuple[Direction, str, str]:
    """The direction of the data connection that carries the file, with its src and dst."""
    if _host(data.server) == sender_host and _host(data.client) != sender_host:
        return data.s2c, data.server, data.client
    if _host(data.client) == sender_host and _host(data.server) != sender_host:
        return data.c2s, data.client, data.server
    # Same host on both ends (loopback): take the side that actually sent bytes.
    if len(data.s2c.segments) >= len(data.c2s.segments):
        return data.s2c, data.server, data.client
    return data.c2s, data.client, data.server


def extract_ftp(streams: list[Stream], findings: list | None = None) -> list[FtpObject]:
    """Return every file transferred over FTP in the capture, paired with its command.

    A malformed number on a control connection is skipped and, if ``findings`` is
    given, recorded there against the control stream.
    """
    def report(ctl: Stream, detail: str) -> None:
        if findings is not None:
            findings.append({"stream_id": ctl.stream_id, "protocol": "ftp", "direction": "control",
                             "note": f"{SYNTAX_FINDING}: {detail}"})

    out: list[FtpObject] = []
    used: set = set()
    for ctl in streams:
        if not _is_control(ctl):
            continue
        commands = _commands(ctl.c2s.data)
        replies = _replies(ctl.s2c.data)
        if replies and replies[0][0] == 220:            # greeting answers no command
            replies = replies[1:]
        finals = [r for r in replies if r[0] >= 200]    # 1xx are preliminary marks
        client_host, server_host = _host(ctl.client), _host(ctl.server)

        user, ttype, rest, endpoint, mode = None, "A", 0, None, None
        for i, (verb, arg) in enumerate(commands):
            final = finals[i] if i < len(finals) else None
            if verb == "USER":
                user = arg or None
            elif verb == "TYPE" and arg:
                ttype = arg.split()[0].upper()
            elif verb == "REST":
                if re.fullmatch(r"[0-9]{1,19}", arg):
                    rest = int(arg)
                else:
                    report(ctl, f"REST offset {_show(arg)} is not a non-negative decimal")
            elif verb == "AUTH" and final and final[0] == 234:
                break                                   # TLS from here: nothing more is readable
            elif verb in ("PASV", "EPSV"):
                try:
                    endpoint = _passive_endpoint(*final, server_host) if final else None
                except FtpSyntaxError as exc:
                    endpoint = None
                    report(ctl, f"{verb}: {exc}")
                mode = "passive"
            elif verb in ("PORT", "EPRT"):
                try:
                    endpoint = _active_endpoint(verb, arg)
                except FtpSyntaxError as exc:
                    endpoint = None
                    report(ctl, str(exc))
                mode = "active"
            elif verb in _TRANSFER:
                data = None
                if endpoint:
                    listener = server_host if mode == "passive" else client_host
                    data = _find_data_stream(streams, used, ctl, endpoint, listener)
                code = final[0] if final else None
                if data is not None:
                    used.add(data.stream_id)
                    sender = server_host if verb == "RETR" else client_host
                    d, src, dst = _file_direction(data, sender)
                    notes = []
                    status = "complete"
                    if not d.complete:
                        status = "truncated"
                        notes.append("data connection has missing bytes")
                    if code is not None and code >= 400:
                        status = "truncated"
                        notes.append(f"server ended the transfer with {code}")
                    if code is None:
                        notes.append("no final reply captured for this transfer")
                    if rest:
                        status = "truncated"
                        notes.append(f"transfer restarted at byte {rest} (REST): start of file not sent")
                    if ttype == "A":
                        notes.append("ASCII (TYPE A) transfer: line endings may have been rewritten")
                    out.append(FtpObject(
                        stream_id=data.stream_id, control_stream_id=ctl.stream_id,
                        client=ctl.client, server=ctl.server, first_ts=data.first_ts,
                        command=verb, direction=_TRANSFER[verb], filename=arg or None, user=user,
                        mode=mode or "passive", transfer_type=ttype, reply_code=code,
                        src=src, dst=dst, body=d.data, status=status, note="; ".join(notes),
                        stream_gaps=len(d.gaps), stream_conflicts=d.conflicts))
                endpoint, mode, rest = None, None, 0   # each transfer needs a fresh PASV/PORT
    return out
