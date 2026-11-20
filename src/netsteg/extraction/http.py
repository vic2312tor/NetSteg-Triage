"""HTTP/1.x object extraction from reassembled TCP streams (WS1, task T-017).

For every response in a stream this recovers the body exactly as the receiving
application saw it (``extract_http``); ``extract_http_uploads`` does the same for
request bodies (POST/PUT uploads, the direction data leaves the network in):

* Content-Length bodies are read to their stated length;
* chunked transfer coding is removed (RFC 9112, section 7.1);
* gzip / deflate content coding is reversed, stacked codings ("gzip, gzip") and a
  gzip transfer coding included, last applied first (at most four);
* several responses on one keep-alive connection are split correctly and paired
  with their requests in order.

A body that ends early (missing bytes, connection cut) is returned with
status "truncated"; a body whose encoding cannot be reversed is "corrupt".
Bytes are never repaired or trimmed: what was received is what is returned.

Framing is hostile input. Content-Length must be plain decimal digits and a chunk
size plain hex digits, each at most 64 MB; conflicting Content-Length headers, or
Content-Length beside chunked coding, are what request-smuggling and IDS evasion
use. Anything else stops parsing that stream and is recorded as the finding
"malformed HTTP framing (possible evasion)" (the signature carver still reads the
stream's bytes); every parsing loop must move forward or stop.

Content coding is hostile too: each layer of a gzip or deflate body may expand to at
most 100 times the received body's size (1 MB minimum, 64 MB maximum), inflated 64 KB
at a time. A body that would expand further keeps what decoded up to that cap (so an
image placed before the bomb is still recovered), is marked corrupt with "decompression
stopped at N MB", and is recorded as "decompression bomb (possible evasion)".
"""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass

from netsteg.extraction.tcp import Stream

METHODS = (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE")
MAX_LENGTH = 64 * 1024 * 1024          # largest Content-Length or chunk size accepted
FRAMING_FINDING = "malformed HTTP framing (possible evasion)"
BOMB_FINDING = "decompression bomb (possible evasion)"
MAX_RATIO = 100                        # decoded bytes allowed per compressed byte ...
MIN_DECODED = 1024 * 1024              # ... but always at least 1 MB, and never over MAX_LENGTH
_STEP = 64 * 1024
MAX_CODINGS = 4                        # stacked codings ("gzip, gzip") reversed at most
_DECIMAL = re.compile(r"[0-9]{1,19}")   # RFC 9110 8.6: 1*DIGIT (ASCII only; no sign, "_" or spaces)
_HEX = re.compile(rb"[0-9A-Fa-f]{1,16}")  # RFC 9112 7.1: 1*HEXDIG (no "0x", sign or "_")


class FramingError(ValueError):
    """Framing an honest HTTP/1.1 peer does not send."""


@dataclass
class HttpObject:
    stream_id: int
    client: str
    server: str
    first_ts: float
    method: str | None
    uri: str | None
    host: str | None
    status_code: int | None
    content_type: str | None
    transfer_encoding: str | None
    content_encoding: str | None
    body: bytes
    status: str            # complete | truncated | corrupt
    note: str = ""
    direction: str = "response"     # response (download) | request (upload)


def _show(value) -> str:
    """A hostile value, short and with control characters escaped, for a report line."""
    text = value.decode("latin-1") if isinstance(value, bytes) else value
    return repr(text[:40] + ("..." if len(text) > 40 else ""))


def _report(findings: list | None, stream: Stream, direction: str, offset: int, detail: str,
            label: str = FRAMING_FINDING) -> None:
    """Record a finding on the stream (once, however many parsers see it)."""
    if findings is None:
        return
    f = {"stream_id": stream.stream_id, "protocol": "http", "direction": direction,
         "offset": offset, "note": f"{label}: {detail}"}
    if f not in findings:
        findings.append(f)


def _parse_headers(block: bytes) -> tuple[str, dict, list[str]]:
    """(start line, headers by lower-case name, every Content-Length value in order)."""
    lines = block.split(b"\r\n")
    first = lines[0].decode("latin-1")
    headers, lengths = {}, []
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            name, value = k.strip().lower().decode("latin-1"), v.strip().decode("latin-1")
            headers[name] = value
            if name == "content-length":
                lengths.append(value)
    return first, headers, lengths


def _content_length(values: list[str]) -> tuple[int, str | None]:
    """The body length from every Content-Length value, and a warning for harmless duplicates.

    Raises FramingError for anything but plain decimal digits, for values that
    disagree (which one a proxy or IDS believes decides what it sees), and over 64 MB.
    """
    items = [item.strip() for v in values for item in v.split(",")]
    for item in items:
        if not _DECIMAL.fullmatch(item):
            raise FramingError(f"Content-Length {_show(item)} is not a non-negative decimal")
    lengths = sorted({int(item) for item in items})
    if len(lengths) > 1:
        raise FramingError(f"conflicting Content-Length values {lengths[:4]}")
    n = lengths[0]
    if n > MAX_LENGTH:
        raise FramingError(f"Content-Length {n} is over the 64 MB cap")
    dup = f"duplicate Content-Length ({len(items)} copies of {n})" if len(items) > 1 else None
    return n, dup


def _chunk_size(field: bytes) -> int:
    if not _HEX.fullmatch(field):
        raise FramingError(f"chunk size {_show(field)} is not plain hex")
    n = int(field, 16)
    if n > MAX_LENGTH:
        raise FramingError(f"chunk size {n} is over the 64 MB cap")
    return n


def _forward(old: int, new: int) -> int:
    """Every parsing loop must make progress; a position that does not grow is malformed."""
    if new <= old:
        raise FramingError(f"parser made no forward progress at offset {old}")
    return new


def _requests(stream: Stream, findings: list | None = None) -> list[dict]:
    """Request lines in client->server order (bodies skipped by Content-Length)."""
    data = stream.c2s.data
    out, pos = [], 0
    while pos < len(data):
        end = data.find(b"\r\n\r\n", pos)
        if end < 0 or not data[pos:pos + 8].split(b" ")[0] in METHODS:
            break
        first, h, lengths = _parse_headers(data[pos:end])
        parts = first.split(" ")
        out.append({"method": parts[0], "uri": parts[1] if len(parts) > 1 else None, "host": h.get("host")})
        try:
            n, _dup = _content_length(lengths) if lengths else (0, None)
            pos = _forward(pos, end + 4 + n)
        except FramingError as exc:
            _report(findings, stream, "c2s", pos, str(exc))
            break
    return out


def _dechunk(data: bytes, pos: int) -> tuple[bytes, int, bool, str | None]:
    """Remove chunked coding starting at pos. Returns (body, next_pos, complete, framing_error)."""
    body = bytearray()
    while True:
        eol = data.find(b"\r\n", pos)
        if eol < 0:
            return bytes(body), len(data), False, None
        try:
            size = _chunk_size(data[pos:eol].split(b";", 1)[0].strip())
        except FramingError as exc:
            return bytes(body), len(data), False, f"{exc} at offset {pos}"
        start = eol + 2
        if size == 0:
            trailer_end = data.find(b"\r\n\r\n", start - 2)
            return bytes(body), (trailer_end + 4 if trailer_end >= 0 else len(data)), True, None
        if start + size > len(data):
            body += data[start:]
            return bytes(body), len(data), False, None
        body += data[start:start + size]
        crlf = data[start + size:start + size + 2]
        if len(crlf) == 2 and crlf != b"\r\n":
            return bytes(body), len(data), False, f"chunk at offset {pos} is not followed by CRLF"
        pos = start + size + 2   # skip chunk data and its CRLF; always past the size line


def _decode_limit(compressed: int) -> int:
    return min(MAX_LENGTH, max(MIN_DECODED, MAX_RATIO * compressed))


class _Damaged(Exception):
    """A coded body that stops decoding part-way; carries what decoded before the damage."""

    def __init__(self, message: str, partial: bytes):
        super().__init__(message)
        self.partial = partial


def _inflate(data: bytes, wbits: int, limit: int) -> tuple[bytes, bool]:
    """Inflate ``data`` (gzip: every member) into at most ``limit`` bytes, 64 KB at a time.

    Returns (output, stopped); ``stopped`` means more output was coming when the cap was
    reached, so the rest was never produced. Damage raises _Damaged with the output so far.
    """
    out, total = [], 0
    while True:
        d = zlib.decompressobj(wbits)
        pending = data
        try:
            while True:
                chunk = d.decompress(pending, min(_STEP, limit - total + 1))
                if total + len(chunk) > limit:
                    out.append(chunk[:limit - total])
                    return b"".join(out), True
                out.append(chunk)
                total += len(chunk)
                if d.eof or (not chunk and len(d.unconsumed_tail) >= len(pending)):
                    break                    # end of stream, or no forward progress
                pending = d.unconsumed_tail
        except zlib.error as exc:
            raise _Damaged(str(exc), b"".join(out)) from None
        if not d.eof:
            raise _Damaged("compressed data ends before the end-of-stream marker", b"".join(out))
        rest = d.unused_data
        if wbits <= 16 or not rest:
            return b"".join(out), False      # only gzip has further members
        if not rest.startswith(b"\x1f\x8b"):
            raise _Damaged("data after the last gzip member is not gzip", b"".join(out))
        data = rest


def _decode_one(body: bytes, coding: str, limit: int) -> tuple[bytes, bool]:
    if coding in ("gzip", "x-gzip"):
        return _inflate(body, 16 + zlib.MAX_WBITS, limit)
    try:
        return _inflate(body, zlib.MAX_WBITS, limit)
    except _Damaged as zlib_exc:
        if zlib_exc.partial:
            raise
        return _inflate(body, -zlib.MAX_WBITS, limit)     # raw deflate, without the zlib wrapper


def _codings(content: str | None, transfer: str | None = None) -> list[str]:
    """Codings in the order they were applied: content codings, then transfer codings but chunked."""
    out = [c.strip().lower() for c in (content or "").split(",")]
    out += [c.strip().lower() for c in (transfer or "").split(",") if c.strip().lower() != "chunked"]
    return [c for c in out if c and c != "identity"]


def _decode(body: bytes, coding: str | None, transfer: str | None = None) -> tuple[bytes, str | None]:
    """Reverse content coding (and any transfer coding other than chunked), last applied first.

    Returns (decoded, error_or_None). Each layer is inflated to at most the body's limit; a body
    that reaches it keeps what decoded so far, with an error starting BOMB_FINDING.
    """
    codings = _codings(coding, transfer)
    if not codings:
        return body, None
    label = ", ".join(codings)
    if len(codings) > MAX_CODINGS:
        return body, f"too many content codings ({len(codings)}: {label}); kept as received"
    unknown = [c for c in codings if c not in ("gzip", "x-gzip", "deflate")]
    if unknown:
        return body, f"unsupported content coding {', '.join(unknown)}"
    limit = _decode_limit(len(body))
    data = body
    for c in reversed(codings):
        try:
            data, stopped = _decode_one(data, c, limit)
        except _Damaged as exc:
            return exc.partial, f"{label} decode failed: {exc}"
        if stopped:
            return data, (f"{BOMB_FINDING}: {label} body of {len(body)} bytes expands past {limit} bytes "
                          f"(limit {MAX_RATIO}x its size, 1 MB minimum, 64 MB maximum); "
                          f"decompression stopped at {limit / 2**20:g} MB, the part before kept")
    return data, None


def extract_http(stream: Stream, findings: list | None = None) -> list[HttpObject]:
    """All HTTP responses (with bodies) in one TCP stream.

    Framing findings are appended to ``findings`` (one dict per problem, with the
    stream, direction and offset); parsing of the stream stops at the first one.
    """
    resp = stream.s2c.data
    if not resp.startswith(b"HTTP/1."):
        return []
    reqs = _requests(stream, findings)
    stream_complete = stream.s2c.complete
    objects, pos, i = [], 0, 0
    while pos < len(resp) and resp.startswith(b"HTTP/1.", pos):
        start = pos
        end = resp.find(b"\r\n\r\n", pos)
        if end < 0:
            break
        first, h, lengths = _parse_headers(resp[pos:end])
        try:
            code = int(first.split(" ")[1])
        except (IndexError, ValueError):
            code = None
        req = reqs[i] if i < len(reqs) else {"method": None, "uri": None, "host": None}
        i += 1
        pos = end + 4
        te, ce = h.get("transfer-encoding"), h.get("content-encoding")
        note, complete, framing = "", True, None
        try:
            if req["method"] == "HEAD" or code in (204, 304) or (code and 100 <= code < 200):
                raw = b""
            elif te and "chunked" in te.lower():
                if lengths:
                    _report(findings, stream, "s2c", start, "both Transfer-Encoding: chunked and "
                            "Content-Length (request-smuggling pattern); chunked coding used")
                raw, pos, complete, framing = _dechunk(resp, pos)
            elif lengths:
                n, dup = _content_length(lengths)
                if dup:
                    _report(findings, stream, "s2c", start, dup)
                raw = resp[pos:pos + n]
                complete = len(raw) == n
                pos += n
            else:   # body runs to connection close
                raw = resp[pos:]
                complete = stream_complete
                pos = len(resp)
            _forward(start, pos)
        except FramingError as exc:
            _report(findings, stream, "s2c", start, str(exc))
            break
        body, err = _decode(raw, ce, te)
        if err and err.startswith(BOMB_FINDING):
            _report(findings, stream, "s2c", start, err[len(BOMB_FINDING) + 2:], BOMB_FINDING)
        status = "complete"
        if framing:
            _report(findings, stream, "s2c", start, framing)
            status, note = "corrupt", f"{FRAMING_FINDING}: {framing}"
        elif not complete:
            status, note = "truncated", "body ends before its stated length"
        elif err:
            status, note = "corrupt", err
        objects.append(HttpObject(
            stream.stream_id, stream.client, stream.server, stream.first_ts,
            req["method"], req["uri"], req["host"], code, h.get("content-type"),
            te, ce, body, status, note))
        if framing:
            break
    return objects


def extract_http_uploads(stream: Stream, findings: list | None = None) -> list[HttpObject]:
    """Request bodies (POST, PUT, PATCH uploads) in one TCP stream, client to server.

    Uploads matter most for exfiltration, and signature carving alone cannot
    stand in for this: the carver stops at IEND, so data appended after it would
    be lost. Bodies sent as ``multipart/form-data`` are returned as sent (the
    carver still finds PNGs inside them); a raw image body is returned whole.
    Framing findings are recorded as in ``extract_http``.
    """
    data = stream.c2s.data
    objects, pos = [], 0
    while pos < len(data):
        start = pos
        end = data.find(b"\r\n\r\n", pos)
        if end < 0 or data[pos:pos + 8].split(b" ")[0] not in METHODS:
            break
        first, h, lengths = _parse_headers(data[pos:end])
        parts = first.split(" ")
        method = parts[0]
        pos = end + 4
        te, ce = h.get("transfer-encoding"), h.get("content-encoding")
        framing = None
        try:
            if te and "chunked" in te.lower():
                if lengths:
                    _report(findings, stream, "c2s", start, "both Transfer-Encoding: chunked and "
                            "Content-Length (request-smuggling pattern); chunked coding used")
                raw, pos, complete, framing = _dechunk(data, pos)
            elif lengths:
                n, dup = _content_length(lengths)
                if dup:
                    _report(findings, stream, "c2s", start, dup)
                raw = data[pos:pos + n]
                complete = len(raw) == n
                pos += n
            else:
                continue                     # a request without a body
            _forward(start, pos)
        except FramingError as exc:
            _report(findings, stream, "c2s", start, str(exc))
            break
        if framing:
            _report(findings, stream, "c2s", start, framing)
        if not raw:
            if framing:
                break
            continue
        body, err = _decode(raw, ce, te)
        if err and err.startswith(BOMB_FINDING):
            _report(findings, stream, "c2s", start, err[len(BOMB_FINDING) + 2:], BOMB_FINDING)
        status, note = "complete", ""
        if framing:
            status, note = "corrupt", f"{FRAMING_FINDING}: {framing}"
        elif not complete:
            status, note = "truncated", "body ends before its stated length"
        elif err:
            status, note = "corrupt", err
        objects.append(HttpObject(
            stream.stream_id, stream.client, stream.server, stream.first_ts,
            method, parts[1] if len(parts) > 1 else None, h.get("host"), None,
            h.get("content-type"), te, ce, body, status, note, direction="request"))
        if framing:
            break
    return objects
