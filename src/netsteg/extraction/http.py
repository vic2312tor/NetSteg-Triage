"""HTTP/1.x object extraction from reassembled TCP streams (WS1, task T-017).

For every response in a stream this recovers the body exactly as the receiving
application saw it (``extract_http``); ``extract_http_uploads`` does the same for
request bodies (POST/PUT uploads, the direction data leaves the network in):

* Content-Length bodies are read to their stated length;
* chunked transfer coding is removed (RFC 9112, section 7.1);
* gzip / deflate content coding is reversed;
* several responses on one keep-alive connection are split correctly and paired
  with their requests in order.

A body that ends early (missing bytes, connection cut) is returned with
status "truncated"; a body whose encoding cannot be reversed is "corrupt".
Bytes are never repaired or trimmed: what was received is what is returned.
"""
from __future__ import annotations

import gzip
import zlib
from dataclasses import dataclass

from netsteg.extraction.tcp import Stream

METHODS = (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE")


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


def _parse_headers(block: bytes) -> tuple[str, dict]:
    lines = block.split(b"\r\n")
    first = lines[0].decode("latin-1")
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")
    return first, headers


def _requests(data: bytes) -> list[dict]:
    """Request lines in client->server order (bodies skipped by Content-Length)."""
    out, pos = [], 0
    while pos < len(data):
        end = data.find(b"\r\n\r\n", pos)
        if end < 0 or not data[pos:pos + 8].split(b" ")[0] in METHODS:
            break
        first, h = _parse_headers(data[pos:end])
        parts = first.split(" ")
        out.append({"method": parts[0], "uri": parts[1] if len(parts) > 1 else None, "host": h.get("host")})
        pos = end + 4 + int(h.get("content-length", "0") or 0)
    return out


def _dechunk(data: bytes, pos: int) -> tuple[bytes, int, bool]:
    """Remove chunked coding starting at pos. Returns (body, next_pos, complete)."""
    body = bytearray()
    while True:
        eol = data.find(b"\r\n", pos)
        if eol < 0:
            return bytes(body), len(data), False
        size_field = data[pos:eol].split(b";", 1)[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError:
            return bytes(body), len(data), False
        pos = eol + 2
        if size == 0:
            trailer_end = data.find(b"\r\n\r\n", pos - 2)
            return bytes(body), (trailer_end + 4 if trailer_end >= 0 else len(data)), True
        if pos + size > len(data):
            body += data[pos:]
            return bytes(body), len(data), False
        body += data[pos:pos + size]
        pos += size + 2   # skip chunk data and its CRLF


def _decode(body: bytes, coding: str | None) -> tuple[bytes, str | None]:
    """Reverse content coding. Returns (decoded, error_or_None)."""
    if not coding or coding.lower() in ("identity", ""):
        return body, None
    c = coding.lower()
    try:
        if c in ("gzip", "x-gzip"):
            return gzip.decompress(body), None
        if c == "deflate":
            try:
                return zlib.decompress(body), None
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS), None   # raw deflate
    except (OSError, EOFError, zlib.error) as exc:
        # keep whatever decompresses before the damage
        d = zlib.decompressobj(16 + zlib.MAX_WBITS if c in ("gzip", "x-gzip") else zlib.MAX_WBITS)
        try:
            partial = d.decompress(body)
        except zlib.error:
            partial = b""
        return partial, f"{coding} decode failed: {exc}"
    return body, f"unsupported content coding {coding}"


def extract_http(stream: Stream) -> list[HttpObject]:
    """All HTTP responses (with bodies) in one TCP stream."""
    resp = stream.s2c.data
    if not resp.startswith(b"HTTP/1."):
        return []
    reqs = _requests(stream.c2s.data)
    stream_complete = stream.s2c.complete
    objects, pos, i = [], 0, 0
    while pos < len(resp) and resp.startswith(b"HTTP/1.", pos):
        end = resp.find(b"\r\n\r\n", pos)
        if end < 0:
            break
        first, h = _parse_headers(resp[pos:end])
        try:
            code = int(first.split(" ")[1])
        except (IndexError, ValueError):
            code = None
        req = reqs[i] if i < len(reqs) else {"method": None, "uri": None, "host": None}
        i += 1
        pos = end + 4
        te, ce = h.get("transfer-encoding"), h.get("content-encoding")
        note, complete = "", True
        if req["method"] == "HEAD" or code in (204, 304) or (code and 100 <= code < 200):
            raw = b""
        elif te and "chunked" in te.lower():
            raw, pos, complete = _dechunk(resp, pos)
        elif "content-length" in h:
            n = int(h["content-length"])
            raw = resp[pos:pos + n]
            complete = len(raw) == n
            pos += n
        else:   # body runs to connection close
            raw = resp[pos:]
            complete = stream_complete
            pos = len(resp)
        body, err = _decode(raw, ce)
        status = "complete"
        if not complete:
            status, note = "truncated", "body ends before its stated length"
        elif err:
            status, note = "corrupt", err
        objects.append(HttpObject(
            stream.stream_id, stream.client, stream.server, stream.first_ts,
            req["method"], req["uri"], req["host"], code, h.get("content-type"),
            te, ce, body, status, note))
    return objects


def extract_http_uploads(stream: Stream) -> list[HttpObject]:
    """Request bodies (POST, PUT, PATCH uploads) in one TCP stream, client to server.

    Uploads matter most for exfiltration, and signature carving alone cannot
    stand in for this: the carver stops at IEND, so data appended after it would
    be lost. Bodies sent as ``multipart/form-data`` are returned as sent (the
    carver still finds PNGs inside them); a raw image body is returned whole.
    """
    data = stream.c2s.data
    objects, pos = [], 0
    while pos < len(data):
        end = data.find(b"\r\n\r\n", pos)
        if end < 0 or data[pos:pos + 8].split(b" ")[0] not in METHODS:
            break
        first, h = _parse_headers(data[pos:end])
        parts = first.split(" ")
        method = parts[0]
        pos = end + 4
        te, ce = h.get("transfer-encoding"), h.get("content-encoding")
        if te and "chunked" in te.lower():
            raw, pos, complete = _dechunk(data, pos)
        elif "content-length" in h:
            try:
                n = int(h["content-length"])
            except ValueError:
                break
            raw = data[pos:pos + n]
            complete = len(raw) == n
            pos += n
        else:
            continue                     # a request without a body
        if not raw:
            continue
        body, err = _decode(raw, ce)
        status, note = "complete", ""
        if not complete:
            status, note = "truncated", "body ends before its stated length"
        elif err:
            status, note = "corrupt", err
        objects.append(HttpObject(
            stream.stream_id, stream.client, stream.server, stream.first_ts,
            method, parts[1] if len(parts) > 1 else None, h.get("host"), None,
            h.get("content-type"), te, ce, body, status, note, direction="request"))
    return objects
