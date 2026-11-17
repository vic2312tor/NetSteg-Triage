"""SMB2/SMB3 file extraction from reassembled TCP streams (WS1, task T-031, Tier 3).

SMB does not send a file as one run of bytes. The client opens it (CREATE), then
issues READ or WRITE messages, each carrying a slice of the file at a stated
offset, with a 64-byte SMB2 header in front of every slice. To recover a file this:

* splits each direction into SMB2 messages (4-byte transport header, then one or
  more chained messages; MS-SMB2 section 2.1);
* pairs each response with its request by MessageId, because a READ response
  carries the data but only the request says which file and offset it belongs to;
* takes the file name from the CREATE request and the handle (FileId) and size
  from the CREATE response;
* places every READ-response and WRITE-request slice at its offset and returns
  the bytes that are contiguous from offset 0.

A file is "complete" when its slices cover it from byte 0 with no hole (and, for
reads, reach the size the server reported). Anything less is "truncated".

Not handled: encrypted SMB3 sessions (transform header) and compressed messages
are noted on the artifacts of that session, never guessed at; the legacy SMB1
dialect is skipped.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from netsteg.extraction.tcp import Stream

SMB2_MAGIC = b"\xfeSMB"
ENCRYPTED_MAGIC = b"\xfdSMB"
COMPRESSED_MAGIC = b"\xfcSMB"
SMB1_MAGIC = b"\xffSMB"

CMD_CREATE, CMD_CLOSE, CMD_READ, CMD_WRITE = 5, 6, 8, 9
FLAG_RESPONSE = 0x00000001
FLAG_RELATED = 0x00000004
STATUS_SUCCESS = 0x00000000
STATUS_PENDING = 0x00000103
STATUS_BUFFER_OVERFLOW = 0x80000005
RELATED_FILE_ID = b"\xff" * 16          # "the file opened earlier in this chained request"
HEADER_LEN = 64


@dataclass
class SmbObject:
    stream_id: int
    client: str
    server: str
    first_ts: float
    operation: str            # read (server -> client) | write (client -> server)
    filename: str | None
    file_id: str              # hex of the 16-byte handle
    declared_size: int | None  # end-of-file from the CREATE response
    body: bytes
    status: str               # complete | truncated | corrupt
    note: str = ""


@dataclass
class _Message:
    command: int
    status: int
    flags: int
    message_id: int
    body: bytes               # the command structure, without the 64-byte header
    raw: bytes                # header + body: offsets inside SMB2 structures count from here


@dataclass
class _Handle:
    filename: str | None
    file_id: bytes
    declared_size: int | None
    read: list = field(default_factory=list)    # (offset, bytes) in arrival order
    written: list = field(default_factory=list)


def looks_like_smb(s: Stream) -> bool:
    if s.server.rsplit(":", 1)[1] == "445":
        return True
    for data in (s.c2s.data, s.s2c.data):
        if len(data) >= 8 and data[0] == 0 and data[4:8] in (SMB2_MAGIC, ENCRYPTED_MAGIC, SMB1_MAGIC):
            return True
    return False


def _messages(data: bytes) -> tuple[list[_Message], set]:
    """Split one direction of a session into SMB2 messages. Returns (messages, notes)."""
    out, notes, pos = [], set(), 0
    while pos + 4 <= len(data):
        if data[pos] != 0:                              # not a session message: lost framing
            notes.add("lost SMB framing; later messages not parsed")
            break
        length = int.from_bytes(data[pos + 1: pos + 4], "big")
        packet = data[pos + 4: pos + 4 + length]
        pos += 4 + length
        if len(packet) < length:
            notes.add("capture ends inside an SMB message")
        magic = packet[:4]
        if magic == ENCRYPTED_MAGIC:
            notes.add("encrypted SMB3 session: contents cannot be read")
            continue
        if magic == COMPRESSED_MAGIC:
            notes.add("compressed SMB3 message skipped")
            continue
        if magic == SMB1_MAGIC:
            # Normal at the start of a session (multi-protocol negotiate); an all-SMB1
            # session simply yields no files. Not worth a note on every artifact.
            continue
        off = 0
        while magic == SMB2_MAGIC and off + HEADER_LEN <= len(packet):
            head = packet[off: off + HEADER_LEN]
            status, command = struct.unpack_from("<IH", head, 8)
            flags, next_command, message_id = struct.unpack_from("<IIQ", head, 16)
            end = off + next_command if next_command else len(packet)
            raw = packet[off:end]
            out.append(_Message(command, status, flags, message_id, raw[HEADER_LEN:], raw))
            if not next_command:
                break
            off += next_command
            magic = packet[off: off + 4]
    return out, notes


def _create_name(m: _Message) -> str | None:
    if len(m.body) < 48:
        return None
    name_off, name_len = struct.unpack_from("<HH", m.body, 44)
    raw = m.raw[name_off: name_off + name_len]
    return raw.decode("utf-16-le", "replace") if raw else ""


def _assemble(chunks: list) -> tuple[bytes, bool, int]:
    """Place slices by offset, first-seen bytes win. Returns (bytes from 0, has_hole, highest_end)."""
    if not chunks:
        return b"", False, 0
    end = max(off + len(d) for off, d in chunks)
    buf, have = bytearray(end), bytearray(end)
    for off, d in chunks:                               # arrival order: keep what we saw first
        for i in range(len(d)):
            if not have[off + i]:
                buf[off + i] = d[i]
                have[off + i] = 1
    first_hole = have.find(0)
    if first_hole < 0:
        return bytes(buf), False, end
    return bytes(buf[:first_hole]), True, end


def _fast_assemble(chunks: list) -> tuple[bytes, bool, int]:
    """Same result as _assemble, without a per-byte loop when slices do not overlap."""
    ordered = sorted(chunks, key=lambda c: c[0])
    pos, parts = 0, []
    for off, d in ordered:
        if off < pos:                                   # overlap: fall back to the careful path
            return _assemble(chunks)
        if off > pos:
            break
        parts.append(d)
        pos += len(d)
    end = max(off + len(d) for off, d in chunks)
    return b"".join(parts), pos < end, end


def extract_smb(s: Stream) -> list[SmbObject]:
    """Return every file read from or written to a share in this SMB2/3 session."""
    if not looks_like_smb(s):
        return []
    requests, req_notes = _messages(s.c2s.data)
    responses, resp_notes = _messages(s.s2c.data)
    notes = sorted(req_notes | resp_notes)
    if not s.c2s.complete or not s.s2c.complete:
        notes.append("TCP stream has missing bytes; SMB messages after the gap were not parsed")

    create_names: dict[int, str | None] = {}            # MessageId -> name asked for
    pending_reads: dict[int, tuple[bytes, int]] = {}    # MessageId -> (FileId, offset)
    related_to: dict[int, int] = {}                     # MessageId -> MessageId of the CREATE it follows
    writes: list[tuple[int, bytes, int, bytes]] = []    # (MessageId, FileId, offset, data)
    closes: dict[int, bytes] = {}                       # MessageId -> FileId
    last_create = None
    for m in requests:
        if m.flags & FLAG_RESPONSE:
            continue
        if not m.flags & FLAG_RELATED:
            last_create = None
        if m.command == CMD_CREATE:
            create_names[m.message_id] = _create_name(m)
            last_create = m.message_id
        elif m.command == CMD_READ and len(m.body) >= 32:
            offset, = struct.unpack_from("<Q", m.body, 8)
            pending_reads[m.message_id] = (m.body[16:32], offset)
        elif m.command == CMD_WRITE and len(m.body) >= 32:
            data_off, length, offset = struct.unpack_from("<HIQ", m.body, 2)
            writes.append((m.message_id, m.body[16:32], offset, m.raw[data_off: data_off + length]))
        elif m.command == CMD_CLOSE and len(m.body) >= 24:
            closes[m.message_id] = m.body[8:24]
        if m.command in (CMD_READ, CMD_WRITE, CMD_CLOSE) and last_create is not None:
            related_to[m.message_id] = last_create

    # Walk both directions in MessageId order so handles open, fill and close in sequence.
    handles: list[_Handle] = []
    open_by_id: dict[bytes, _Handle] = {}
    created_by_mid: dict[int, _Handle] = {}

    def handle_for(mid: int, file_id: bytes) -> _Handle | None:
        if file_id == RELATED_FILE_ID:
            return created_by_mid.get(related_to.get(mid, -1))
        h = open_by_id.get(file_id)
        if h is None:                                   # opened before the capture started
            h = _Handle(None, file_id, None)
            handles.append(h)
            open_by_id[file_id] = h
        return h

    events = [(m.message_id, 1, "resp", m) for m in responses if m.flags & FLAG_RESPONSE]
    events += [(mid, 0, "write", (fid, off, data)) for mid, fid, off, data in writes]
    events += [(mid, 2, "close", fid) for mid, fid in closes.items()]
    for mid, _, kind, payload in sorted(events, key=lambda e: (e[0], e[1])):
        if kind == "write":
            fid, off, data = payload
            h = handle_for(mid, fid)
            if h is not None:
                h.written.append((off, data))
        elif kind == "close":
            h = handle_for(mid, payload)
            if h is not None:
                open_by_id.pop(h.file_id, None)
        else:
            m = payload
            if m.status == STATUS_PENDING:
                continue                                # interim reply; the real one follows
            if m.command == CMD_CREATE and m.status == STATUS_SUCCESS and len(m.body) >= 80:
                size, = struct.unpack_from("<Q", m.body, 48)
                h = _Handle(create_names.get(mid), m.body[64:80], size)
                handles.append(h)
                open_by_id[h.file_id] = h
                created_by_mid[mid] = h
            elif (m.command == CMD_READ and m.status in (STATUS_SUCCESS, STATUS_BUFFER_OVERFLOW)
                  and len(m.body) >= 16 and mid in pending_reads):
                data_off = m.body[2]
                length, = struct.unpack_from("<I", m.body, 4)
                fid, off = pending_reads[mid]
                h = handle_for(mid, fid)
                if h is not None:
                    h.read.append((off, m.raw[data_off: data_off + length]))

    out = []
    for h in handles:
        for operation, chunks in (("read", h.read), ("write", h.written)):
            if not chunks:
                continue
            body, hole, end = _fast_assemble(chunks)
            why = list(notes)
            status = "complete"
            if hole or len(body) < end:
                status = "truncated"
                why.append(f"only the first {len(body)} of {end} bytes are contiguous")
            if operation == "read" and h.declared_size and len(body) < h.declared_size:
                status = "truncated"
                why.append(f"read {len(body)} of {h.declared_size} bytes")
            if h.filename is None:
                why.append("file was opened before the capture started; name unknown")
            out.append(SmbObject(s.stream_id, s.client, s.server, s.first_ts, operation, h.filename,
                                 h.file_id.hex(), h.declared_size, body, status, "; ".join(why)))
    return out
