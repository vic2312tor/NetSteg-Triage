"""TCP stream reassembly for forensic extraction (WS1, stage 2).

Rebuilds each direction of every TCP connection in a capture:

* segments are placed by sequence number (relative to the SYN, or to the lowest
  sequence seen if the handshake was not captured), so arrival order does not matter;
* exact retransmissions are dropped;
* overlapping segments whose bytes DISAGREE are counted as conflicts and the
  first-seen bytes are kept (``OVERLAP_POLICY`` "first"); conflicts are reported, never
  hidden (Ptacek & Newsham, 1998): each artifact carries ``stream_conflicts`` and
  ``overlap_policy``, and the report and portal show a caution when the count is above 0,
  because the receiver may have kept the other copy;
* when a direction has conflicts, a second "last copy wins" version of its data is kept
  too (``last_runs``, same offsets and gaps as ``runs``) with the byte ranges that
  disagreed (``conflict_ranges``), so the carver can recover what a receiver that keeps
  the later copy got;
* holes are never filled: data is returned as contiguous runs, with the gaps listed.

Classic pcap record headers are hostile input: a record longer than the snaplen
(or 256 KB) ends reading with the finding "malformed pcap record (possible
evasion)", and a capture cut off inside a record header ends it with a note; the
packets before are kept either way. pcapng is read by
``netsteg.extraction.pcapng.PcapngReader``, which checks every block length the
same way; a file that is neither format is a note, not a crash.
"""
from __future__ import annotations

import bisect
import socket
from dataclasses import dataclass, field

import dpkt

from netsteg.extraction.intake import oversized_record, record_cap
from netsteg.extraction.pcapng import PcapngReader

SEQ_MOD = 1 << 32
OVERLAP_POLICY = "first"      # which copy of disagreeing overlapping bytes is kept: the first to arrive


@dataclass
class Direction:
    """One direction of a connection, e.g. server -> client."""
    src: str
    dst: str
    isn: int | None = None                    # sequence number of first data byte, if SYN seen
    segments: list = field(default_factory=list)  # (seq, payload, ts)
    runs: list = field(default_factory=list)      # [(offset, bytes)] contiguous data
    gaps: list = field(default_factory=list)      # [(offset, length)] missing bytes
    conflicts: int = 0
    duplicates: int = 0
    conflict_ranges: list = field(default_factory=list)  # [(offset, length)] where overlapping copies disagreed
    last_runs: list = field(default_factory=list)        # like runs, but the LAST copy of each byte kept
                                                         # (filled only when conflicts > 0)

    @property
    def data(self) -> bytes:
        """Bytes from offset 0 up to the first gap (what a parser can safely read)."""
        if not self.runs or self.runs[0][0] != 0:
            return b""
        return self.runs[0][1]

    @property
    def complete(self) -> bool:
        return not self.gaps and (not self.runs or self.runs[0][0] == 0)


@dataclass
class Stream:
    stream_id: int
    client: str          # "ip:port" of the side that opened the connection
    server: str
    first_ts: float
    c2s: Direction
    s2c: Direction


def _addr(ip, port) -> str:
    if len(ip) == 4:
        return f"{socket.inet_ntop(socket.AF_INET, ip)}:{port}"
    return f"[{socket.inet_ntop(socket.AF_INET6, ip)}]:{port}"


class _CappedPcapReader(dpkt.pcap.Reader):
    """dpkt's classic-pcap reader with each record's length checked before it is read.

    The loop is dpkt's own (same timestamps, same partial last record); only the
    two checks are new. It reaches dpkt's private file and header class by their
    mangled names, so tests/adversarial/test_pcap_records.py guards dpkt upgrades.
    """

    def __init__(self, fileobj, findings: list | None):
        super().__init__(fileobj)
        self._cap = record_cap(self.snaplen)
        self._findings = findings

    def _note(self, offset: int, note: str) -> None:
        if self._findings is not None:
            self._findings.append({"stream_id": None, "protocol": "pcap", "offset": offset, "note": note})

    def __iter__(self):
        f, ph = self._Reader__f, self._Reader__ph
        count = 0
        while True:
            offset = f.tell()
            buf = f.read(ph.__hdr_len__)
            if not buf:
                break
            if len(buf) < ph.__hdr_len__:
                self._note(offset, f"capture cut off inside the header of record {count + 1} "
                                   f"({len(buf)} of {ph.__hdr_len__} bytes); every whole packet before it was read")
                break
            hdr = ph(buf)
            if hdr.caplen > self._cap:
                self._note(offset, oversized_record(count + 1, offset, hdr.caplen, self._cap))
                break
            count += 1
            yield (hdr.tv_sec + (hdr.tv_usec / self._divisor), f.read(hdr.caplen))


def _iter_packets(path, findings: list | None = None):
    """Yield (timestamp, ip_packet) from pcap or pcapng, whatever the link layer."""
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            reader = PcapngReader(f, findings)
        else:
            try:
                reader = _CappedPcapReader(f, findings)
            except (ValueError, dpkt.UnpackError) as exc:       # bad magic, empty or short header
                if findings is not None:
                    findings.append({"stream_id": None, "protocol": "pcap", "offset": 0,
                                     "note": f"not a readable pcap or pcapng file ({exc or type(exc).__name__}); "
                                             "nothing was extracted from it"})
                return
        link = reader.datalink()
        for ts, buf in reader:
            try:
                if link == dpkt.pcap.DLT_EN10MB:
                    pkt = dpkt.ethernet.Ethernet(buf).data
                elif link == dpkt.pcap.DLT_LINUX_SLL:
                    pkt = dpkt.sll.SLL(buf).data
                elif link in (dpkt.pcap.DLT_RAW, 101, 12, 14):
                    pkt = dpkt.ip.IP(buf) if buf[0] >> 4 == 4 else dpkt.ip6.IP6(buf)
                elif link == dpkt.pcap.DLT_NULL:
                    pkt = dpkt.loopback.Loopback(buf).data
                else:
                    continue
            except (dpkt.UnpackError, IndexError):
                continue
            if isinstance(pkt, (dpkt.ip.IP, dpkt.ip6.IP6)) and isinstance(pkt.data, dpkt.tcp.TCP):
                yield float(ts), pkt


def _assemble(d: Direction) -> None:
    if not d.segments:
        return
    base = d.isn if d.isn is not None else min(s for s, _, _ in d.segments)
    # Sort by position, then by arrival order, so "first-seen" really means first to arrive.
    placed = [(off, p) for off, _, p in sorted(
        (((s - base) % SEQ_MOD), i, p) for i, (s, p, _) in enumerate(d.segments))]
    buf = bytearray()
    start = None     # offset where the current run begins
    end = None       # offset just past the current run
    for off, payload in placed:
        if start is None:
            if off > 0:
                d.gaps.append((0, off))
            start, end, buf = off, off + len(payload), bytearray(payload)
            continue
        if off > end:                                   # hole
            d.runs.append((start, bytes(buf)))
            d.gaps.append((end, off - end))
            start, end, buf = off, off + len(payload), bytearray(payload)
            continue
        overlap = min(end, off + len(payload)) - off    # bytes we already hold
        if overlap > 0:
            held = bytes(buf[off - start: off - start + overlap])
            if held == payload[:overlap]:
                if overlap == len(payload):
                    d.duplicates += 1
            else:
                d.conflicts += 1                        # keep first-seen bytes
                d.conflict_ranges.append((off, overlap))
        tail = payload[overlap:] if overlap > 0 else payload
        buf += tail
        end += len(tail)
    if start is not None:
        d.runs.append((start, bytes(buf)))
    if d.conflicts:
        d.last_runs = _last_copy_runs(d.runs, (((s - base) % SEQ_MOD, p) for s, p, _ in d.segments))


def _last_copy_runs(runs: list, arrivals) -> list:
    """``runs`` rebuilt with every segment written over them in arrival order, so the last copy
    of each byte wins. Every segment lies inside one run (runs are unions of segments)."""
    starts = [o for o, _ in runs]
    bufs = [bytearray(r) for _, r in runs]
    for off, payload in arrivals:
        i = bisect.bisect_right(starts, off) - 1
        if i >= 0:
            pos = off - starts[i]
            bufs[i][pos:pos + len(payload)] = payload
    return [(o, bytes(b)) for o, b in zip(starts, bufs)]


def reassemble(path, findings: list | None = None) -> list[Stream]:
    """Return every TCP connection in the capture, both directions rebuilt.

    Problems with the capture file itself are appended to ``findings``.
    """
    conns: dict = {}
    order = []
    for ts, ip in _iter_packets(path, findings):
        tcp = ip.data
        a, b = _addr(ip.src, tcp.sport), _addr(ip.dst, tcp.dport)
        key = frozenset((a, b))
        syn = bool(tcp.flags & dpkt.tcp.TH_SYN)
        ack = bool(tcp.flags & dpkt.tcp.TH_ACK)
        if key not in conns:
            # The opener is the side sending a bare SYN; otherwise guess the lower port is the server.
            if syn and not ack:
                client, server = a, b
            else:
                client, server = (a, b) if tcp.sport > tcp.dport else (b, a)
            conns[key] = {"client": client, "server": server, "first_ts": ts,
                          client: Direction(client, server), server: Direction(server, client)}
            order.append(key)
        d = conns[key][a]
        if syn:
            d.isn = (tcp.seq + 1) % SEQ_MOD
        if tcp.data:
            d.segments.append((tcp.seq, bytes(tcp.data), ts))
    streams = []
    for i, key in enumerate(order):
        c = conns[key]
        c2s, s2c = c[c["client"]], c[c["server"]]
        _assemble(c2s)
        _assemble(s2c)
        streams.append(Stream(i, c["client"], c["server"], c["first_ts"], c2s, s2c))
    return streams
