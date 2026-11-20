"""A pcapng reader that treats every block length as hostile input.

dpkt's pcapng reader trusts each block's leading length: it reads that many bytes
(up to 4 GB; ``read(-4)``, the rest of the file, for a length under 8), and any
inconsistency raises out of the whole extraction. This reader walks the blocks
itself and checks the framing before reading:

* a block is a multiple of 4 bytes, from 12 bytes to 16 MB (Wireshark's limit),
  and ends with the same length it starts with;
* the file starts with a section header (SHB) whose byte-order magic is known;
* a packet (EPB or obsolete PB) belongs to a known interface and claims no more
  than that interface's snaplen (256 KB if 0 or larger), and no more than its block.

Past a bad block nothing can be trusted, so reading stops with the finding
"malformed pcapng block (possible evasion)"; a file cut off mid-block stops with a
note. Packets before either are kept. Block contents are still parsed by dpkt's
block classes, so timestamps and packet bytes match dpkt's reader on good files.
"""
from __future__ import annotations

import struct

import dpkt
from dpkt import pcapng as ng

from netsteg.extraction.intake import record_cap

MAX_BLOCK = 16 * 1024 * 1024
BLOCK_FINDING = "malformed pcapng block (possible evasion)"
_BOM = 0x1A2B3C4D
_EPB_OVERHEAD = 32          # block header and trailer (12) + EPB fixed fields (20)
_PB_OVERHEAD = 32


class _Stop(Exception):
    """Reading ends here; the note has been recorded."""


class PcapngReader:
    """Iterate ``(timestamp, packet bytes)`` like ``dpkt.pcapng.Reader``, within bounds.

    Problems go to ``findings`` (dicts with ``protocol: "pcapng"``, ``offset``, ``note``).
    """

    def __init__(self, fileobj, findings: list | None = None):
        self._f = fileobj
        self._findings = findings
        self._le: bool | None = None
        self._interfaces: list[tuple[int, int, float, int]] = []   # (linktype, snaplen, divisor, tsoffset)
        self._blocks = self._walk()
        self._link: int | None = None
        # Like dpkt, the link type is the first interface's: read up to it now.
        try:
            for off, btype, buf in self._blocks:
                if btype == ng.PCAPNG_BT_IDB:
                    self._interface(off, buf)
                    self._link = self._interfaces[0][0]
                    break
                if btype in (ng.PCAPNG_BT_EPB, ng.PCAPNG_BT_PB):
                    self._finding(off, f"packet block at byte {off} comes before any interface description")
                    self._blocks = iter(())
                    break
        except _Stop:
            self._blocks = iter(())

    def datalink(self) -> int | None:
        return self._link

    # ------------------------------------------------------------------ notes

    def _note(self, offset: int, note: str) -> None:
        if self._findings is not None:
            self._findings.append({"stream_id": None, "protocol": "pcapng", "offset": offset, "note": note})

    def _finding(self, offset: int, detail: str) -> None:
        self._note(offset, f"{BLOCK_FINDING}: {detail}; the capture is not read past it")

    def _cut(self, offset: int) -> None:
        self._note(offset, f"capture cut off inside the block at byte {offset}; every whole packet before it was read")

    # ------------------------------------------------------------------ framing

    def _walk(self):
        """Yield ``(offset, block type, whole block bytes)`` for every well-framed block."""
        f = self._f
        while True:
            off = f.tell()
            head = f.read(8)
            if not head:
                return
            if len(head) < 8:
                self._cut(off)
                raise _Stop
            if head[:4] == b"\x0a\x0d\x0d\x0a":                  # SHB: its own byte order follows
                bom = f.read(4)
                if len(bom) < 4:
                    self._cut(off)
                    raise _Stop
                if struct.unpack("<I", bom)[0] == _BOM:
                    self._le = True
                elif struct.unpack(">I", bom)[0] == _BOM:
                    self._le = False
                else:
                    self._finding(off, f"section header at byte {off} has an unknown byte-order magic {bom.hex()}")
                    raise _Stop
                head += bom
            elif self._le is None:
                self._finding(off, "the file does not start with a section header block")
                raise _Stop
            e = "<" if self._le else ">"
            btype, blen = struct.unpack(e + "II", head[:8])
            if blen < 12 or blen % 4 or blen > MAX_BLOCK:
                self._finding(off, f"block type {btype:#x} at byte {off} has length {blen} "
                                   f"(must be a multiple of 4 from 12 bytes to 16 MB)")
                raise _Stop
            rest = f.read(blen - len(head))
            if len(rest) < blen - len(head):
                self._cut(off)
                raise _Stop
            buf = head + rest
            trailer = struct.unpack(e + "I", buf[-4:])[0]
            if trailer != blen:
                self._finding(off, f"block at byte {off} starts with length {blen} but has trailing length {trailer}")
                raise _Stop
            yield off, btype, buf

    # ------------------------------------------------------------------ blocks

    def _parse(self, cls_le, cls_be, off: int, buf: bytes, what: str):
        try:
            return cls_le(buf) if self._le else cls_be(buf)
        except (dpkt.UnpackError, struct.error, ValueError, IndexError) as exc:
            self._finding(off, f"{what} at byte {off} cannot be parsed ({exc or type(exc).__name__})")
            raise _Stop from None

    def _interface(self, off: int, buf: bytes) -> None:
        idb = self._parse(ng.InterfaceDescriptionBlockLE, ng.InterfaceDescriptionBlock, off, buf,
                          "interface description")
        divisor, tsoffset = 1e6, 0                              # dpkt's defaults and option rules
        try:
            for opt in idb.opts:
                if opt.code == ng.PCAPNG_OPT_IF_TSRESOL:
                    v = struct.unpack("b", opt.data)[0]
                    divisor = float((2 if v & 0x80 else 10) ** (v & 0x7F))
                elif opt.code == ng.PCAPNG_OPT_IF_TSOFFSET:
                    tsoffset = struct.unpack("<q" if self._le else ">q", opt.data)[0]
        except struct.error as exc:
            self._finding(off, f"interface description at byte {off} has a malformed option ({exc})")
            raise _Stop from None
        self._interfaces.append((idb.linktype, idb.snaplen, divisor, tsoffset))

    def _packet(self, off: int, blen: int, iface: int, caplen: int) -> tuple[float, int]:
        if iface >= len(self._interfaces):
            self._finding(off, f"packet at byte {off} names interface {iface}, but only "
                               f"{len(self._interfaces)} are described")
            raise _Stop
        _link, snaplen, divisor, tsoffset = self._interfaces[iface]
        cap = record_cap(snaplen)
        if caplen > cap or caplen > blen - _EPB_OVERHEAD:
            self._finding(off, f"packet at byte {off} claims {caplen} bytes, over the cap of {cap} "
                               f"(snaplen, or 256 KB) or its block of {blen}")
            raise _Stop
        return divisor, tsoffset

    def __iter__(self):
        if self._link is None:
            return
        try:
            for off, btype, buf in self._blocks:
                if btype == ng.PCAPNG_BT_SHB:
                    self._interfaces = []                       # interface numbers restart per section
                elif btype == ng.PCAPNG_BT_IDB:
                    self._interface(off, buf)
                elif btype == ng.PCAPNG_BT_EPB:
                    caplen = struct.unpack_from("<I" if self._le else ">I", buf, 20)[0]
                    iface = struct.unpack_from("<I" if self._le else ">I", buf, 8)[0]
                    divisor, tsoffset = self._packet(off, len(buf), iface, caplen)
                    epb = self._parse(ng.EnhancedPacketBlockLE, ng.EnhancedPacketBlock, off, buf, "packet block")
                    yield tsoffset + (((epb.ts_high << 32) | epb.ts_low) / divisor), epb.pkt_data
                elif btype == ng.PCAPNG_BT_PB:
                    e = "<" if self._le else ">"
                    iface = struct.unpack_from(e + "H", buf, 8)[0]
                    caplen = struct.unpack_from(e + "I", buf, 20)[0]
                    divisor, tsoffset = self._packet(off, len(buf), iface, caplen)
                    pb = self._parse(ng.PacketBlockLE, ng.PacketBlock, off, buf, "packet block")
                    yield tsoffset + (((pb.ts_high << 32) | pb.ts_low) / divisor), pb.pkt_data
                # other blocks (SHB of a new section, name resolution, statistics...) are skipped, as dpkt does
        except _Stop:
            return
