"""On well-formed pcapng the bounded reader gives exactly what dpkt's reader gives."""
import io

import dpkt
import pytest

from netsteg.extraction.artifacts import extract_pngs
from netsteg.extraction.pcapng import PcapngReader


def to_pcapng(pcap, nanoseconds=False) -> bytes:
    buf = io.BytesIO()
    idb = None
    if nanoseconds:   # if_tsresol = 9: timestamps in nanoseconds
        idb = dpkt.pcapng.InterfaceDescriptionBlockLE(
            snaplen=1500, opts=[dpkt.pcapng.PcapngOptionLE(code=dpkt.pcapng.PCAPNG_OPT_IF_TSRESOL, data=b"\x09"),
                                dpkt.pcapng.PcapngOptionLE(code=dpkt.pcapng.PCAPNG_OPT_ENDOFOPT)])
    w = dpkt.pcapng.Writer(buf, idb=idb) if idb else dpkt.pcapng.Writer(buf)
    with open(pcap, "rb") as f:
        for ts, pkt in dpkt.pcap.Reader(f):
            w.writepkt(pkt, ts=ts)
    return buf.getvalue()


@pytest.mark.parametrize("nanoseconds", [False, True])
def test_same_timestamps_and_bytes_as_dpkt(small_capture, nanoseconds):
    data = to_pcapng(small_capture[0], nanoseconds)
    theirs = dpkt.pcapng.Reader(io.BytesIO(data))
    findings = []
    ours = PcapngReader(io.BytesIO(data), findings)
    assert ours.datalink() == theirs.datalink()
    a, b = list(theirs), list(ours)
    assert len(a) > 100 and a == b and findings == []


def test_pcapng_extracts_the_same_images_as_pcap(small_capture, tmp_path):
    pcap = small_capture[0]
    ng = tmp_path / "small.pcapng"
    ng.write_bytes(to_pcapng(pcap))
    sha = lambda recs: sorted(r["sha256"] for r in recs)                                  # noqa: E731
    assert sha(extract_pngs(ng, tmp_path / "ng")) == sha(extract_pngs(pcap, tmp_path / "pcap"))
