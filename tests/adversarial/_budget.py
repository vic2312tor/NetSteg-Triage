"""Run hostile input through NetSteg inside a budget, and build tiny hostile captures.

Every adversarial test calls ``run_in_budget``: the code runs in a fresh Python
process that must finish within 10 s and peak at no more than 512 MB of resident
memory, on every platform. The peak is the child's own ``ru_maxrss``, read by the
parent from ``os.wait4`` (the child's real memory use, unlike RLIMIT_AS, which counts
address space that numpy/OpenBLAS reserve at import but never touch). On Linux,
``RLIMIT_DATA`` at twice the budget is a hard backstop, so a runaway child is
stopped instead of swapping the CI runner. BLAS/OpenMP run single-threaded.

The bar is not "did not crash" but "stayed in budget and reported what it saw": the
child prints one JSON line and the test checks the finding in it.

Captures are generated in the test, a few hundred bytes each; nothing large is
committed.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time

import dpkt

TIMEOUT_S = 10
MEMORY_MB = 512           # peak resident memory; a whole triage run of a small capture needs about 200 MB
BACKSTOP_MB = 2 * MEMORY_MB
_RSS_UNIT = 1 if sys.platform == "darwin" else 1024      # ru_maxrss: bytes on macOS, KiB on Linux


def _backstop():          # runs in the child (Linux), before Python starts
    import resource
    cap = BACKSTOP_MB * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_DATA, (cap, cap))


def run_in_budget(code: str, timeout: float = TIMEOUT_S, memory_mb: int = MEMORY_MB) -> dict:
    """Run ``code`` in a budgeted child; it must set ``result`` (a JSON-able dict).

    Fails the test on a timeout, a crash, a peak RSS over ``memory_mb`` or a missing result.
    """
    prog = "import json, sys\n" + textwrap.dedent(code) + "\nprint('\\n' + json.dumps(result))\n"
    env = {**os.environ, "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1"}
    linux = sys.platform.startswith("linux")
    # The script goes in a file, not on the command line: Linux caps one argument at 128 KB
    # (MAX_ARG_STRLEN), and tests embed their hostile bytes in the script.
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        script = os.path.join(tmp, "budgeted_child.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write(prog)
        p = subprocess.Popen([sys.executable, script], stdout=out, stderr=err, env=env,
                             preexec_fn=_backstop if linux else None)
        deadline = time.monotonic() + timeout
        while True:
            pid, status, usage = os.wait4(p.pid, os.WNOHANG)     # this child's own rusage
            if pid:
                break
            if time.monotonic() > deadline:
                p.kill()
                os.wait4(p.pid, 0)
                raise AssertionError(f"over budget: still running after {timeout:g} s (hang)")
            time.sleep(0.01)
        p.returncode = os.waitstatus_to_exitcode(status)
        out.seek(0)
        err.seek(0)
        stdout, stderr = out.read().decode(), err.read().decode()
    peak_mb = usage.ru_maxrss * _RSS_UNIT / 2**20
    if p.returncode != 0:
        tail = "\n".join(stderr.strip().splitlines()[-12:])
        raise AssertionError(f"child exited {p.returncode} (crash, or over the {BACKSTOP_MB} MB backstop), "
                             f"peak {peak_mb:.0f} MB:\n{tail}")
    if peak_mb > memory_mb:
        raise AssertionError(f"over budget: peak resident memory {peak_mb:.0f} MB > {memory_mb} MB")
    result = json.loads(stdout.strip().splitlines()[-1])
    result["_peak_mb"] = round(peak_mb)
    return result


# --------------------------------------------------------------------------- captures

def _frame(src, dst, seq, data=b"", flags=dpkt.tcp.TH_ACK):
    tcp = dpkt.tcp.TCP(sport=src[1], dport=dst[1], seq=seq, flags=flags, data=data)
    ip = dpkt.ip.IP(src=bytes(map(int, src[0].split("."))), dst=bytes(map(int, dst[0].split("."))),
                    p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x04" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def write_pcap(path, sessions) -> str:
    """``sessions``: (client, server, client_bytes, server_bytes); addresses as (ip, port).

    Each session gets a SYN pair, then the server's bytes, then the client's, in
    1400-byte segments (order on the wire does not matter after reassembly).
    """
    frames = []
    for client, server, c2s, s2c in sessions:
        cisn, sisn = 1000, 5000
        frames += [_frame(client, server, cisn - 1, flags=dpkt.tcp.TH_SYN),
                   _frame(server, client, sisn - 1, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)]
        for src, dst, isn, data in ((server, client, sisn, s2c), (client, server, cisn, c2s)):
            frames += [_frame(src, dst, isn + i, data[i:i + 1400]) for i in range(0, len(data), 1400)]
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, f in enumerate(frames):
        w.writepkt(f, ts=1790000000 + i * 0.001)
    with open(path, "wb") as f:
        f.write(buf.getvalue())
    return str(path)


def png(w: int = 4, h: int = 3) -> bytes:
    """A tiny valid PNG, so tests can check the rest of the capture is still extracted."""
    import struct
    import zlib

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes(range(w * 3)) for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def good_http_session(port: int = 40999):
    """An ordinary download, put after a hostile session: it must still be recovered."""
    body = png(6, 5)
    return (("10.9.0.2", port), ("10.9.0.1", 80), b"GET /ok.png HTTP/1.1\r\nHost: lab\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


EXTRACT = """
from pathlib import Path
from netsteg.extraction.artifacts import extract_pngs
records = extract_pngs(PCAP, OUT)
summary = json.loads((Path(OUT) / "summary.json").read_text())
result = {"records": [{k: r[k] for k in ("protocol", "discovered_by", "status", "sha256", "note")} for r in records],
          "notes": summary["notes"]}
"""


def extract_in_budget(pcap, out) -> dict:
    """Full extraction (every protocol, then the carver) of ``pcap`` inside the budget."""
    return run_in_budget(f"PCAP, OUT = {str(pcap)!r}, {str(out)!r}\n" + EXTRACT)
