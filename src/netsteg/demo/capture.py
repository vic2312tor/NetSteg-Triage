"""Write a demonstration PCAP of protocol-correct sessions carrying PNG images.

Packets are built one by one (Ethernet, IPv4, TCP) so no live capture, root
access or lab is needed. Each session follows its protocol closely enough for the
real extractors to recover the files: HTTP downloads, an HTTP upload (recovered
only by signature carving), SMTP mail with MIME attachments, FTP passive-mode
downloads and uploads, and SMB2 file reads.

The extractors were also checked against real FTP and SMB sessions (T-031); this
module exists so the demo is deterministic and runs anywhere.
"""
from __future__ import annotations

import csv
import hashlib
import struct
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from pathlib import Path

import dpkt

MSS = 1400


def _mac(ip: str) -> bytes:
    return b"\x02\x00" + bytes(int(x) for x in ip.split("."))


@dataclass
class Conn:
    client: tuple[str, int]
    server: tuple[str, int]
    seq: dict = field(default_factory=dict)


class Capture:
    """Collects Ethernet frames and writes them as a classic pcap."""

    def __init__(self, start_ts: float = 1794999600.0):      # 2026-11-18 11:00 UTC
        self.frames: list[tuple[float, bytes]] = []
        self.ts = start_ts
        self._next_port = 49152

    def port(self) -> int:
        self._next_port += 7
        return self._next_port

    def pause(self, seconds: float) -> None:
        self.ts += seconds

    def _frame(self, src, dst, seq, ack, flags, data=b""):
        tcp = dpkt.tcp.TCP(sport=src[1], dport=dst[1], seq=seq & 0xFFFFFFFF, ack=ack & 0xFFFFFFFF,
                           flags=flags, win=65535, data=data)
        ip = dpkt.ip.IP(src=bytes(int(x) for x in src[0].split(".")),
                        dst=bytes(int(x) for x in dst[0].split(".")),
                        p=dpkt.ip.IP_PROTO_TCP, ttl=64, data=tcp)
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(src=_mac(src[0]), dst=_mac(dst[0]),
                                     type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
        self.ts += 0.0004
        self.frames.append((self.ts, bytes(eth)))

    def connect(self, client: tuple[str, int], server: tuple[str, int]) -> Conn:
        c = Conn(client, server, {client: 1000 + client[1] * 7, server: 5000 + server[1] * 11})
        self._frame(client, server, c.seq[client] - 1, 0, dpkt.tcp.TH_SYN)
        self._frame(server, client, c.seq[server] - 1, c.seq[client], dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
        self._frame(client, server, c.seq[client], c.seq[server], dpkt.tcp.TH_ACK)
        return c

    def send(self, c: Conn, sender: tuple[str, int], data: bytes) -> None:
        dst = c.server if sender == c.client else c.client
        for i in range(0, len(data), MSS):
            piece = data[i:i + MSS]
            self._frame(sender, dst, c.seq[sender], c.seq[dst], dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, piece)
            c.seq[sender] += len(piece)

    def close(self, c: Conn) -> None:
        for a, b in ((c.client, c.server), (c.server, c.client)):
            self._frame(a, b, c.seq[a], c.seq[b], dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK)
            c.seq[a] += 1

    def write(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as f:
            w = dpkt.pcap.Writer(f, linktype=dpkt.pcap.DLT_EN10MB)
            for ts, fr in self.frames:
                w.writepkt(fr, ts=ts)
        return path


# ----------------------------------------------------------------------------- HTTP

def http_get(cap: Capture, client_ip: str, server_ip: str, host: str, path: str,
             body: bytes, content_type: str = "image/png") -> None:
    c = cap.connect((client_ip, cap.port()), (server_ip, 80))
    cap.send(c, c.client, f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
                          f"Accept: */*\r\n\r\n".encode())
    cap.send(c, c.server, f"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: {content_type}\r\n"
                          f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
    cap.close(c)


def http_post(cap: Capture, client_ip: str, server_ip: str, host: str, path: str,
              body: bytes, content_type: str = "image/png") -> None:
    c = cap.connect((client_ip, cap.port()), (server_ip, 80))
    cap.send(c, c.client, f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\n"
                          f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
    reply = b'{"status":"ok"}'
    cap.send(c, c.server, b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n"
                          b"Content-Length: %d\r\n\r\n" % len(reply) + reply)
    cap.close(c)


# ----------------------------------------------------------------------------- SMTP

def smtp_send(cap: Capture, client_ip: str, server_ip: str, mail_from: str, rcpt: str,
              subject: str, text: str, attachments: list[tuple[str, bytes]]) -> None:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = mail_from, rcpt, subject
    msg.set_content(text)
    for name, data in attachments:
        msg.add_attachment(data, maintype="image", subtype="png", filename=name)
    raw = msg.as_bytes(policy=SMTP_POLICY)
    stuffed = b"\r\n".join(b"." + ln if ln.startswith(b".") else ln for ln in raw.split(b"\r\n"))
    c = cap.connect((client_ip, cap.port()), (server_ip, 25))
    dialogue = [
        (None, b"220 mail.corp.example ESMTP ready\r\n"),
        (b"EHLO ws-114.corp.example\r\n", b"250-mail.corp.example\r\n250 8BITMIME\r\n"),
        (f"MAIL FROM:<{mail_from}>\r\n".encode(), b"250 OK\r\n"),
        (f"RCPT TO:<{rcpt}>\r\n".encode(), b"250 OK\r\n"),
        (b"DATA\r\n", b"354 End data with <CR><LF>.<CR><LF>\r\n"),
        (stuffed + (b"" if stuffed.endswith(b"\r\n") else b"\r\n") + b".\r\n", b"250 OK queued\r\n"),
        (b"QUIT\r\n", b"221 Bye\r\n"),
    ]
    for cmd, reply in dialogue:
        if cmd:
            cap.send(c, c.client, cmd)
        cap.send(c, c.server, reply)
    cap.close(c)


# ----------------------------------------------------------------------------- FTP

def ftp_session(cap: Capture, client_ip: str, server_ip: str, user: str,
                transfers: list[tuple[str, str, bytes]]) -> None:
    """``transfers`` = [(\"RETR\" | \"STOR\", filename, data)], all in passive mode."""
    ctl = cap.connect((client_ip, cap.port()), (server_ip, 21))
    cli, srv = ctl.client, ctl.server

    def say(cmd: str | None, reply: str):
        if cmd:
            cap.send(ctl, cli, cmd.encode() + b"\r\n")
        cap.send(ctl, srv, reply.encode() + b"\r\n")

    say(None, "220 ftp.partner.example FTP server ready")
    say(f"USER {user}", "331 Password required")
    say("PASS ********", "230 Login successful")
    say("TYPE I", "200 Switching to Binary mode")
    for verb, name, data in transfers:
        port = cap.port()
        h = ",".join(server_ip.split("."))
        say("PASV", f"227 Entering Passive Mode ({h},{port // 256},{port % 256})")
        cap.send(ctl, cli, f"{verb} {name}\r\n".encode())
        d = cap.connect((client_ip, cap.port()), (server_ip, port))
        cap.send(ctl, srv, b"150 Opening BINARY mode data connection\r\n")
        cap.send(d, d.server if verb == "RETR" else d.client, data)
        cap.close(d)
        cap.send(ctl, srv, b"226 Transfer complete\r\n")
    say("QUIT", "221 Goodbye")
    cap.close(ctl)


# ----------------------------------------------------------------------------- SMB2

def _smb2(command, message_id, body, response=False, status=0):
    head = (b"\xfeSMB" + struct.pack("<HHIHH", 64, 1, status, command, 1)
            + struct.pack("<IIQ", 1 if response else 0, 0, message_id) + b"\x00" * 32)
    return head + body


def _nbss(msg: bytes) -> bytes:
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


def smb_reads(cap: Capture, client_ip: str, server_ip: str, files: list[tuple[str, bytes]],
              chunk: int = 65536) -> None:
    """One SMB2 session that opens each file, reads it in ``chunk``-byte slices and closes it."""
    c = cap.connect((client_ip, cap.port()), (server_ip, 445))
    mid = 10
    for n, (name, data) in enumerate(files):
        fid = hashlib.sha256(name.encode()).digest()[:16]
        raw = name.encode("utf-16-le")
        create = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x120089, 0, 7, 1, 0, 120, len(raw), 0, 0)
        cap.send(c, c.client, _nbss(_smb2(5, mid, create + raw)))
        resp = struct.pack("<HBBIQQQQQQII", 89, 0, 0, 1, 0, 0, 0, 0, len(data), len(data), 0x80, 0)
        cap.send(c, c.server, _nbss(_smb2(5, mid, resp + fid + b"\x00" * 8 + b"\x00", response=True)))
        mid += 1
        for off in range(0, len(data), chunk):
            piece = data[off:off + chunk]
            req = struct.pack("<HBBIQ", 49, 0x50, 0, len(piece), off) + fid + struct.pack("<IIIHH", 0, 0, 0, 0, 0) + b"\x00"
            cap.send(c, c.client, _nbss(_smb2(8, mid, req)))
            rr = struct.pack("<HBBIII", 17, 80, 0, len(piece), 0, 0) + piece
            cap.send(c, c.server, _nbss(_smb2(8, mid, rr, response=True)))
            mid += 1
        cap.send(c, c.client, _nbss(_smb2(6, mid, struct.pack("<HHI", 24, 0, 0) + fid)))
        mid += 1
    cap.close(c)


# ----------------------------------------------------------------------------- demo plan

@dataclass
class DemoImage:
    image_id: str
    filename: str
    protocol: str            # http | http-upload | smtp | ftp | smb
    direction: str           # download | upload | outbound-mail | read
    method: str              # cover | <pixel method> | <structural variant>
    payload_bpp: float
    data: bytes
    cover_id: str = ""
    source: str = "demo"

    @property
    def label(self) -> int:
        return 0 if self.method == "cover" else 1

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


# Lab-style addressing: workstations 10.20.0.x, corporate servers, outside hosts (RFC 5737).
WORKSTATIONS = ("10.20.0.114", "10.20.0.131", "10.20.0.87")
WEB_SERVERS = {"cdn.news.example": "203.0.113.10", "shop.example": "203.0.113.44",
               "share.example": "198.51.100.77"}
MAIL_SERVER = "10.20.0.25"
FTP_SERVER = "198.51.100.21"
FILE_SERVER = "10.20.0.5"

TRUTH_FIELDS = ["image_id", "cover_id", "source", "method", "payload_bpp", "seed", "split",
                "label", "sha256", "protocol", "direction", "filename"]


def write_capture(images: list[DemoImage], pcap_path: str | Path, truth_path: str | Path) -> Path:
    """Write all sessions for ``images`` into one PCAP, plus a manifest-style truth CSV.

    The truth file has the dataset-manifest columns, so ``netsteg evaluate`` can
    score a triage run of the capture.
    """
    cap = Capture()
    by_proto: dict[str, list[DemoImage]] = {}
    for im in images:
        by_proto.setdefault(im.protocol, []).append(im)

    ws = iter(WORKSTATIONS * 20)
    hosts = list(WEB_SERVERS.items())
    for i, im in enumerate(by_proto.get("http", [])):
        host, ip = hosts[i % len(hosts)]
        http_get(cap, next(ws), ip, host, f"/images/{im.filename}", im.data)
        if i % 2 == 0:            # ordinary non-image traffic around the downloads
            http_get(cap, next(ws), ip, host, "/index.html",
                     b"<html><body><h1>Welcome</h1></body></html>", "text/html")
        cap.pause(1.7)
    for im in by_proto.get("http-upload", []):
        http_post(cap, next(ws), WEB_SERVERS["share.example"], "share.example",
                  f"/api/upload?name={im.filename}", im.data)
        cap.pause(2.3)
    mail = by_proto.get("smtp", [])
    for i in range(0, len(mail), 2):
        batch = mail[i:i + 2]
        smtp_send(cap, next(ws), MAIL_SERVER, "j.doe@corp.example", "partner@external.example",
                  "Photos from the site visit", "Hi,\n\nAttached as discussed.\n\nRegards\n",
                  [(im.filename, im.data) for im in batch])
        cap.pause(3.1)
    ftp = by_proto.get("ftp", [])
    if ftp:
        ftp_session(cap, next(ws), FTP_SERVER, "backup",
                    [("STOR" if im.direction == "upload" else "RETR", im.filename, im.data) for im in ftp])
        cap.pause(2.0)
    smb = by_proto.get("smb", [])
    if smb:
        smb_reads(cap, next(ws), FILE_SERVER, [(f"projects\\{im.filename}", im.data) for im in smb])

    pcap = cap.write(pcap_path)
    truth_path = Path(truth_path)
    with open(truth_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=TRUTH_FIELDS)
        w.writeheader()
        for im in images:
            w.writerow({"image_id": im.image_id, "cover_id": im.cover_id or im.image_id,
                        "source": im.source, "method": im.method, "payload_bpp": im.payload_bpp,
                        "seed": "", "split": "test", "label": im.label, "sha256": im.sha256,
                        "protocol": im.protocol, "direction": im.direction, "filename": im.filename})
    return pcap
