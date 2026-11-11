"""Tests for FTP and SMB2 extraction (T-031, Tier 3).

Self-contained: every capture is built here, packet by packet, so the file runs
under a bare ``pytest`` with no shared helpers and no committed PCAPs.
"""
import hashlib
import io
import struct
import zlib

import dpkt

from netsteg.extraction.artifacts import extract_pngs
from netsteg.extraction.ftp import extract_ftp
from netsteg.extraction.smb import extract_smb
from netsteg.extraction.tcp import reassemble

CLIENT_IP, SERVER_IP = "10.66.0.20", "10.66.0.10"


# ---------------------------------------------------------------- capture builder

def png(w=16, h=16, extra=b""):
    """A valid PNG (optionally with bytes after IEND)."""
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes((x * 7 + y) % 256 for x in range(w * 3)) for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 0)) + chunk(b"IEND", b"") + extra)


class Capture:
    """Collects frames for several TCP connections and writes one pcap."""
    def __init__(self):
        self.frames, self.ts = [], 1760000000.0

    def _frame(self, src, dst, seq, data=b"", flags=dpkt.tcp.TH_ACK):
        tcp = dpkt.tcp.TCP(sport=src[1], dport=dst[1], seq=seq, flags=flags, data=data)
        ip = dpkt.ip.IP(src=bytes(map(int, src[0].split("."))), dst=bytes(map(int, dst[0].split("."))),
                        p=dpkt.ip.IP_PROTO_TCP, data=tcp)
        ip.len = len(ip)
        self.ts += 0.001
        self.frames.append((self.ts, bytes(dpkt.ethernet.Ethernet(
            src=b"\x02" * 6, dst=b"\x04" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))))

    def connect(self, client, server):
        self._frame(client, server, 999, flags=dpkt.tcp.TH_SYN)
        self._frame(server, client, 4999, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
        return {"client": client, "server": server, client: 1000, server: 5000}

    def send(self, conn, sender, data, mss=1400, drop=None):
        """Send `data` from `sender`; `drop` = index of one segment to leave out (a hole)."""
        dst = conn["server"] if sender == conn["client"] else conn["client"]
        for n, i in enumerate(range(0, len(data), mss)):
            piece = data[i:i + mss]
            if n != drop:
                self._frame(sender, dst, conn[sender], piece)
            conn[sender] += len(piece)

    def write(self, path):
        buf = io.BytesIO()
        w = dpkt.pcap.Writer(buf)
        for ts, f in self.frames:
            w.writepkt(f, ts=ts)
        path.write_bytes(buf.getvalue())
        return path


# ---------------------------------------------------------------- FTP

def ftp_session(cap, steps, port=21):
    """Play a control dialogue. `steps` = [(command, reply) | ("data", conn-spec)]."""
    c, s = (CLIENT_IP, 41000), (SERVER_IP, port)
    ctl = cap.connect(c, s)
    cap.send(ctl, s, b"220 lab FTP ready\r\n")
    for step in steps:
        if callable(step):
            step()
        else:
            cmd, reply = step
            cap.send(ctl, c, cmd.encode() + b"\r\n")
            cap.send(ctl, s, reply.encode() + b"\r\n")
    return ctl


def test_ftp_passive_download_recovers_named_png(tmp_path):
    cap, image = Capture(), png(extra=b"HIDDEN" * 40)
    data_srv, data_cli = (SERVER_IP, 50100), (CLIENT_IP, 41001)

    def transfer():
        d = cap.connect(data_cli, data_srv)
        cap.send(d, data_srv, image)

    ftp_session(cap, [("USER analyst", "331 Password required"), ("PASS pw", "230 Logged in"),
                      ("TYPE I", "200 Type set to I"),
                      ("PASV", "227 Entering Passive Mode (10,66,0,10,195,180)"),
                      transfer,
                      ("RETR secret.png", "150 Opening data connection\r\n226 Transfer complete")])
    pcap = cap.write(tmp_path / "ftp.pcap")

    [obj] = extract_ftp(reassemble(pcap))
    assert (obj.filename, obj.command, obj.direction, obj.mode) == ("secret.png", "RETR", "download", "passive")
    assert obj.user == "analyst" and obj.reply_code == 226 and obj.status == "complete"
    assert obj.body == image                                   # byte-exact, trailing bytes included

    [rec] = extract_pngs(pcap, tmp_path / "out")
    assert rec["protocol"] == "ftp" and rec["discovered_by"] == "ftp"
    assert rec["filename"] == "secret.png" and rec["sha256"] == hashlib.sha256(image).hexdigest()
    assert rec["src"].startswith(SERVER_IP) and rec["dst"].startswith(CLIENT_IP)
    assert "carver" in rec["also_found_by"]                    # the carver saw it too: one record, not two


def test_ftp_active_upload_uses_port_command(tmp_path):
    cap, image = Capture(), png()
    listener, connector = (CLIENT_IP, 40001), (SERVER_IP, 20)   # server dials the client from port 20

    def transfer():
        d = cap.connect(connector, listener)
        cap.send(d, listener, image)                            # the client sends the file

    ftp_session(cap, [("USER u", "331 ok"), ("PASS p", "230 ok"), ("TYPE I", "200 ok"),
                      ("PORT 10,66,0,20,156,65", "200 PORT command successful"),
                      transfer,
                      ("STOR drop.png", "150 Ok to send data\r\n226 Transfer complete")], port=2121)
    [obj] = extract_ftp(reassemble(cap.write(tmp_path / "ftp.pcap")))
    assert (obj.command, obj.direction, obj.mode, obj.filename) == ("STOR", "upload", "active", "drop.png")
    assert obj.body == image and obj.status == "complete"
    assert obj.src.startswith(CLIENT_IP)                        # control port 2121 found by its greeting


def test_ftp_aborted_or_incomplete_transfer_is_truncated(tmp_path):
    image = png(w=64, h=64)
    for reply, drop, expected_note in (("150 Opening\r\n426 Connection closed; transfer aborted", None, "426"),
                                       ("150 Opening\r\n226 Transfer complete", 1, "missing bytes")):
        cap = Capture()

        def transfer():
            d = cap.connect((CLIENT_IP, 41001), (SERVER_IP, 50100))
            cap.send(d, (SERVER_IP, 50100), image, drop=drop)

        ftp_session(cap, [("TYPE I", "200 ok"), ("EPSV", "229 Entering Extended Passive Mode (|||50100|)"),
                          transfer, ("RETR big.png", reply)])
        [obj] = extract_ftp(reassemble(cap.write(tmp_path / "ftp.pcap")))
        assert obj.status == "truncated" and expected_note in obj.note


def test_ftp_non_png_is_not_an_artifact_and_tls_is_left_alone(tmp_path):
    cap = Capture()

    def transfer():
        d = cap.connect((CLIENT_IP, 41001), (SERVER_IP, 50100))
        cap.send(d, (SERVER_IP, 50100), b"just some notes\r\n" * 20)

    ftp_session(cap, [("PASV", "227 Entering Passive Mode (10,66,0,10,195,180)"), transfer,
                      ("RETR notes.txt", "150 ok\r\n226 done")])
    pcap = cap.write(tmp_path / "ftp.pcap")
    [obj] = extract_ftp(reassemble(pcap))
    assert obj.filename == "notes.txt" and "ASCII" in obj.note   # default type is A
    assert extract_pngs(pcap, tmp_path / "out") == []

    tls = Capture()
    ftp_session(tls, [("AUTH TLS", "234 Proceed with negotiation"),
                      ("PASV", "227 Entering Passive Mode (10,66,0,10,195,180)"),
                      ("RETR x.png", "226 done")])
    assert extract_ftp(reassemble(tls.write(tmp_path / "tls.pcap"))) == []


# ---------------------------------------------------------------- SMB2

def smb2(command, message_id, body, response=False, status=0, related=False, next_command=0):
    flags = (1 if response else 0) | (4 if related else 0)
    head = (b"\xfeSMB" + struct.pack("<HHIHH", 64, 1, status, command, 1)
            + struct.pack("<IIQ", flags, next_command, message_id) + b"\x00" * 32)
    assert len(head) == 64
    return head + body


def nbss(*messages):
    payload = b"".join(messages)
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def create_req(mid, name):
    raw = name.encode("utf-16-le")
    body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x120089, 0, 7, 1, 0, 64 + 56, len(raw), 0, 0)
    return smb2(5, mid, body + raw)


def create_resp(mid, file_id, size):
    body = struct.pack("<HBBIQQQQQQII", 89, 0, 0, 1, 0, 0, 0, 0, size, size, 0x80, 0) + file_id + b"\x00" * 8
    return smb2(5, mid, body + b"\x00", response=True)


def read_req(mid, file_id, offset, length, related=False):
    body = struct.pack("<HBBIQ", 49, 0x50, 0, length, offset) + file_id + struct.pack("<IIIHH", 0, 0, 0, 0, 0) + b"\x00"
    return smb2(8, mid, body, related=related)


def read_resp(mid, data, status=0):
    return smb2(8, mid, struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data, response=True, status=status)


def write_req(mid, file_id, offset, data):
    body = struct.pack("<HHIQ", 49, 112, len(data), offset) + file_id + struct.pack("<IIHHI", 0, 0, 0, 0, 0)
    assert 64 + len(body) == 112
    return smb2(9, mid, body + data)


def close_req(mid, file_id):
    return smb2(6, mid, struct.pack("<HHI", 24, 0, 0) + file_id)


FID = bytes(range(1, 17))


def smb_capture(tmp_path, client_msgs, server_msgs, port=445, drop_server=None):
    cap = Capture()
    c, s = (CLIENT_IP, 42000), (SERVER_IP, port)
    conn = cap.connect(c, s)
    cap.send(conn, c, b"".join(client_msgs))
    cap.send(conn, s, b"".join(server_msgs), drop=drop_server)
    return cap.write(tmp_path / "smb.pcap")


def test_smb_read_is_reassembled_by_offset_with_its_name(tmp_path):
    image = png(w=48, h=48, extra=b"TRAILER" * 30)
    a, b = image[:2000], image[2000:]
    pcap = smb_capture(
        tmp_path,
        [nbss(create_req(4, "pics\\holiday.png")),
         nbss(read_req(6, FID, 2000, len(b))), nbss(read_req(5, FID, 0, 2000)),     # second half asked first
         nbss(close_req(7, FID))],
        [nbss(create_resp(4, FID, len(image))),
         nbss(read_resp(6, b)), nbss(read_resp(5, a))])
    [stream] = reassemble(pcap)
    [obj] = extract_smb(stream)
    assert obj.filename == "pics\\holiday.png" and obj.operation == "read"
    assert obj.body == image and obj.status == "complete" and obj.declared_size == len(image)

    [rec] = extract_pngs(pcap, tmp_path / "out")
    assert rec["protocol"] == "smb" and rec["filename"] == "pics\\holiday.png"
    assert rec["direction"] == "download" and rec["sha256"] == hashlib.sha256(image).hexdigest()
    assert rec["src"].startswith(SERVER_IP)


def test_smb_write_upload_and_port_independent_detection(tmp_path):
    image = png(w=32, h=32)
    pcap = smb_capture(
        tmp_path,
        [nbss(create_req(4, "inbox\\drop.png")),
         nbss(write_req(5, FID, 0, image[:1500])), nbss(write_req(6, FID, 1500, image[1500:]))],
        [nbss(create_resp(4, FID, 0))], port=4455)                # not port 445: found by its magic bytes
    [obj] = extract_smb(reassemble(pcap)[0])
    assert (obj.operation, obj.filename, obj.status) == ("write", "inbox\\drop.png", "complete")
    assert obj.body == image
    [rec] = extract_pngs(pcap, tmp_path / "out", protocols=("smb",))
    assert rec["direction"] == "upload" and rec["src"].startswith(CLIENT_IP)


def test_smb_missing_slice_is_truncated(tmp_path):
    image = png(w=48, h=48)
    pcap = smb_capture(
        tmp_path,
        [nbss(create_req(4, "partial.png")), nbss(read_req(5, FID, 0, 1000)), nbss(read_req(6, FID, 3000, 500))],
        [nbss(create_resp(4, FID, len(image))), nbss(read_resp(5, image[:1000])), nbss(read_resp(6, image[3000:3500]))])
    [obj] = extract_smb(reassemble(pcap)[0])
    assert obj.status == "truncated" and obj.body == image[:1000]
    assert "contiguous" in obj.note


def test_smb_compound_related_read_and_pending_reply(tmp_path):
    image = png()
    create = create_req(4, "chained.png")
    create = create[:20] + struct.pack("<I", len(create) + (-len(create) % 8)) + create[24:]   # NextCommand
    create += b"\x00" * (-len(create) % 8)
    related_read = read_req(5, b"\xff" * 16, 0, len(image), related=True)
    pcap = smb_capture(
        tmp_path,
        [nbss(create, related_read)],
        [nbss(create_resp(4, FID, len(image))),
         nbss(read_resp(5, b"", status=0x00000103)),               # STATUS_PENDING interim reply
         nbss(read_resp(5, image))])
    [obj] = extract_smb(reassemble(pcap)[0])
    assert obj.filename == "chained.png" and obj.body == image and obj.status == "complete"


def test_smb_encrypted_session_yields_nothing(tmp_path):
    transform = b"\xfdSMB" + b"\x11" * 48 + b"\x99" * 200
    pcap = smb_capture(tmp_path, [nbss(transform)], [nbss(transform)])
    assert extract_smb(reassemble(pcap)[0]) == []
    assert extract_pngs(pcap, tmp_path / "out") == []


def test_http_only_capture_is_unaffected_by_new_extractors(tmp_path):
    """Regression guard: adding FTP/SMB to the default protocol list changes nothing for HTTP."""
    cap, image = Capture(), png()
    c, s = (CLIENT_IP, 43000), (SERVER_IP, 80)
    conn = cap.connect(c, s)
    cap.send(conn, c, b"GET /a.png HTTP/1.1\r\nHost: lab\r\n\r\n")
    cap.send(conn, s, b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(image) + image)
    [rec] = extract_pngs(cap.write(tmp_path / "http.pcap"), tmp_path / "out")
    assert rec["protocol"] == "http" and rec["sha256"] == hashlib.sha256(image).hexdigest()
