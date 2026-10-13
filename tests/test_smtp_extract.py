"""Edge cases for SMTP / MIME extraction, using synthetic captures."""
import base64
import io
from email.message import EmailMessage

import dpkt

from netsteg.extraction.artifacts import extract_pngs
from netsteg.extraction.smtp import _undot, extract_smtp
from netsteg.extraction.tcp import reassemble
from test_http_extract import frame, png

CLIENT, SERVER = ("10.66.0.20", 41000), ("10.66.0.11", 25)


def smtp_capture(tmp_path, messages, name="m.pcap", cut=0, starttls=False, mss=600):
    """One SMTP session; each message is raw bytes already ending in CRLF."""
    c = b"EHLO lab\r\n"
    if starttls:
        c += b"STARTTLS\r\n\x16\x03\x01garbage-tls-bytes"
    for m in messages:
        c += b"MAIL FROM:<a@lab>\r\nRCPT TO:<b@lab>\r\nDATA\r\n" + m + b".\r\n"
    c += b"QUIT\r\n"
    if cut:
        c = c[:-cut]
    s = b"220 lab ESMTP\r\n250 ok\r\n"
    frames = [frame(CLIENT, SERVER, 999, flags=dpkt.tcp.TH_SYN),
              frame(SERVER, CLIENT, 4999, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK),
              frame(SERVER, CLIENT, 5000, s)]
    frames += [frame(CLIENT, SERVER, 1000 + i, c[i:i + mss]) for i in range(0, len(c), mss)]
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for i, f in enumerate(frames):
        w.writepkt(f, ts=1760000000 + i * 0.001)
    p = tmp_path / name
    p.write_bytes(buf.getvalue())
    return p


def mail(*attachments, text="Image attached.", subject="Lab"):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "a@lab", "b@lab", subject
    m.set_content(text)
    for data, ctype, fname in attachments:
        maintype, subtype = ctype.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname)
    raw = m.as_bytes(policy=m.policy.clone(linesep="\r\n"))
    # sender-side dot-stuffing (RFC 5321 4.5.2)
    return b"\r\n".join((b"." + l if l.startswith(b".") else l) for l in raw.split(b"\r\n"))


def pngs(tmp_path, pcap):
    return [p for s in reassemble(pcap) for p in extract_smtp(s) if p.content_type == "image/png"]


def test_single_attachment(tmp_path):
    img = png(30, 20)
    [p] = pngs(tmp_path, smtp_capture(tmp_path, [mail((img, "image/png", "a.png"))]))
    assert p.body == img and p.status == "complete" and p.filename == "a.png"
    assert p.mail_from == "a@lab" and p.rcpt_to == ["b@lab"] and p.subject == "Lab"


def test_two_messages_and_two_attachments(tmp_path):
    a, b, c = png(10, 10), png(20, 5), png(5, 5)
    cap = smtp_capture(tmp_path, [mail((a, "image/png", "a.png"), (b, "image/png", "b.png")),
                                  mail((c, "image/png", "c.png"))])
    parts = pngs(tmp_path, cap)
    assert [p.body for p in parts] == [a, b, c]
    assert [p.message_index for p in parts] == [0, 0, 1]


def test_dot_stuffing_removed(tmp_path):
    assert _undot(b"line\r\n..starts with dot\r\n") == b"line\r\n.starts with dot\r\n"
    cap = smtp_capture(tmp_path, [mail(text=".hidden leading dot\r\nnormal line")])
    [text] = [p for s in reassemble(cap) for p in extract_smtp(s) if p.content_type == "text/plain"]
    assert text.body.startswith(b".hidden leading dot")


def test_mislabelled_png_and_post_iend_bytes(tmp_path):
    img = png(12, 12, extra=b"SECRET" * 20)
    cap = smtp_capture(tmp_path, [mail((img, "application/octet-stream", "report.bin"))])
    recs = extract_pngs(cap, tmp_path / "out", protocols=("smtp",))
    assert len(recs) == 1 and (tmp_path / "out" / "artifacts" / "A-000001.png").read_bytes() == img
    r = recs[0]
    assert r["protocol"] == "smtp" and r["filename"] == "report.bin" and r["src"] == "10.66.0.20:41000"


def test_forwarded_message_attachment_found(tmp_path):
    inner = EmailMessage()
    inner["Subject"] = "original"
    inner.set_content("see image")
    img = png(9, 9)
    inner.add_attachment(img, maintype="image", subtype="png", filename="inner.png")
    outer = EmailMessage()
    outer["From"], outer["To"], outer["Subject"] = "a@lab", "b@lab", "Fwd"
    outer.set_content("forwarding")
    outer.add_attachment(inner)
    raw = outer.as_bytes(policy=outer.policy.clone(linesep="\r\n"))
    [p] = pngs(tmp_path, smtp_capture(tmp_path, [raw]))
    assert p.body == img and p.filename == "inner.png"


def test_cut_off_message_is_truncated(tmp_path):
    img = png(60, 60)
    cap = smtp_capture(tmp_path, [mail((img, "image/png", "a.png"))], cut=400)
    parts = pngs(tmp_path, cap)
    assert parts and all(p.status == "truncated" for p in parts)


def test_damaged_base64_is_corrupt(tmp_path):
    img = png(20, 20)
    raw = mail((img, "image/png", "a.png"))
    b64_line = base64.b64encode(img)[:40]
    damaged = raw.replace(b64_line, b64_line[:20] + b"!!!!" + b64_line[24:], 1)
    assert damaged != raw
    [p] = pngs(tmp_path, smtp_capture(tmp_path, [damaged]))
    assert p.status == "corrupt" and "base64" in p.note


def test_starttls_is_reported(tmp_path):
    cap = smtp_capture(tmp_path, [], starttls=True)
    parts = [p for s in reassemble(cap) for p in extract_smtp(s)]
    assert parts and "STARTTLS" in parts[0].note
