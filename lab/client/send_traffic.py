"""Lab traffic client (WS1, task T-013 groundwork).

Sends every image in the manifest over its assigned protocol and logs each transfer, so that
extraction results can later be scored against what was actually sent.

  http -> GET {web_url}/images/<file>   (or /gz/<file>: gzip + chunked transfer coding)
  smtp -> email with the PNG as a Base64 MIME attachment

Writes a transfer log CSV with one row per image:
  seq, image_id, protocol, path, start_utc, end_utc, status, bytes, sha256_received, error

Only rows with status "ok" count as "sent" in the RQ1 evaluation.
"""
import argparse
import csv
import gzip
import hashlib
import os
import random
import smtplib
import time
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def http_get(url, timeout=15):
    req = urllib.request.Request(url, headers={"Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read()
        if resp.headers.get("Content-Encoding", "").lower() == "gzip":
            body = gzip.decompress(body)
    return body


def send_mail(host, port, filename, data, seq):
    msg = EmailMessage()
    msg["From"] = "analyst@lab.netsteg"
    msg["To"] = "inbox@lab.netsteg"
    msg["Subject"] = f"Lab transfer {seq}: {filename}"
    msg.set_content("Automated NetSteg-Triage lab message. Image attached.")
    msg.add_attachment(data, maintype="image", subtype="png", filename=filename)
    with smtplib.SMTP(host, port, timeout=15) as s:
        s.send_message(msg)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--images", required=True, help="folder holding the PNG files")
    ap.add_argument("--web-url", default="http://10.66.0.10")
    ap.add_argument("--smtp-host", default="10.66.0.11")
    ap.add_argument("--smtp-port", type=int, default=25)
    ap.add_argument("--log", required=True, help="transfer log CSV to write")
    ap.add_argument("--gzip-share", type=float, default=0.25,
                    help="share of HTTP transfers sent via /gz/ (gzip + chunked), default 0.25")
    ap.add_argument("--noise-every", type=int, default=5,
                    help="fetch a background web page every N transfers (0 = off)")
    ap.add_argument("--pause", type=float, default=0.05, help="seconds between transfers")
    ap.add_argument("--seed", type=int, default=1337)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    with open(args.manifest, newline="") as f:
        rows = list(csv.DictReader(f))

    fields = ["seq", "image_id", "protocol", "path", "start_utc", "end_utc",
              "status", "bytes", "sha256_received", "error"]
    ok = 0
    with open(args.log, "w", newline="") as logf:
        log = csv.DictWriter(logf, fieldnames=fields)
        log.writeheader()
        for seq, row in enumerate(rows, 1):
            rec = {"seq": seq, "image_id": row["image_id"], "protocol": row["protocol"],
                   "start_utc": now(), "status": "ok", "error": ""}
            try:
                if row["protocol"] == "http":
                    route = "gz" if rng.random() < args.gzip_share else "images"
                    rec["path"] = f"/{route}/{row['filename']}"
                    body = http_get(args.web_url + rec["path"])
                    rec["bytes"] = len(body)
                    rec["sha256_received"] = hashlib.sha256(body).hexdigest()
                    if rec["sha256_received"] != row["sha256"]:
                        rec["status"], rec["error"] = "fail", "server returned different bytes"
                elif row["protocol"] == "smtp":
                    with open(os.path.join(args.images, row["filename"]), "rb") as img:
                        data = img.read()
                    rec["path"] = "smtp"
                    send_mail(args.smtp_host, args.smtp_port, row["filename"], data, seq)
                    rec["bytes"] = len(data)
                    rec["sha256_received"] = hashlib.sha256(data).hexdigest()
                else:
                    rec["status"], rec["error"] = "skipped", f"protocol {row['protocol']} not in lab yet"
            except Exception as exc:  # one failed transfer must not stop the run
                rec["status"], rec["error"] = "fail", f"{type(exc).__name__}: {exc}"
            rec["end_utc"] = now()
            log.writerow(rec)
            ok += rec["status"] == "ok"
            if args.noise_every and seq % args.noise_every == 0:
                try:
                    http_get(args.web_url + "/index.html")
                except Exception:
                    pass
            time.sleep(args.pause)
    print(f"Transfers: {ok} ok of {len(rows)}. Log: {args.log}")


if __name__ == "__main__":
    main()
