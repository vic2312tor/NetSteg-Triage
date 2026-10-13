"""Quick check of a lab run: can tshark recover every image that was sent?

This is a smoke test for the lab (T-012/T-014), not the WS1 extractor itself (T-017 onward).
It uses tshark's own object export for HTTP and email, decodes attachments, hashes everything
and compares with the transfer log.

Usage:
    python lab/verify_run.py data/lab_runs/<run_id> --manifest data/samples/manifest.csv
Requires tshark (on a Mac: brew install --cask wireshark).
"""
import argparse
import csv
import hashlib
import subprocess
import tempfile
from email import policy
from email.parser import BytesParser
from pathlib import Path


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--smtp-port", type=int, default=25,
                    help="decode this TCP port as SMTP (default 25, the lab's port)")
    args = ap.parse_args()
    run = Path(args.run_dir)

    sent = {}
    with open(run / "transfer_log.csv", newline="") as f:
        for r in csv.DictReader(f):
            if r["status"] == "ok":
                sent[r["image_id"]] = r["protocol"]
    with open(args.manifest, newline="") as f:
        expected = {r["image_id"]: r["sha256"] for r in csv.DictReader(f)}

    recovered = set()
    with tempfile.TemporaryDirectory() as tmp:
        for proto in ("http", "imf"):
            out = Path(tmp) / proto
            out.mkdir()
            subprocess.run(
                ["tshark", "-r", str(run / "capture.pcap"), "-q",
                 "-o", "http.desegment_body:TRUE", "-o", "http.dechunk_body:TRUE",
                 "-o", "http.decompress_body:TRUE",
                 "-d", f"tcp.port=={args.smtp_port},smtp",
                 "--export-objects", f"{proto},{out}"],
                check=True, capture_output=True)
            for p in out.iterdir():
                data = p.read_bytes()
                if proto == "http":
                    recovered.add(sha(data))
                else:
                    msg = BytesParser(policy=policy.default).parsebytes(data)
                    for part in msg.iter_attachments():
                        recovered.add(sha(part.get_payload(decode=True)))

    by_proto = {}
    for image_id, proto in sent.items():
        hit = expected[image_id] in recovered
        n, k = by_proto.get(proto, (0, 0))
        by_proto[proto] = (n + 1, k + hit)
    total = sum(n for n, _ in by_proto.values())
    found = sum(k for _, k in by_proto.values())
    for proto, (n, k) in sorted(by_proto.items()):
        print(f"{proto:5s}: {k}/{n} recovered byte-exact")
    print(f"total: {found}/{total} ({found / total:.1%})" if total else "no successful transfers in log")


if __name__ == "__main__":
    main()
