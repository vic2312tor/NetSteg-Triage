"""Command-line entry point (owner: Bridget Tapera; intake/verify by WS1).

Usage:
    netsteg intake capture.pcap [--case lab] [--store evidence]
    netsteg verify evidence/lab/<hash>/intake.json
    netsteg triage capture.pcap --out reports/run_001      (planned for M3)
"""
import argparse
import json
import sys

from netsteg import __version__


def _intake(args) -> int:
    from netsteg.extraction.intake import IntakeError, intake
    try:
        rec = intake(args.pcap, store=args.store, case=args.case,
                     examiner=args.examiner, expected_sha256=args.expected_sha256)
    except IntakeError as exc:
        print(f"INTAKE REFUSED: {exc}", file=sys.stderr)
        return 2
    cap = rec["capture"]
    check = f"matches {rec['reference_source']}" if rec["hash_verified"] else "no reference hash to compare"
    print(f"Taken into custody: {rec['source_path']}")
    print(f"  SHA-256       {rec['sha256']}  ({check})")
    print(f"  Working copy  {rec['working_copy']}  (read-only)")
    print(f"  Capture       {cap['format']}, {cap['link_type']}, {cap['packets']} packets, "
          f"{cap['first_packet_utc']} to {cap['last_packet_utc']}")
    for note in cap["notes"]:
        print(f"  Note          {note}")
    return 0


def _verify(args) -> int:
    from netsteg.extraction.intake import verify
    res = verify(args.record)
    print(json.dumps(res, indent=2))
    return 0 if res["intact"] else 3


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="netsteg",
        description="Rank PNG images carved from a PCAP by likelihood of hidden data.",
    )
    parser.add_argument("--version", action="version", version=f"netsteg {__version__}")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("intake", help="take a PCAP into custody: hash, copy read-only, record")
    p.add_argument("pcap")
    p.add_argument("--store", default="evidence", help="evidence folder (default: evidence)")
    p.add_argument("--case", default="lab", help="case or run label (default: lab)")
    p.add_argument("--examiner", help="who is taking custody (default: your login name)")
    p.add_argument("--expected-sha256", help="reference hash; otherwise <pcap>.sha256 is used if present")
    p.set_defaults(func=_intake)

    v = sub.add_parser("verify", help="re-hash a working copy against its intake record")
    v.add_argument("record", help="path to intake.json")
    v.set_defaults(func=_verify)

    t = sub.add_parser("triage", help="run the full pipeline on a PCAP (M3 milestone)")
    t.add_argument("pcap")
    t.add_argument("--out", default="reports/latest")
    t.set_defaults(func=lambda a: (print("Pipeline not implemented yet: target M3 (3 Nov 2026)."), 1)[1])

    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
