"""Command-line entry point (owner: Bridget Tapera).

Planned usage:
    netsteg triage capture.pcap --out reports/run_001
"""
import argparse

from netsteg import __version__


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="netsteg",
        description="Rank PNG images carved from a PCAP by likelihood of hidden data.",
    )
    parser.add_argument("--version", action="version", version=f"netsteg {__version__}")
    sub = parser.add_subparsers(dest="command")
    triage = sub.add_parser("triage", help="run the full pipeline on a PCAP (M3 milestone)")
    triage.add_argument("pcap")
    triage.add_argument("--out", default="reports/latest")
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    print("Pipeline not implemented yet: target M3 (3 Nov 2026).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
