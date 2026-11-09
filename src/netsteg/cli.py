"""Command-line entry point (owner: Bridget Tapera; intake/verify by WS1).

Usage:
    netsteg intake capture.pcap [--case lab] [--store evidence]
    netsteg verify evidence/lab/<hash>/intake.json
    netsteg extract capture.pcap --out results/C1 [--manifest m.csv --transfer-log t.csv]
    netsteg triage capture.pcap --out reports/run_001 [--model models/ml_layer.joblib]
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


def _extract(args, protocols=("http", "smtp", "carve")) -> int:
    from pathlib import Path

    from netsteg.extraction.artifacts import extract_pngs, match_manifest, score_against_manifest
    recs = extract_pngs(args.pcap, args.out, protocols=protocols)
    by = {k: sum(r["status"] == k for r in recs) for k in ("complete", "truncated", "corrupt")}
    per = ", ".join(f"{p} {sum(r['discovered_by'] == p for r in recs)}" for p in ("http", "smtp", "carver"))
    print(f"PNGs recovered: {len(recs)}  ({per}; complete {by['complete']}, truncated {by['truncated']}, "
          f"corrupt {by['corrupt']})")
    print(f"  Artifacts and records in {args.out}/")
    confirmed = sum("carver" in r.get("also_found_by", []) for r in recs)
    fragments = sum("carver-fragment" in r.get("also_found_by", []) for r in recs)
    if "carve" in protocols and (confirmed or fragments):
        print(f"  Carver independently confirmed {confirmed}; saw broken fragments of {fragments} more")
    if args.manifest:
        for p in ("http", "smtp"):
            pool = recs if protocols == ("carve",) else [r for r in recs if r["protocol"] == p]
            sc = score_against_manifest(pool, args.manifest, args.transfer_log, protocol=p)
            rate = sc["exact"] / sc["sent"] if sc["sent"] else 0
            print(f"  {p.upper():5s} byte-exact vs manifest: {sc['exact']}/{sc['sent']} ({rate:.1%})")
            if sc["missed"]:
                print(f"        missed: {', '.join(sc['missed'])}")
            if sc["spurious"] and protocols != ("carve",):
                print(f"        not in manifest: {', '.join(sc['spurious'])}")
        # Tag every recovered artifact with its ground-truth identity (provenance,
        # T-020) and write a run-wide reconciliation next to the artifacts.
        rec = match_manifest(recs, args.manifest, args.transfer_log)
        out = Path(args.out)
        with open(out / "artifacts.jsonl", "w") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")
        (out / "reconciliation.json").write_text(json.dumps(rec, indent=2) + "\n")
        print(f"  Manifest match: {rec['recovered']}/{rec['sent']} recovered byte-exact "
              f"({rec['recovery_rate']:.1%}); {len(rec['spurious'])} not in manifest")
    return 0


def _triage(args) -> int:
    from netsteg.pipeline import run_triage
    s = run_triage(args.pcap, args.out, model=args.model)
    bt = s["by_tier"]
    print(f"Triaged {s['artifacts']} image(s) from {args.pcap}")
    print(f"  Layers run: {', '.join(s['layers_run'])}")
    print(f"  Suspicion tiers: high {bt['high']}, medium {bt['medium']}, low {bt['low']}")
    print(f"  Report: {s['report_html']}  and  {s['report_csv']}")
    for note in s["notes"]:
        print(f"  Note: {note}")
    return 0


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

    for name, protos, helptext in (
            ("extract", ("http", "smtp", "carve"), "recover PNGs: HTTP, SMTP, then signature carving"),
            ("extract-http", ("http",), "HTTP only"),
            ("extract-smtp", ("smtp",), "SMTP only"),
            ("carve", ("carve",), "signature carving only (condition C3 comparison)")):
        e = sub.add_parser(name, help=helptext)
        e.add_argument("pcap")
        e.add_argument("--out", default="results/latest", help="output folder (default results/latest)")
        e.add_argument("--manifest", help="score recovery against this manifest (RQ1)")
        e.add_argument("--transfer-log", help="lab transfer log; only successful transfers count as sent")
        e.set_defaults(func=lambda a, p=protos: _extract(a, p))

    t = sub.add_parser("triage", help="run the full pipeline on a PCAP: carve, detect, rank, report")
    t.add_argument("pcap")
    t.add_argument("--out", default="reports/latest", help="output folder (default reports/latest)")
    t.add_argument("--model", help="trained Layer 3 model; without it L3 is skipped")
    t.set_defaults(func=_triage)

    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
