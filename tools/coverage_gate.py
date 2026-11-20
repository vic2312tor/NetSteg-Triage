"""Coverage gate: fail under the line-coverage floor, report branch coverage alongside.

    python tools/coverage_gate.py coverage.json [--min-lines 85]

Coverage.py's own ``--fail-under`` checks one combined number, which mixes lines and
branches once branch measurement is on. The project gates on lines only for now and
reports branches so the trend is visible; this reads both from ``coverage json``.
Used by ``make cov`` and CI so the rule lives in one place.
"""
from __future__ import annotations

import argparse
import json
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("report", help="output of `coverage json` / `pytest --cov-report=json`")
    ap.add_argument("--min-lines", type=float, default=85.0)
    args = ap.parse_args(argv)
    totals = json.load(open(args.report, encoding="utf-8"))["totals"]
    lines = totals["percent_statements_covered"]
    branches = totals.get("percent_branches_covered")
    print(f"Line coverage   {lines:5.1f}%  (gate: {args.min_lines:g}%)")
    if branches is not None:
        print(f"Branch coverage {branches:5.1f}%  (reported, not gated)")
    if lines < args.min_lines:
        print(f"FAIL: line coverage {lines:.1f}% is under {args.min_lines:g}%")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
