"""Bridget's unranked extraction, report export, and throughput workflows."""
import json
import platform
import statistics
import tempfile
import time
from pathlib import Path

from netsteg.extraction.artifacts import extract_pngs
from netsteg.extraction.intake import sha256_file
from netsteg.reporter import TriageReporter


def unranked(pcap, out):
    """Recover artifacts without inventing scores from unavailable detectors."""
    out = Path(out)
    records = extract_pngs(pcap, out)
    (out / "unranked.json").write_text(json.dumps(records, indent=2), encoding="utf-8")
    print(f"Recovered {len(records)} artifacts; unranked JSON: {out / 'unranked.json'}")
    return 0


def report(records, out):
    """Validate Contract 4 JSON/NDJSON and export CSV plus HTML."""
    reporter = TriageReporter()
    reporter.load_json(records)
    out = Path(out)
    reporter.to_csv(out / "triage.csv")
    reporter.to_html(out / "triage.html")
    print(f"Report written to {out}")
    return 0


def benchmark(pcap, out, repeats=3):
    """Time full extraction including hashing and disk writes; retain provenance."""
    if repeats < 1:
        raise ValueError("repeats must be at least 1")
    pcap = Path(pcap)
    size = pcap.stat().st_size
    if not size:
        raise ValueError("capture must not be empty")
    durations, counts = [], []
    for _ in range(repeats):
        with tempfile.TemporaryDirectory(prefix="netsteg-benchmark-") as tmp:
            start = time.perf_counter()
            records = extract_pngs(pcap, tmp)
            durations.append(time.perf_counter() - start)
            counts.append(len(records))
    median = statistics.median(durations)
    result = {
        "pcap_sha256": sha256_file(pcap), "size_bytes": size,
        "python": platform.python_version(), "platform": platform.platform(),
        "scope": "HTTP/SMTP/carving extraction, hashing and artifact writes; no detection/scoring",
        "cache_policy": "no cache flush; later repetitions may use OS file cache",
        "seconds": durations, "artifact_counts": counts, "median_seconds": median,
        "seconds_per_100_MB": median * 100_000_000 / size,
        "normalization": "decimal MB; normalized measurement, not an actual 100 MB run unless size matches",
    }
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Benchmark written to {out}")
    return 0
