# Bridget's delivery guide

From the project folder, use Python 3.11 or newer:

```sh
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest -q
python demo.py
```

The one-command reporting demo (`python demo.py`) uses explicitly simulated
scores. Open reports/demo_triage_dashboard.html and the companion CSV.
It demonstrates reporting, not measured detection accuracy or packet extraction.

For a real capture:

```sh
netsteg intake capture.pcap --case demo --store evidence
netsteg triage capture.pcap --out results/demo
netsteg benchmark capture.pcap --repeats 3 --out results/benchmark.json
netsteg report scored-records.json --out reports/scored
```

`triage` currently produces `unranked.json` with artifact provenance and recovered
PNGs. It does not assign suspicion values: the ZIP has no implemented classical
detectors or fused scorer. The `report` input must follow Contract 4 in
docs/interfaces.md; an artifact array is not a scored triage array.
Missing input or invalid report data returns exit code 2.

Benchmark values include extraction, hashing and artifact writes. Results record
capture size/hash, Python/platform, individual repetitions and median seconds per
decimal 100 MB. Cache is not flushed. Use representative authorized captures and
record hardware, free memory and storage alongside results. Small synthetic runs
are smoke checks, not evidence of throughput on a 100 MB workload. Detection and
scoring are excluded until those modules are available.

## Recording checklist (T-044)

1. Record the screen and narration using your preferred recorder.
2. Explain that this is forensic PNG triage and that suspicion is not proof.
3. Show the test results, run `python demo.py`, and open the HTML and CSV.
4. State clearly that demo scores are simulated.
5. Run `netsteg triage` on an authorized capture; show unranked.json and hashes.
6. Explain missing detector/scorer integration and benchmark scope.
7. Save and review the recording, checking audio and readable text before sharing.

No recording has been produced by this change.

## Final release checklist (T-046)

- Integrate the other owners' detector/scoring changes and real evaluation results.
- Run all tests on a clean Python 3.11 installation and the intended demo machine.
- Run a representative benchmark; preserve input hash and environment details.
- Have a teammate review the changes and merge the approved work.
- Check the report, slides, actual recording and required submission instructions.
- Scan the release contents for private captures, datasets, credentials and models.
- Create the agreed GitHub release tag from the reviewed commit; upload approved
  deliverables and submit using the course's actual submission channel.

A local ZIP is not evidence of a published release or completed submission.

## Jinja2 reporting (T-029)

HTML reports use Jinja2 with automatic escaping enabled for all metadata and record values. The template is embedded in the installed Python module, so no external template file needs to be copied. CSV columns and Contract 4 validation are preserved. Empty reports show an explicit no-records message.
