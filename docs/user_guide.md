# NetSteg-Triage: Analyst User Guide (WS6)

From the project folder, use Python 3.11 or newer:

```sh
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install -e ".[dev,demo]"
python -m pytest -q
netsteg demo
```

The one-command demo (`netsteg demo`) runs the real pipeline end to end: it trains
Layer 3, sets each layer's threshold on clean photos, builds a capture of HTTP,
SMTP, FTP and SMB traffic carrying clean and hidden-data PNGs, triages it and
scores the ranking against ground truth. Open demo_run/triage/report.html.
The images are sample photos, so the numbers demonstrate the tool, not the
project's measured accuracy (that comes from the BOSSbase/RAISE evaluation).
To scan your own files in a browser, run `netsteg scan`.

For a real capture:

```sh
netsteg intake capture.pcap --case demo --store evidence
netsteg triage capture.pcap --out reports/demo
netsteg unranked capture.pcap --out results/demo
netsteg benchmark capture.pcap --repeats 3 --out results/benchmark.json
netsteg report scored-records.json --out reports/scored
netsteg evaluate reports/demo --manifest data/stego/manifest.csv
netsteg calibrate reports/train_run --manifest data/stego/manifest.csv --out models/calibration.json
netsteg triage capture.pcap --out reports/demo --calibration models/calibration.json
```

`triage` runs the full pipeline: it recovers PNGs, runs the detection layers,
fuses the scores and writes a ranked `report.html` and `report.csv`. Layer 3 (ML)
runs only when a trained model is passed with `--model`.

`unranked` only recovers PNGs and writes `unranked.json` with artifact provenance.
It does not assign suspicion values. The `report` input must follow Contract 4 in
docs/interfaces.md; an artifact array is not a scored triage array.
`evaluate` scores a `triage` run against the dataset manifest. It matches
recovered images to ground truth by SHA-256 and writes `evaluation.json` and
`roc.csv`: ROC-AUC and detection rate at 1% false-positive rate (with 95%
bootstrap intervals) for the fused score and for each layer, a McNemar test of
each layer against the fused score, detection rate by method and payload rate,
and the share of stego found in the top 10% at 1:100 and 1:1,000 prevalence.
With fewer than 100 covers, 1% FPR means zero false positives.

`calibrate` learns how suspicion maps to the probability that an image holds a
payload (`--method platt` or `isotonic`), from a `triage` run on labelled images.
It fits on the manifest's `train` split and saves a small JSON file. Passing that
file to `triage --calibration` adds a `probability` to every record in
`triage.jsonl`; rank, suspicion and tier do not change. `evaluate` then also
reports the Brier score and calibration error before and after. Fit on images
the Layer 3 model was not trained on where possible: the model is overconfident
on its own training images, which skews the fitted probabilities.

Structural test images (payload after IEND, in a private chunk, or in a large
tEXt chunk) are made with
`python -m netsteg.structural_variants COVER_DIR OUT_DIR --splits-from data/stego/manifest.csv`.
The output folder has its own manifest in the same format, so it can be passed to
`evaluate`. The pixels are identical to the cover, so only Layer 1 can detect
these.

Missing input or invalid report data returns exit code 2.

When TCP segments in the stream that carried a file overlap with different
bytes, reassembly keeps the first copy, and the report, the portal's file page
and the triage notes show a caution: the receiver may have kept the other copy,
so the recovered file may differ from what it got. `report.csv` has the count
in its last column, `overlap_conflicts` (blank for files not from a capture).

`netsteg scan` records every sign-in, scan, decision and download in the case
folder's `audit.jsonl`, each entry chained to the one before with a keyed hash
(the key is `~/.netsteg/audit.key`, outside the case). Check a case with
`netsteg audit verify scan_session`: `OK` (exit 0), the first broken entry
(exit 1) or "older unkeyed chain" (exit 2, a case from before keyed chaining).
Copy the chain head from the portal footer or the case report into your case
notes, off this computer; `netsteg audit verify scan_session --anchor <head>`
later proves nothing after it was removed. SECURITY.md explains the limits.

The portal listens on 127.0.0.1 only and answers only to `127.0.0.1`,
`localhost` and `[::1]`. To use it through a reverse proxy or tunnel on the same
computer (ngrok, Caddy, nginx on a VPS), set up sign-in first, then start it with
`NETSTEG_ALLOWED_HOST=myapp.ngrok-free.dev netsteg scan` and point the proxy at
`http://127.0.0.1:8765`. The proxy must send `X-Forwarded-For` (and
`X-Forwarded-Proto` for HTTPS), so each remote client is throttled by its own
address and cookies are marked `Secure`. Details and caveats are in SECURITY.md,
"Serving behind a reverse proxy".

Benchmark values include extraction, hashing and artifact writes. Results record
capture size/hash, Python/platform, individual repetitions and median seconds per
decimal 100 MB. Cache is not flushed. Use representative authorized captures and
record hardware, free memory and storage alongside results. Small synthetic runs
are smoke checks, not evidence of throughput on a 100 MB workload. The benchmark
times extraction only; detection and scoring are excluded.

## Recording checklist (T-044)

1. Record the screen and narration using your preferred recorder.
2. Explain that this is forensic PNG triage and that suspicion is not proof.
3. Show the test results, run `netsteg demo`, and open the HTML report.
4. State clearly that the demo uses sample photos, not the evaluation datasets.
5. Run `netsteg triage` on an authorized capture; show the ranked report and hashes.
6. Explain which detection layers ran and the benchmark scope.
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

HTML reports use Jinja2 with automatic escaping enabled for all metadata and record values. The template is embedded in the installed Python module, so no external template file needs to be copied. CSV columns and Contract 4 validation are preserved; `report.csv` adds a last column, `filename` (the name the file had in the capture, if any). Evidence strings are shown cleaned (no control or bidi characters, at most 255 characters, see SECURITY.md) and CSV cells that could run as a spreadsheet formula start with an apostrophe; `triage.jsonl` keeps the raw values. Empty reports show an explicit no-records message.
