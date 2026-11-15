# Demo run-of-show (Wed 18 Nov 2026)

About 9 minutes, presented by Victor alone. One laptop; no network needed (AI mode optional).

## Before the session (the night before)

```bash
git pull && pip install -e ".[demo]"
netsteg demo --fresh          # ~45 s: trains, fits thresholds, builds the capture
```

Check the last lines read `recovered 16/16`, `8/9 flagged` and `clean images flagged: 0/7`. Open
`demo_run/triage/report.html` in a browser tab and leave it open. Optionally open
`demo_run/capture/demo_traffic.pcap` in Wireshark in a second window.

## Live

| Time | Who | What to show | What to say |
|---|---|---|---|
| 0:00 | Victor | Wireshark on `demo_traffic.pcap` | "An office network: web downloads and an upload, mail with attachments, FTP, a Windows file share. 16 images, 9 of them hide data. Which ones?" |
| 1:00 | Victor | `netsteg demo` (cached, ~3 s) | "One command carves every image out of the traffic, runs three layers of detection and ranks them." |
| 2:00 | Victor | The scorecard in the terminal | Walk the table top to bottom: the truth column is ground truth the tool never saw. |
| 3:30 | Victor | `report.html`: click **High Suspicion**, then row #1; press ↓ to step through, **E** to escalate | The analyst view: click any image to see it, every layer's score against where it fires, source → destination and the SHA-256 for chain of custody. Escalate or dismiss, then **Export decisions (CSV)**. |
| 5:00 | Victor | Rows 3–5 (structural) | "Data after the image end, a private chunk, a big text chunk: decisive on their own, caught every time, including inside an HTTP upload." |
| 6:00 | Victor | **Show answer key**, click `badge_template.png` (clean), then row #9 | Chi-square fired on this clean image, but it is **Held**: chi-square and the ML model only count when RS or SPA agree. That one rule cut clean images flagged High from 10% to under 1% on our held-out benchmark. Row #9: two-bit LSB at 0.2 bpp is missed; LSB matching at 0.1 bpp is only Medium. "We measured this on 1,320 held-out images; it's in docs/accuracy.md." |
| 6:45 | Victor | `netsteg scan` in a second terminal; drop a stego PNG with **Quick** (LOW, pixels not tested), then again with **Deep** (HIGH) | "Quick checks the file structure in milliseconds; Deep runs every layer. Same file, different depth." |
| 7:00 | Victor | Same file: **Visual** tab (bit 0 is pure noise, bit 7 is the picture), **Payload** tab on an image with a ZIP after IEND (`secret_plan.txt` listed, hex view, download), then **Case report** → Print | "Detection says *something* is hidden; these views show *where* and *what*, map it to MITRE ATT&CK, and hand the case file to whoever acts on it." |
| 7:30 | Victor | **Network** (exfil flows dashed red, click the FTP flow) → on a clean image, **Limits** → *Run the test* → **Evaluation** | "Where it went, how little we can catch, and how we know: LSB matching is our honest blind spot, and the audit log is hash-chained so the record itself is evidence." |
| 8:15 | Victor | **Ask NetSteg** (⌘J): *Did anything leave the network?*, then *What is hidden in quarterly_chart?* | "An assistant that never leaves the machine: every answer comes from the evidence, with links to it." |
| 8:45 | Victor | Close | Results on BOSSbase/RAISE come in the report; what's next. |

## What the numbers mean (say it if asked)

* **Thresholds** are set so each layer fires on about 1% of clean images, fitted on
  photos different from the ones in the capture. On new photos the real rate drifts
  (research question 4); rule 2b keeps that drift from becoming false alarms.
* **Accuracy** (docs/accuracy.md): on 1,320 held-out images, clean images flagged High
  fell from 10% to 0.8%, and detection at a 1% false-alarm rate rose from 31% to 54%.
* **Layer 3 (ML)** scores ~0.89 ROC-AUC on its own training photos but rarely fires
  on unseen photos. That is the cover-source mismatch the project studies, not a bug.
* **This is a demonstration**, on scikit-image sample photos. The measured results
  are from the evaluation on BOSSbase/RAISE.

## If something goes wrong

* `netsteg: command not found`: `python -m netsteg.cli demo`.
* Missing scikit-image: `pip install scikit-image`, or `netsteg demo --covers <folder of photos>`.
* Anything else: the folder from the night before already holds the report; open it.

## Solo presenting tips

* Keep two windows: the terminal (left) and the browser on `netsteg scan` (right). Pre-open
  `report.html`, the Evaluation page and one file's Verdict tab in browser tabs.
* Say the headline numbers once, early: **1% false alarms on BOSSbase, structural hiding 100%,
  LSB replacement 99% from 0.2 bpp, LSB matching is the blind spot.**
* If something fails live, switch to the pre-opened tab and keep talking; never debug on stage.
* Likely questions and the one-line answers:
  - *How accurate is it?* 1.0% of clean BOSSbase images flagged (0.3% High); 33% of pixel stego
    caught at 1% false alarms, 99–100% for LSB replacement at 0.2 bpp or more.
  - *What can it not detect?* LSB matching (±1): 1–6%. It leaves no pairs fingerprint.
  - *Does it work on other cameras?* Ranking holds (AUC 0.82 on RAISE), false alarms rise from
    1% to 4%; refitting thresholds fixes that but costs detection at 0.2 bpp. Measured, not assumed.
  - *Why combine layers if SPA alone is better?* Coverage (structural hiding is invisible to pixel
    tests) and false-alarm control (rule 2b: 3.7% → 1.0%). Better weighting is future work.
  - *Is the evidence trustworthy?* Captures are hashed at intake, every artifact carries its
    SHA-256, and the audit log is hash-chained and verified in the case report.
