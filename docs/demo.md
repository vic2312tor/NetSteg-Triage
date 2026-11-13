# Demo run-of-show (Wed 18 Nov 2026)

About 8–9 minutes. One laptop, no network, no lab.

## Before the session (the night before)

```bash
git pull && pip install -e ".[demo]"
netsteg demo --fresh          # ~45 s: trains, fits thresholds, builds the capture
```

Check the last lines read `recovered 16/16` and `8/9 flagged`. Open
`demo_run/triage/report.html` in a browser tab and leave it open. Optionally open
`demo_run/capture/demo_traffic.pcap` in Wireshark in a second window.

## Live

| Time | Who | What to show | What to say |
|---|---|---|---|
| 0:00 | Victor | Wireshark on `demo_traffic.pcap` | "An office network: web downloads and an upload, mail with attachments, FTP, a Windows file share. 16 images, 9 of them hide data. Which ones?" |
| 1:00 | Victor | `netsteg demo` (cached, ~3 s) | "One command carves every image out of the traffic, runs three layers of detection and ranks them." |
| 2:00 | Owen | The scorecard in the terminal | Walk the table top to bottom: the truth column is ground truth the tool never saw. |
| 3:30 | Bridget | `report.html`: click **High Suspicion**, then row #1; press ↓ to step through, **E** to escalate | The analyst view: click any image to see it, every layer's score against where it fires, source → destination and the SHA-256 for chain of custody. Escalate or dismiss, then **Export decisions (CSV)**. |
| 5:00 | Audrey | Rows 3–5 (structural) | "Data after the image end, a private chunk, a big text chunk: decisive on their own, caught every time, including inside an HTTP upload." |
| 6:00 | Natasha / Shiella | **Show answer key**, click rows #6 and #10 | Row 6: a clean image flagged by chi-square. Row 10: two-bit LSB at 0.2 bpp missed. LSB matching at 0.1 bpp only medium. "This is why thresholds are set from data, and why our evaluation reports rates with confidence intervals." |
| 6:45 | Victor | `netsteg scan` in a second terminal; drop a stego PNG with **Quick** (LOW, pixels not tested), then again with **Deep** (HIGH) | "Quick checks the file structure in milliseconds; Deep runs every layer. Same file, different depth." |
| 7:30 | Victor | Close | Results on BOSSbase/RAISE come in the report; what's next. |

## What the numbers mean (say it if asked)

* **Thresholds** are set so each layer fires on about 1% of clean images, fitted on
  photos different from the ones in the capture. One false alarm in 7 clean images
  is that cross-photo drift showing (research question 4).
* **Layer 3 (ML)** scores ~0.89 ROC-AUC on its own training photos but rarely fires
  on unseen photos. That is the cover-source mismatch the project studies, not a bug.
* **This is a demonstration**, on scikit-image sample photos. The measured results
  are from the evaluation on BOSSbase/RAISE.

## If something goes wrong

* `netsteg: command not found`: `python -m netsteg.cli demo`.
* Missing scikit-image: `pip install scikit-image`, or `netsteg demo --covers <folder of photos>`.
* Anything else: the folder from the night before already holds the report; open it.
