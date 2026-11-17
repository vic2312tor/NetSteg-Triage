# Demo run-of-show (Wed 18 Nov 2026)

About 10 minutes, presented by Victor. One laptop. No network needed (AI mode optional).
The demo is the final product: everything below happens in one scan portal, started by one command.

## The night before

```bash
git pull && pip install -e ".[demo]"
netsteg demo --fresh --portal        # ~45 s to build, then the portal opens at http://127.0.0.1:8765
```

Check the terminal says `recovered 16/16`, `8/9 flagged` and `clean images flagged: 0/7`, and the
portal says `17 files loaded`. Sign in (your account is copied from `scan_session`; if the page shows
**Set up sign-in**, create your account there). Leave it running, or stop with Ctrl+C and on the day run:

```bash
netsteg demo --portal                # reuses everything, opens in ~3 s
```

Also prepare:

* `~/Desktop/demo-sweep`: about 20 of your own screenshots plus `zip_after_iend.png`.
* `demo_run/capture/demo_traffic.pcap` open in Wireshark (optional, for the opening).
* Your phone's authenticator app, if two-factor sign-in is on.

## Live (one path through the product)

| Time | Show | Say |
|---|---|---|
| 0:00 | Wireshark on `demo_traffic.pcap` (or skip) | "After an incident you have a capture like this: web, mail, FTP, a Windows file share. 16 images. 9 hide data. Which ones?" |
| 0:45 | **Sign in** (password, then the 6-digit code from your phone) | "Every action is recorded under my name: chain of custody starts at sign-in." |
| 1:15 | **Scan page** → recent scans; then **Results** (logo menu → All results) | "One command carved every image out of the traffic and ranked them. 17 files: the 16 from the capture plus one I'll come back to." |
| 2:00 | Click **#1 scan_0007.png** → **Verdict** tab | Read the headline. "RS and SPA both estimate about 40% of the lowest bits replaced, about 9.5 KB. It left the network over FTP, so ATT&CK T1048.003, exfiltration." |
| 3:00 | **Visual** tab: bit 0, then bit 7 | "Bit 0 of a normal photo still shows the picture. Here it is pure noise. That is the hidden data, visible." |
| 3:30 | Back to Results → **quarterly_chart.png** → **Payload** tab | "No pixel tricks here: a ZIP glued after the end of the image. The tool opens it: `secret_plan.txt`. Downloads are logged." |
| 4:15 | **Network** (logo menu) | "Who sent what to whom. Red dashes are flagged images leaving our network: two of them." Click the FTP flow. |
| 5:00 | Back to Results: **thumb_1187.png** (Medium), **floorplan_b2.png** (Low, missed) | "Honest limits: ±1 embedding at 0.1 bpp is only Medium, two-bit at 0.2 bpp is missed. That matches what we measured." |
| 5:30 | On a clean file → **Limits** tab → **Run the test** | "How little can it catch in *this* image? LSB replacement from about 0.2 bpp; LSB matching never. Measured live on the evidence itself." |
| 6:15 | **Evaluation** (logo menu) | "Measured on 1,000 BOSSbase images: 1% false alarms, structural hiding 100%, LSB replacement 99% from 0.2 bpp. On new cameras (RAISE) ranking holds but false alarms rise to 4%; recalibrating is a trade-off. Carving: 100% of 320 images byte-exact, 90% with 0.1% packet loss." |
| 7:15 | **Ask NetSteg** (⌘J): *Did anything leave the network?*, then *How accurate is this?* | "An assistant that answers from the evidence on this machine, with links. Nothing leaves the laptop unless I switch AI mode on." |
| 8:00 | Escalate scan_0007 (press **E**, add a note) → **Case report** (logo menu) → **Print or save as PDF** | "The decision goes into a hash-chained audit log; the case report verifies the chain and is ready for the file." |
| 8:45 | **Scan** → FOLDER tab → `~/Desktop/demo-sweep`, Deep, Start | "Point it at a folder, or a whole computer. NetSteg skips its own test data." |
| 9:30 | Close | "Leads, not verdicts: the tool decides where an investigator spends time first, and says how far to trust each lead." |

## If something goes wrong

* `netsteg: command not found`: `python -m netsteg.cli demo --portal`.
* Port busy: an old server is running. Ctrl+C it, or add `--port 8766`.
* The portal shows everything as High: it was started without the model. Use `netsteg demo --portal`, not plain `netsteg scan`.
* Anything else: `demo_run/triage/report.html` is a self-contained report of the same capture; open it.

## Likely questions (one-line answers)

* *How accurate is it?* 1.0% of clean BOSSbase images flagged (0.3% High); 99–100% of LSB replacement at 0.2 bpp or more; structural hiding 100%.
* *What can it not detect?* LSB matching (±1): 1–6%. It leaves no pairs fingerprint.
* *Does it work on other cameras?* Ranking holds (AUC 0.82 on RAISE); false alarms rise from 1% to 4%. Refitting thresholds fixes that but costs detection at 0.2 bpp.
* *Why combine layers if SPA alone is better?* Coverage (structural hiding is invisible to pixel tests) and false-alarm control (rule 2b: 3.7% → 1.0%).
* *Can you trust the evidence?* Captures are hashed at intake, every artifact carries its SHA-256, and the audit log is hash-chained and verified in the case report.
* *What about lost packets?* 100% byte-exact on clean traffic, 90% at 0.1% loss; one missing packet breaks a whole file, so recovery falls fast after that.
