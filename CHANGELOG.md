# Changelog

All notable changes to NetSteg-Triage. The Downloads page in `netsteg scan` (`/downloads`)
shows the same list from `src/netsteg/releases.py`; keep the two in step.

## 1.0.0: Capstone submission, 2026-11-30 (planned)

- Final evaluation on BOSSbase and RAISE for RQ1–RQ5, with confidence intervals
- Single-layer vs fused comparison at 1% false alarms (RQ3)
- Review-effort simulation at 1:100 and 1:1,000 prevalence (RQ5)
- Final report, slides and a reproducible results bundle
- Scan JPEG, BMP, GIF, TIFF and WebP: every layer on lossless pixels (pixel-exact PNG working copy, original kept as evidence), structural check only on lossy and palette formats, with the reason shown; appended data found after each format's end marker and carved in the Payload tab; folder sweeps include these formats
- Verdict caution when a single pixel estimator fires on a dithered screen capture (score unchanged)
- Test harness: parallel runs (`make test`, `make test-fast`), `slow` marker, shared fixtures in `tests/conftest.py`, 44 new tests for Layer 1 edge cases and every `netsteg` subcommand; CI on Python 3.11–3.13 and macOS with the demo extra installed (nothing skipped) and an 85% coverage gate
- Experiment workers start with forkserver/spawn instead of fork, which could deadlock in a threaded process
- Measured results: only `netsteg experiment` summaries in `results/*/summary.json` are read (by `type`, or by shape for older runs); any other summary (carving-eval, one-off experiments) is skipped with a logged warning instead of crashing the assistant and the Evaluation page. Tests no longer read the real `results/` folder
- Structural layer recognises C2PA Content Credentials (`caBX` JUMBF manifests) instead of flagging them; a `caBX` chunk that is not a C2PA manifest is still flagged
- Hostile framing: a negative Content-Length or chunk size no longer hangs HTTP extraction, and a malformed length or FTP number (REST, PORT, EPRT, 227/229) no longer crashes it. Lengths must be plain digits up to 64 MB; conflicting or duplicate Content-Length, and Content-Length beside chunked coding, are reported. Each case is a per-stream finding ("malformed HTTP framing (possible evasion)", "malformed FTP command (possible evasion)") in `summary.json` and the triage notes. Adversarial tests in `tests/adversarial/` run each hostile capture in a child process that must finish within 10 s and peak under 512 MB resident memory
- Hostile pcap records: a record header claiming more than the snaplen (or 256 KB when snaplen is 0 or larger) no longer makes reassembly or intake try to read up to 4 GB; reading stops there with the capture finding "malformed pcap record (possible evasion)" (`summary.json` `capture_notes` and the triage notes), and a capture cut off inside a record header no longer crashes reassembly
- Decompression bombs: a gzip or deflate HTTP body may expand to at most 100 times its size (1 MB minimum, 64 MB maximum), counted in 64 KB steps without holding the output; a bigger expansion is kept as received, marked corrupt, and reported as "decompression bomb (possible evasion)". A 1 MB capture that expanded to 1 GiB (2.2 GB peak memory) now peaks at 49 MB
- Hostile pcapng: every block length is checked before reading (a multiple of 4 from 12 bytes to 16 MB, matching trailing length; packets within their interface's snaplen or 256 KB), so a block can no longer make the reader ask for 4 GB or the rest of the file. A bad block ends reading with "malformed pcapng block (possible evasion)"; a pcapng cut off mid-block, an empty file and a file that is not a capture are notes instead of crashes
- Hostile SMB2: READ/WRITE slices are assembled by interval, so a slice claiming offset 2^31 no longer costs 4 GB of memory, nor one at 2^62 a crash. A READ DataLength or WRITE DataOffset outside its message, a chained NextCommand outside its frame, or an offset past 2^63 - 1 is reported as "malformed SMB2 message (possible evasion)" and that slice is not used; messages cut by the end of the capture still give what they carry
- Large PNGs and pixel bombs: an image over a million pixels is analysed by the pixel layers in up to 16 tiles of 512x512 (never resized): the 8 with the most texture, chosen from positions every 128 px, plus 8 random ones seeded by a hash of the decoded pixels (same picture, same tiles, whatever the encoding). Each layer fires when its median tile is high (data across the image) or its strongest tile stands well above the median (data in one region); the thresholds were fitted on 150 clean RAISE photos and `netsteg thresholds` refits them (`tiled_layers`). On the other 150 honest RAISE photos 4.0% were flagged (95% CI 1.5-8.5%; the strongest tile alone flagged 87%); detection on camera photos is weak (8.7% of one-region 0.4 bpp payloads, 6.7% of 0.2 bpp whole-image payloads) and the Verdict says so and names the tiles. A PNG over 100 times its file size above a million pixels, or over Pillow's 89.5-million-pixel limit, is a structural finding, "PNG pixel bomb (possible evasion)", ranked at least Medium (fusion rule 1b). A 102 KB black 6000x6000 PNG went from 2.7 GB and 26 s to under 300 MB and 4 s, and an LSB payload in one region of a flat 4000x4000 canvas fires RS/SPA on its tile. Images up to a million pixels (every benchmark and demo image) score exactly as before, pinned by a new golden test (`tests/golden/scores.json`, produced by the previous code)
- Portal hardening (a malicious website open in the same browser): static files are served only from the session's `artifacts/` folder plus its own `report.csv` and `triage.jsonl`, and any `..`, percent-encoding or backslash in the path is a 404 (`GET /../other_case/report.csv` used to return another case); requests whose Host is not `127.0.0.1`, `localhost` or `[::1]` on the portal's port get 421 (DNS rebinding); every POST body must have a plain-digit Content-Length (400), within 64 KB or 200 MB for uploads (413), and arrive within 30 s (408), so `Content-Length: abc` no longer crashes a request and `-1` no longer reads without limit; with accounts, clearing the case and sweeping folders are for admins only (403, logged as "denied", controls hidden for analysts) and `netsteg users role NAME admin|analyst` changes a role; self sign-up is off once accounts exist (`netsteg scan --allow-signup` turns it on; the first-run setup page stays); sign-in backs off per user, and per address except loopback, so one analyst's lockout never blocks another (1 s doubling to 5 min, 429 with Retry-After, no sleeping server threads, unknown names treated like real ones) and five wrong codes end the half-finished sign-in; every response carries a Content-Security-Policy (scripts only with a per-response nonce, `connect-src 'self'`, no framing, `base-uri 'none'`, `form-action 'self'`), `Referrer-Policy: no-referrer` and `Cache-Control: no-store`; the Downloads page no longer asks api.github.com for tags (a link opens GitHub in a new tab). Sign-in needs a browser that sends `Sec-Fetch-Site` (Safari 16.4+, Chrome/Edge 76+, Firefox 90+); see SECURITY.md
- Untrusted text from evidence: `report.csv` and the report's *Export CSV* put an apostrophe before any cell starting with `=`, `+`, `-`, `@`, a tab or a carriage return, so a file named `=HYPERLINK(...)` stays text in a spreadsheet; `report.csv` gains a last column, `filename`. One helper, `netsteg/safe_text.py`, cleans every evidence string shown in the portal, the HTML report, the terminal, the CSV and the assistant: ANSI escapes and control characters removed, bidirectional overrides shown as `[U+202E]` (a "gpj.exe" name shows its real extension), names capped at 255 characters; `triage.jsonl` keeps the raw value. AI mode sends evidence in a delimited, capped data block and shows the model's answer as escaped text; AI output never feeds scoring
- Keyed audit chain: each `audit.jsonl` link is an HMAC-SHA256 under a per-install key kept outside the case folder (`~/.netsteg/audit.key`, or `$NETSTEG_HOME`, mode 0600, never logged or exported), so someone who can edit the case folder can no longer rewrite an entry and recompute the plain SHA-256 links after it. `netsteg audit verify <case>` reports OK, the first broken entry, or "older unkeyed chain" for cases made before (still readable, clearly labelled); `--anchor <head>` also catches removed entries. The chain head is shown in the portal footer and the case report to be copied off the computer; SECURITY.md says what the key does not stop
- TCP overlap conflicts are shown, not just counted: when overlapping segments in the stream that carried a file disagree (a known evasion trick: the receiver may keep the other copy), the artifact's provenance and its `triage.jsonl` record carry `stream_conflicts` and `overlap_policy` (`first`), `report.csv` gains a last column `overlap_conflicts`, and the report, the portal's file page and the triage notes show a caution: "parts of this stream arrived twice with different contents; the recovered file may differ from what the receiver got". Scores and tiers do not change
- Account changes are safe when the portal and `netsteg users` run at once: one lock (in-process, plus `fcntl` across processes; skipped on Windows), the file re-read before each change, a 0600 temp file in the same folder swapped in with `os.replace`. Before, the portal saved its start-up copy over accounts the CLI had added, a removed account could still sign in until a restart, concurrent sign-ins crashed on a shared temp file, a crash could leave `users.tmp` behind, and the file was briefly world-readable (0644). Sign-up and first-run setup re-check the name under the lock

## 0.10.0: Investigation suite, 2026-11-15

- Verdict tab: one explained decision from all layers, with MITRE ATT&CK mapping
- Visual and Payload tabs: file anatomy, bit planes, carved hidden files with hex view and download
- Network view, per-file detection limits, Evaluation page, printable case report
- Accuracy: rule 2b cut clean images flagged High from 10% to 0.8%
- Tamper-evident (hash-chained) audit log
- App and account menus, Manage account, two-factor sign-in (TOTP) with recovery codes
- NetSteg Assistant: offline by default, optional open-weight AI model
- VS Code code tour and debug configurations; this Downloads page
- netsteg experiment and carving-eval: measured results for RQ1-RQ5 on BOSSbase and RAISE

Tag: `v0.10.0`

## 0.9-demo: Demo build, 2026-11-14

- netsteg demo: one command builds a capture, trains, fits thresholds and scores
- netsteg scan: local web portal to scan PNGs, captures or a whole folder (Quick, Standard, Deep)
- Interactive triage report with per-layer evidence and decisions
- Analyst sign-in, sign-up, audit log, themes and support page
- Per-layer thresholds at 1% false alarms, colour ML features, HTTP upload carving

Tag: `v0.9-demo`

## 0.1.0: Core pipeline, 2026-11-11 (milestone on main)

- TCP reassembly and PNG carving from HTTP, SMTP, FTP and SMB2
- Layer 1 structural, Layer 2 chi-square/RS/SPA, Layer 3 ML; noisy-OR fusion
- Evaluation harness (ROC, detection at 1% FPR, bootstrap CIs, McNemar), score calibration
