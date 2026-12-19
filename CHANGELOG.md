# Changelog

All notable changes to NetSteg-Triage. The Downloads page in `netsteg scan` (`/downloads`)
shows the same list from `src/netsteg/releases.py`; keep the two in step.

## 1.0.4 - 2026-12-19

Reverse-proxy support and final capstone documentation/release polish. No threshold, fusion rule, model, tier or golden score changed; the demo scorecard is unchanged (recovered 16/16, 8/9 flagged, clean 0/7).

- Portal: opt-in reverse-proxy / tunnel mode via `NETSTEG_ALLOWED_HOST` (accepts configured host names in `Host` and same-host `Origin`, trusts right-most `X-Forwarded-For` / `X-Forwarded-Proto` from loopback peers only, applies per-address throttling to forwarded remote clients, and marks session/MFA cookies `Secure` under forwarded HTTPS) (#57)
- Final submission polish: committed RQ1 carving summary (`results/carving/`), added reproducible 4-panel RQ1–RQ4 evaluation figure (`tools/make_figures.py` → `docs/assets/evaluation-summary.png`), added architecture, adversarial threat model & RQ1–RQ5 traceability matrix (`docs/architecture.md`), finalised `docs/project/Charter.md` (including AI-assistance disclosure and Decision Log), refreshed drifted VS Code CodeTour line anchors (`.tours/netsteg-walkthrough.tour`), added formal APA 7th references and LSBM-specialist highlight in `docs/accuracy.md` and `README.md`, reconciled `report.csv` and TCP overlap documentation across `docs/user_guide.md`, `docs/interfaces.md` and `SECURITY.md`, rejected `bool` values for numeric `rank`/`suspicion` fields in `TriageReporter.validate_record`, and normalised CRLF line endings to LF

## 1.0.3 - 2026-11-21

Display encoding only. No threshold, fusion rule, model, tier or golden score changed; the demo scorecard is
unchanged (recovered 16/16, 8/9 flagged, clean 0/7).

- Portal text showed "Â·" and "Â±" instead of "·" and "±" (scan subtitle, case report header, history
  summaries, Limits tab): five string literals in `scan_server.py` were stored double-encoded. A test now fails
  on any double-encoded text in the source
- Text files the portal serves from the case (`report.csv`) are sent with `charset=utf-8`, so a browser no
  longer guesses a legacy encoding for non-ASCII file names

## 1.0.2 - 2026-11-21

Small additions. No threshold, fusion rule, model, tier or golden score changed; the demo scorecard is
unchanged (recovered 16/16, 8/9 flagged, clean 0/7).

- TCP overlaps: when overlapping segments disagree inside a carved image, the "last copy wins"
  version of those bytes is carved too. If it is a valid image (decodes, every CRC good) and differs,
  it becomes a second artifact with `overlap_policy` "last" and `alternate_of` the first copy
  ("alternate reassembly of <id>" in the run notes, report and portal), so a clean decoy sent first
  cannot hide a stego image retransmitted over it. If it is not a valid image, no artifact is made and
  the first copy's overlap caution adds "the other version of these bytes is not a valid image"
- Test: two files that differ by one byte (appended after IEND) are analysed separately and the second
  is flagged; de-duplication is by exact SHA-256 only
- `netsteg filters <file>`: opt-in check that compares each PNG row's filter byte with the one
  Pillow's encoder would choose. Not run by the pipeline or the portal and not scored: it gave 1.6%
  false notes on macOS system PNGs, is not measured on brute-force-optimised web images
  (oxipng/pngcrush/TinyPNG) and misses bits in 15% of rows or fewer (docs/accuracy.md)
- docs/accuracy.md, "What NetSteg cannot see": what is and is not scored for alpha-channel and
  filter-byte embedding, with the filter-byte measurements

## 1.0.1 - 2026-11-20

Speed proof and two small additions. No threshold, fusion rule, model or tier changed; the demo
scorecard is unchanged (recovered 16/16, 8/9 flagged, clean 0/7).

- `netsteg bench`: median and p95 milliseconds per image for each stage (structural, alpha,
  decode, chi-square, RS, SPA, ML features, ML predict, tiles) and whole-run throughput (MB/s,
  images/s) on the demo capture, a folder (`demo-sweep`), a capture of 20 images sent 50 times
  each and optionally a folder of large images; written to `results/bench-<version>.json`.
  `bench-1.0.0.json` is the baseline on 1.0.0, `bench-1.0.1.json` this release (docs/accuracy.md, "Speed")
- SHA-256 de-duplication: within one run each distinct image is analysed once and identical copies
  reuse its detections. Every copy keeps its own artifact record and provenance, marked
  `identical_to` the first copy (report details, last `report.csv` column, run notes; in the portal,
  the copies are listed on the first copy's file page). The 1,000-image repeated capture went from
  23.65 s to 1.04 s (bench, same laptop)
- Alpha-channel note: when an RGBA/LA image's alpha varies and the lowest bits of its alpha values
  look random in any horizontal band, the file page and report say so. Note only: scores, tiers and
  ranks are unchanged. Measured before turning it on: 0 of 4,923 clean images in the project's sets
  and 2 of 2,978 macOS system PNGs with a varying alpha flagged; data in the alpha LSBs of 500 icons
  found 500/500 when it fills the image, 193/500 at 10%

## 1.0.0 - 2026-11-20

Capstone submission. Released under the MIT License (`LICENSE`).

- Final evaluation on BOSSbase and RAISE for RQ1–RQ5, with confidence intervals
- Single-layer vs fused comparison at 1% false alarms (RQ3)
- Review-effort simulation at 1:100 and 1:1,000 prevalence (RQ5)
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

### Hardening

Hardening from the hostile-input review: the portal (#47), untrusted evidence text (#48), evidence integrity (#49), structural evasion (#50) and the last fixes and clean-up (#51). SECURITY.md has the table of findings. No detection threshold, fusion rule or model changed.

- Portal hardening (a malicious website open in the same browser): static files are served only from the session's `artifacts/` folder plus its own `report.csv` and `triage.jsonl`, and any `..`, percent-encoding or backslash in the path is a 404 (`GET /../other_case/report.csv` used to return another case); requests whose Host is not `127.0.0.1`, `localhost` or `[::1]` on the portal's port get 421 (DNS rebinding); every POST body must have a plain-digit Content-Length (400), within 64 KB or 200 MB for uploads (413), and arrive within 30 s (408), so `Content-Length: abc` no longer crashes a request and `-1` no longer reads without limit; with accounts, clearing the case and sweeping folders are for admins only (403, logged as "denied", controls hidden for analysts) and `netsteg users role NAME admin|analyst` changes a role; self sign-up is off once accounts exist (`netsteg scan --allow-signup` turns it on; the first-run setup page stays); sign-in backs off per user, and per address except loopback, so one analyst's lockout never blocks another (1 s doubling to 5 min, 429 with Retry-After, no sleeping server threads, unknown names treated like real ones) and five wrong codes end the half-finished sign-in; every response carries a Content-Security-Policy (scripts only with a per-response nonce, `connect-src 'self'`, no framing, `base-uri 'none'`, `form-action 'self'`), `Referrer-Policy: no-referrer` and `Cache-Control: no-store`; the Downloads page no longer asks api.github.com for tags (a link opens GitHub in a new tab). Sign-in needs a browser that sends `Sec-Fetch-Site` (Safari 16.4+, Chrome/Edge 76+, Firefox 90+); see SECURITY.md (#47)
- Untrusted text from evidence: `report.csv` and the report's *Export CSV* put an apostrophe before any cell starting with `=`, `+`, `-`, `@`, a tab or a carriage return, so a file named `=HYPERLINK(...)` stays text in a spreadsheet; `report.csv` gains a last column, `filename`. One helper, `netsteg/safe_text.py`, cleans every evidence string shown in the portal, the HTML report, the terminal, the CSV and the assistant: ANSI escapes and control characters removed, bidirectional overrides shown as `[U+202E]` (a "gpj.exe" name shows its real extension), names capped at 255 characters; `triage.jsonl` keeps the raw value. AI mode sends evidence in a delimited, capped data block and shows the model's answer as escaped text; AI output never feeds scoring (#48)
- Keyed audit chain: each `audit.jsonl` link is an HMAC-SHA256 under a per-install key kept outside the case folder (`~/.netsteg/audit.key`, or `$NETSTEG_HOME`, mode 0600, never logged or exported), so someone who can edit the case folder can no longer rewrite an entry and recompute the plain SHA-256 links after it. `netsteg audit verify <case>` reports OK, the first broken entry, or "older unkeyed chain" for cases made before (still readable, clearly labelled); `--anchor <head>` also catches removed entries. The chain head is shown in the portal footer and the case report to be copied off the computer; SECURITY.md says what the key does not stop (#49)
- TCP overlap conflicts are shown, not just counted: when overlapping segments in the stream that carried a file disagree (a known evasion trick: the receiver may keep the other copy), the artifact's provenance and its `triage.jsonl` record carry `stream_conflicts` and `overlap_policy` (`first`), `report.csv` gains a last column `overlap_conflicts`, and the report, the portal's file page and the triage notes show a caution: "parts of this stream arrived twice with different contents; the recovered file may differ from what the receiver got". Scores and tiers do not change (#49)
- Account changes are safe when the portal and `netsteg users` run at once: one lock (in-process, plus `fcntl` across processes; skipped on Windows), the file re-read before each change, a 0600 temp file in the same folder swapped in with `os.replace`. Before, the portal saved its start-up copy over accounts the CLI had added, a removed account could still sign in until a restart, concurrent sign-ins crashed on a shared temp file, a crash could leave `users.tmp` behind, and the file was briefly world-readable (0644). Sign-up and first-run setup re-check the name under the lock (#49)
- Strict C2PA: a `caBX` chunk counts as Content Credentials only when all of it parses as one C2PA manifest store (JUMBF superboxes and description boxes, a manifest with exactly one assertion store, claim and claim signature, well-formed CBOR filling each box, box sizes adding up with no spare byte); anything else, such as a copied C2PA header followed by a ZIP, is flagged as a private chunk again, with the reason. Thumbnails in the manifest (`c2pa.thumbnail.*`) are checked as images: bytes after their end marker are a structural finding ("thumbnail_trailing_data") and are carved in the Payload tab. With the optional `c2pa-python` package (`pip install -e ".[c2pa]"`) the file page says "signature valid", "invalid" (with the reason codes) or "not checked" (#50)
- Data hidden in IDAT: the image data must decompress to exactly what the header needs (height x (row bytes + 1) for the bit depth and colour type, summed over the seven Adam7 passes when interlaced) and end with the zlib stream. Bytes after the stream (in the last IDAT or an extra one) or extra decompressed rows are the structural finding "data after the end of the compressed image" (`idat_trailing_data`), explained in the Verdict and carved in the Payload tab; a stream that is damaged or ends early is `malformed`. Inflation runs in 1 MB steps and stops one byte past the expected size, so a zlib bomb in IDAT costs at most the image's own size. Not run on a pixel bomb (already a finding). No file changed result on screenshot-set (43), demo-sweep (10), the demo capture (16 + 17) or 2,000 clean BOSSbase, RAISE and phone covers (#50)
- Text chunks in total: the stored size of every tEXt, zTXt and iTXt chunk is added up (the basis of the 2,048-byte per-chunk rule), and over 8,192 bytes is the structural finding `large_text_total`, so a payload split into many small chunks is caught. Stored, not decompressed, because ImageMagick keeps EXIF as a hex "Raw profile type exif" zTXt chunk that doubles when inflated. Compressed text is inflated at most 8 MB per file: beyond that it is reported as a decompression bomb, and the Payload tab stops there too (it used to inflate zTXt/iTXt without limit, and never inflated compressed iTXt because of a parsing slip). The largest clean total on 2,086 measured files was 472 bytes; no file changed result (#50)
- Decompression bombs, continued: a gzip or deflate body past its cap is no longer kept compressed; each layer is inflated to the cap (unchanged: 100 times the body, 1 MB minimum, 64 MB maximum) and the decoded part is kept, marked corrupt with "decompression stopped at N MB", so an image placed before the bomb is recovered. Stacked codings (`gzip, gzip`, at most four) and a gzip transfer coding (`Transfer-Encoding: gzip, chunked`) are reversed, last applied first (#51)
- Folder sweeps open only regular files: a FIFO named `x.png` no longer hangs the sweep (checked with `lstat`, opened with `O_NONBLOCK`, checked again on the open file); a symlink is followed only when its target is inside the chosen folder, so a link cannot pull `/etc/passwd` or a picture from elsewhere into the case. Skipped items are listed with the reason in the sweep summary (#51)
- Evidence text: zero-width and invisible format characters (U+200B–200D, U+2060, U+FEFF, U+00AD) show as markers like the bidi controls, so `pay[U+200B]pal.png` cannot pass for `paypal.png`; CSV cells get the apostrophe when the formula character comes after leading spaces (`  =1+1`) (#51)
- Audit log: the last entry is found even when one entry is larger than 64 KB (the tail is read backwards until a full line parses), so a long entry no longer breaks the chain (#51)
- Lint: ruff (bug-finding rules only) and bandit run as a separate, report-only CI job (`make lint`). Fixed what they found: the dataset leakage check was an `assert` that `python -O` removed; the AI URL must be http(s); MD5/SHA-1 file identifiers marked `usedforsecurity=False`; dead code (#51)
- `requirements.txt` is `-e .` (pyproject.toml is the one dependency list; segno was missing), with a test for drift; empty stub packages removed; tests renamed after what they test; `docs/planning` is now `docs/project`; SECURITY.md lists every review finding with the PR that fixed it (#51)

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
