# Accuracy work: held-out benchmark and rule 2b

![NetSteg-Triage empirical evaluation summary (RQ1–RQ4)](assets/evaluation-summary.png)

*Regenerate directly from committed `results/*/summary.json` via `python tools/make_figures.py`. For the system threat model and full RQ1–RQ5 / H1–H5 traceability matrix, see [architecture.md](architecture.md).*

## Carving under impairment (RQ1, 15 Nov 2026)

`netsteg carving-eval --name carving`: 20 demo captures (320 PNGs: 140 HTTP downloads, 20 HTTP uploads,
60 SMTP attachments, 40 FTP transfers, 60 SMB2 reads), each rewritten with capture loss (TCP data
segments dropped, as when a sensor drops packets) or reordering, then extracted twice. Recovered = a
carved file with exactly the sent file's SHA-256.

| Condition | Protocol-aware (+ carver fallback) | Signature carving only |
|---|---|---|
| No impairment | **100%** | 56.2% |
| Capture loss 0.1% | **90.0%** | 51.9% |
| Capture loss 0.5% | **58.4%** | 37.8% |
| Capture loss 1% | **36.2%** | 25.0% |
| Capture loss 2% | **17.8%** | 11.9% |
| Capture loss 5% | 0.9% | 0.9% |
| Reordering 5% / 20% | **100% / 100%** | 56.2% / 56.2% |

- **H1 supported.** 100% byte-exact on unimpaired traffic (target 95%), and protocol-aware extraction
  beats signature carving at every loss level below 5%. Carving alone cannot decode base64 mail,
  chunked or gzip HTTP, or SMB2 framing, so it tops out at 56%.
- **Reordering costs nothing**: reassembly sorts segments by sequence number.
- **Byte-exact recovery falls fast with loss**, because one missing segment breaks the whole file:
  at 1% loss a 100 KB image (about 70 segments) survives intact about half the time. By protocol at
  1% loss: FTP 42.5%, HTTP 45.0%, SMB2 33.3%, SMTP 13.3% (base64 makes mail larger). Partial files are
  still carved and marked truncated, but are not counted here.

## BOSSbase 1.01 (15 Nov 2026)

`netsteg experiment --covers BOSSbase_1.01 --name bossbase` on a MacBook (1.7 min). 1,000 covers in
sorted order, 512 px grayscale, split by cover: 500 train Layer 3, 200 set the 1% thresholds,
300 test. 3,300 test images (each test cover clean, 9 pixel-stego versions, 1 structural).
95% intervals are bootstrap over test covers (500 resamples).

| | plain noisy-OR | rule 2b | 95% CI (rule 2b) |
|---|---|---|---|
| Clean images flagged High | 0.7% | **0.3%** | 0.0–1.0% |
| Clean images flagged at all | 3.7% | **1.0%** | 0.0–2.3% |
| Detected at 1% false alarms (pixel) | 31.7% | **33.1%** | 29.1–35.3% |
| AUC (pixel) | 0.814 | **0.816** | 0.801–0.832 |

| Layer alone (RQ3) | AUC | detected at 1% false alarms |
|---|---|---|
| Chi-square | 0.539 | 1.2% |
| RS | 0.830 | 35.9% |
| SPA | **0.833** | **41.6%** |
| ML (Layer 3) | 0.733 | 9.0% |
| Fused, rule 2b | 0.816 | 33.1% |

| Technique (flagged, rule 2b) | 0.1 bpp | 0.2 bpp | 0.4 bpp |
|---|---|---|---|
| LSB replacement | 4% | 99% | 100% |
| Two-bit LSB | 2% | 4% | 79% |
| LSB matching (±1) | 1% | 2% | 6% |
| Structural (3 kinds) | 100% | | |

Review effort (RQ5): with 1 hidden image in 100 (and in 1,000), the top 10% of the ranked list holds
**74%** of hidden images at ≥ 0.2 bpp or structural (95% CI 50–100%; target ≥ 80%).

What it shows:

- **False alarms hold on real photos.** 1.0% of clean BOSSbase images are flagged at all and 0.3%
  High, inside the 1% design target. Rule 2b cut clean flags from 3.7% to 1.0% here too.
- **Fusion does not beat the best single layer on pixel hiding (H3 not supported as stated).** SPA
  alone detects 41.6% at 1% false alarms against 33.1% fused. Chi-square (AUC 0.54) and Layer 3
  (AUC 0.73, the same on its own training covers) add noise on grayscale BOSSbase. Fusion's value is
  coverage (structural hiding at 100%, which no pixel layer sees) and controlled false alarms.
  Re-weighting toward SPA/RS must be fitted on the calibration split, not on these test results.
- **Sharp threshold for LSB replacement**: 4% at 0.1 bpp, 99% at 0.2 bpp. The RS/SPA fire points
  (about 0.60) sit just above the 0.1 bpp estimate on smooth BOSSbase images.
- **LSB matching remains the blind spot** (1–6%), as on the demo photos.
- **RQ5 is close but below target** (74% vs 80%), with a wide interval because each simulated list
  holds only 10 hidden images. Undetectable LSB matching at 0.2/0.4 bpp is in the eligible pool.

## Cover-source mismatch: BOSSbase → RAISE (RQ4, 15 Nov 2026)

Layer 3 and the BOSSbase thresholds are exactly those of the BOSSbase run above (same 500 training and
200 calibration covers; every summary records a hash of the training list). Test covers are RAISE-1k
TIFFs (Nikon cameras, centre crop 512 px, grayscale).

### 1. Drop on an unseen source (`--test-covers RAISE`, 300 RAISE covers, 3,300 images)

| (rule 2b) | BOSSbase test | RAISE test |
|---|---|---|
| Clean images flagged at all | 1.0% (0–2.3%) | **4.0%** (2.0–6.3%) |
| Clean images flagged High | 0.3% (0–1.0%) | **2.7%** (1.0–4.3%) |
| AUC (pixel) | 0.816 (0.80–0.83) | **0.817** (0.80–0.84) |
| RS / SPA fire on clean covers | 1.0% / 0.3% | 4.0% / 2.7% |
| LSB replacement flagged 0.1 / 0.2 / 0.4 bpp | 4 / 99 / 100% | 9 / 99 / 100% |
| Top 10% holds (RQ5, 1:100) | 74% | 67% |

**Ranking transfers, calibration does not.** AUC is unchanged, but four times as many clean photos are
flagged (the interval excludes the 1% design target). Rule 2b still matters: without it 9.0% would be flagged.

### 2. Does recalibration fix it? (`--calib-covers RAISE`: 150 RAISE covers set the thresholds, the other 150 are tested with both sets of thresholds)

| Same 150 RAISE test covers (rule 2b) | BOSSbase thresholds | RAISE thresholds |
|---|---|---|
| Clean images flagged at all | 6.0% (2.7–10%) | **0.7%** (0–2.0%) |
| Clean images flagged High | 3.3% | **0.7%** |
| LSB replacement flagged 0.1 / 0.2 / 0.4 bpp | 9 / 100 / 100% | 1 / **4** / 100% |
| Two-bit LSB flagged at 0.4 bpp | 75% | **3%** |
| AUC (pixel) | 0.808 | 0.761 |
| Top 10% holds (RQ5, 1:100) | 62% | 48% |
| RS / SPA thresholds | 0.604 / 0.606 | 0.907 / 0.801 |

**Recalibration restores the false-alarm target but costs most of the sensitivity.** Clean RAISE photos
already produce high RS and SPA estimates, so the 1% thresholds move up sharply (RS 0.60 → 0.91) and
LSB replacement at 0.2 bpp drops from 100% to 4% flagged. Fused ranking also weakens (AUC 0.81 → 0.76)
because the rescaled layer scores combine differently.

### What RQ4 concludes

- Under cover-source mismatch the detector still ranks well, but its fixed thresholds no longer mean
  "1% false alarms": here they produce 4–6%.
- Refitting thresholds on the new source brings false alarms back to target only by trading away
  detection at 0.2 bpp. This is a genuine operating-point choice, not a free fix: per-source
  calibration where false alarms are costly (e.g. bulk sweeps), source thresholds plus ranked review
  where missing a payload is costlier.
- The underlying limit is that pixel features trained on one source separate clean from stego less
  cleanly on another. Better transfer needs training data from several sources (future work).

## Large images (over 1 MP) (20 Nov 2026)

Every benchmark above uses 512×512 covers: `netsteg experiment` scales each photo so its short side is
512 px and centre-crops it (`size=512`, the setting of every run here, including both RAISE runs, whose
300 originals are 12–16 MP). Images that large are therefore never analysed whole, and **no number in
the sections above changes**: a golden test (`tests/golden/scores.json`, produced by the code before
tiling) checks that images of 1 MP or less score exactly as before.

Larger images, such as phone screenshots or camera originals, are analysed in tiles
(`netsteg.detection.tiles`), because decoding them whole cost about 300 bytes per pixel (a 102 KB black
6000×6000 PNG took 2.7 GB and 26 s):

- **Tiles:** up to 16 tiles of 512×512 per image, never resized. 8 are the most textured (largest
  mean difference between neighbouring pixels), chosen from positions every 128 px with at most half
  their area shared. 8 are random, seeded by a SHA-256 of the decoded pixels, so the same picture gets
  the same tiles whatever its encoding. An image with 16 or fewer grid tiles has every tile analysed.
- **Decision:** each pixel layer fires when its **median tile** is high (data spread across the image)
  or its **strongest tile stands far above the median** (data in one region). Thresholds were fitted at
  0.25% per statistic on 150 clean RAISE originals (every second file); `netsteg thresholds` refits them
  (`tiled_layers`) when its calibration run includes large clean images.

Measured on the other 150 RAISE originals, full resolution, RGB, with the shipped thresholds and
tile seeding (95% Clopper–Pearson intervals):

| 150 held-out RAISE originals (12–16 MP) | RS or SPA fires |
|---|---|
| Clean photos | **4.0%** (6/150; 1.5–8.5%) |
| LSB replacement 0.4 bpp in one random 512×512 region | **8.7%** (13/150; 4.7–14.4%) |
| LSB replacement 0.2 bpp across the whole image | **6.7%** (10/150; 3.2–11.9%) |

- **Taking the strongest tile does not work on camera photos.** Clean full-resolution tiles already give
  high RS and SPA estimates (not explained by clipped pixels), so "strongest of 16" flagged 87% of clean
  photos with the built-in thresholds, and fitting it to 1% put both thresholds at the maximum score
  (0% detection). The median/outlier rule is what keeps false alarms near target.
- **The false-alarm rate is not yet pinned down.** 150 photos cannot resolve a 0.25% quantile; the
  target was about 1% and the measured 4.0% has a wide interval. With file-byte seeding (before the
  seed was changed to the decoded pixels) the same photos gave 3.3%: different random tiles, the same
  rate within the interval. Refit on 400 or more clean large photos before relying on it.
- **Detection on large camera photos is weak**, the same limit as RQ4 (512 crops of RAISE fall to 4% at
  0.2 bpp once recalibrated). A one-region payload is often outside all 16 tiles: an analysed tile
  overlapped it in only 59% of these photos.
- **Flat images are different.** On a mostly uniform image the payload's tile stands far above the
  median: an LSB payload in one off-grid 512×512 region of a black 4000×4000 PNG fires RS/SPA
  (`tests/adversarial/test_png_pixels.py`). Such an image is also a *pixel bomb* (decodes to over 100×
  its file size above 1 MP), a structural finding ranked at least Medium on its own.
- **Cost:** about 16 tile analyses per large image, roughly 4 s and under 300 MB.

## Earlier: held-out demo photos

**Result:** clean images flagged as High fell from **10% to under 1%**, and detection at a
fixed 1% false-alarm rate rose from **31% to 54%**. LSB replacement and structural hiding
lost nothing. The change is one fusion rule: chi-square and the ML model can no longer
raise an alarm on their own (rule 2b in `src/netsteg/scoring/fusion.py`).

Reproduce it (after `netsteg demo`, which trains the model):

```bash
python lab/accuracy/benchmark.py
```

## How it was measured

- **Held-out test photos.** Crops of chelsea, rocket, coffee and astronaut (the demo's
  photos). Neither Layer 3 nor the thresholds were tuned on them.
- **Separate calibration photos.** Each layer's threshold is the score only 1% of
  clean crops of camera, moon, coins and hubble_deep_field exceed.
- **1,320 test images.** There are 120 clean crops. Each one also has 9 pixel-stego
  versions (LSB replacement, LSB matching and two-bit LSB at 0.1, 0.2 and 0.4 bpp) and
  one structural variant.
- **Metrics.**
  - Flagged means Medium or High.
  - AUC is the ranking quality of the fused suspicion.
  - "Detected at 1% false alarms" ignores the tiers: it sets the cut-off where 1% of
    clean images would be flagged.

## Results on the test photos

| | before | after rule 2b |
|---|---|---|
| Clean images flagged | 14.2% | **3.3%** |
| Clean images flagged High | 10.0% | **0.8%** |
| LSB replacement 0.1 / 0.2 / 0.4 bpp | 77 / 100 / 100% | 76 / 100 / 100% |
| Two-bit LSB 0.1 / 0.2 / 0.4 bpp | 32 / 57 / 100% | 27 / 56 / 100% |
| LSB matching 0.1 / 0.2 / 0.4 bpp | 24 / 31 / 33% | 19 / 23 / 25% |
| Structural hiding (3 kinds) | 100% | 100% |
| AUC (pixel hiding) | 0.785 | **0.817** |
| Detected at 1% false alarms | 30.8% | **53.9%** |

The lower LSB-matching rates are not a real loss. Before, 14% of clean images were
flagged too, so most of those hits were noise. Measured as detection above the
false-alarm rate, LSB matching went from about 10 points to about 16.

**Swapped photo sets.** The same comparison was repeated with the photos rotated
between calibration and test. Clean images flagged High fell from 7.5–10% to 0.8% in
every split, and AUC rose in every split. Detection at 1% false alarms rose from
20–29% to 47–50% in two splits and stayed level in the third.

**In the demo capture**, the clean `badge_template.png` (chi-square only) is no longer
flagged. Clean images flagged went from 1/7 to 0/7, while hidden images flagged stayed
at 8/9.

## Why rule 2b works

- **Almost every false alarm came from chi-square.** It fired on 10.8% of clean test
  images, most of them smooth photos such as astronaut. Its prefix test is designed for
  data hidden front to back. With randomly scattered hiding it added almost nothing
  except false alarms.
- **The ML model's scores shift with the photo source** (RQ4). It rates clean photos it
  has never seen at about 0.75. When calibrated on photos close to its training set, it
  fired on a quarter of clean test images.
- **RS and SPA estimate the payload size and transfer well.** They caused essentially no
  false alarms on new photos.

So a chi-square or ML hit now counts only when RS or SPA has also fired. Otherwise the
layer is shown as **Held** in the report, with its score, so the analyst still sees it.

## What NetSteg cannot see (20 Nov 2026)

Plain facts about what is outside NetSteg's reach, with our own measured numbers where we have them.
"Not measured" means we have no number, not that the rate is zero. Nothing here is a promise about
future versions.

| Out of reach | What happens | Our number |
|---|---|---|
| **JPEG coefficient-domain tools** (steghide, F5, OutGuess) | JPEG gets the structural check only (data after the end marker). No layer reads DCT coefficients, so data these tools hide inside the JPEG is not detected. | Not measured |
| **Adaptive embedding** (HUGO, WOW, S-UNIWARD) at low rates | These change pixel values by ±1, in textured regions chosen to be hard to model. The chi-square, RS and SPA layers look for the pairs fingerprint of LSB *replacement*, which ±1 changes do not leave. | Not measured. The nearest measured case, LSB matching (random ±1, not adaptive), is flagged in 1% / 2% / 6% of BOSSbase images at 0.1 / 0.2 / 0.4 bpp |
| **LSB matching** (±1) | Blind spot of the shipped layers (above). A follow-up LSB-matching specialist experiment (full SPAM-686 features with L2 logistic regression, `results/lsbm-specialist/summary.md`) is **not in fusion** and does not affect any tier. | Shipped: 1 / 2 / 6% at 0.1 / 0.2 / 0.4 bpp. Specialist alone, at 1% false alarms on BOSSbase: 9.0 / 31.0 / 62.7% (paired) and 22.3 / 48.0 / 69.3% (multi-rate; AUC 0.979, $P_E$ 0.073); clean RAISE false alarms 2.7% with BOSSbase thresholds |
| **LSB replacement at 0.1 bpp** | Below the RS/SPA fire points on smooth photos. | 4% on BOSSbase, 9% on RAISE (BOSSbase thresholds), 1% on RAISE with RAISE thresholds |
| **Large camera photos** (over 1 MP) | Analysed in 16 tiles of 512×512; a payload in one region is often outside every tile. | 8.7% of one-region 0.4 bpp payloads, 6.7% of whole-image 0.2 bpp payloads, on 150 RAISE originals |
| **Encrypted traffic** (HTTPS/TLS, QUIC, FTPS, encrypted SMB3) | Files inside encrypted sessions cannot be read, so they are never carved or scored. FTP stops reading a session after `AUTH TLS`; encrypted SMB3 messages are skipped. QUIC runs over UDP, and only TCP is reassembled. | Not applicable: no file is recovered |
| **HTTP/2** | Only HTTP/1.x is parsed. HTTP/2 almost always runs inside TLS (above); in cleartext HTTP/2 the frame headers split a body, so the signature carver recovers a PNG only if no frame header falls inside it. | Not measured |
| **Anything our parsers do not extract** | Files are recovered from HTTP/1.x, FTP, SMB2 and SMTP, plus a PNG signature carver over every TCP stream. Other protocols (DNS, ICMP, any UDP, other TCP protocols) are not decoded, and data hidden in the traffic itself (timing, header fields, tunnels) is not examined. | Not applicable |
| **Other image formats** | BMP, lossless WebP and TIFF get every layer; JPEG, lossy WebP and GIF get the structural check only. | Not measured |
| **Alpha-channel embedding** (data in the lowest bits of RGBA/LA transparency values) | **Scored: no. Noted: yes.** The pixel layers ignore alpha. Since 1.0.1, when an image's alpha varies, its alpha LSBs are checked in up to 16 horizontal bands (share of ones and agreement with the right and lower neighbour, all within 0.5 ± 0.03 = "looks random"). A hit is a **note** on the file page and in the report; it does not change any score, tier or rank, so such an image is still ranked by its RGB pixels alone. Not checked: images over the 89.5 MP pixel limit, data in higher alpha bits, or alpha changed by ±1 in a way that keeps runs intact. | Found (as a note) in 500/500 macOS icons with every alpha LSB replaced, 407/500 at 50% of pixels, 384 at 25%, 193 at 10%, 2 at 5%; screenshots with alpha 255: 10/10 down to 10%, 0/10 at 5%. False notes: 0 of 4,923 clean images in screenshot-set, demo-sweep, the demo capture and clean covers (none has a varying alpha), 2 of 2,978 macOS system PNGs with a varying alpha (dithered soft shadows) |
| **Filter-byte embedding** (data in the filter-type byte at the start of each PNG row) | **Scored: no. Noted: no.** The filter byte only tells the decoder how a row was predicted, so the pixels, the CRCs and every layer's input are the same whichever filter is stored: no structural, chi-square, RS, SPA or ML check can see it. An opt-in check, `netsteg filters <file>`, compares each row's stored filter with the one Pillow's encoder would pick; the pipeline and the portal never run it. It is off because of the numbers in *Filter-byte check (opt-in)* below: 1.6% notes on macOS system PNGs, not measured on brute-force-optimised web images (oxipng, pngcrush, TinyPNG), and it misses bits hidden in 15% of rows or fewer. | See below |
| **C2PA signatures** | Checked only when the optional `c2pa-python` package is installed; otherwise the file page says "signature not checked". A manifest is accepted on its structure: data hidden in a field that is itself valid CBOR (a byte string inside an assertion) passes. The signature check only shows whether the manifest changed after signing, and anyone can sign a manifest with their own certificate ("signer not on a trust list"). A caBX chunk over 128 KB is always flagged. | A simulated 1024 px JPEG thumbnail of the screenshots in `screenshot-set/` reaches 139 KB, so a real manifest with such a thumbnail would be flagged |

### Filter-byte check (opt-in, 1.0.2)

`netsteg filters <file>` works out, for each row of an 8-bit non-interlaced PNG, the filter Pillow's
encoder would choose (Pillow 13.0.0 `ZipEncode.c`: smallest sum of |signed filtered byte|, tried as None,
Up, Sub, Paeth, with Average only when saving with `optimize=True`; the variant with Average is also what
macOS ImageIO/`sips` picks) and compares it with the stored byte. It reports a pattern as looking like
hidden bits when the image has at least 32 rows and two or more filter types, and either 30–90% of rows
agree, or under 30% agree with two filter types each on 20% or more of rows. Measured 20 Nov 2026:

| Set | Images | Rows agreeing (median) | Reported as hidden bits |
|---|---|---|---|
| screenshot-set (macOS screenshots: Sub on every row) | 43 | 8% | 0 |
| demo-sweep | 10 | 100% | 0 |
| BOSSbase covers | 150 | 100% | 0 |
| RAISE photo covers | 40 | 100% | 0 |
| Re-saved by Pillow (60 covers + 43 screenshots) | 103 | 100% | 0 |
| Re-saved by macOS `sips` (same 103) | 103 | 100% | 0 |
| macOS system PNGs (random sample) | 572 | 100% | **9 (1.6%)** |
| oxipng / pngcrush / TinyPNG output | — | not measured (not installed) | — |
| Hidden: bit = best vs second-best filter, every row | 103 | 51% | 103 |
| Hidden: bit = Sub or Up, every row | 103 | 16% | 103 |
| Hidden: half the rows carry a bit (a quarter changed) | 103 | 75% | 103 |
| Hidden: 20% of rows carry a bit | 40 | — | 17 |
| Hidden: 15%, 10%, 5%, 2% of rows | 40 each | — | 0 |

It stays off (not in the pipeline, the portal or any score) for three reasons: 1.6% notes on macOS system
PNGs, which come from several encoders; no measurement on brute-force-optimised web images, whose
filters are chosen by trial compression and may look like hidden bits; and it misses bits hidden in 15% of
rows or fewer.

Carving limits are in *Carving under impairment* above: one lost packet in a file's stream breaks that file
(90% byte-exact at 0.1% loss).

## Speed (20 Nov 2026, 1.0.1)

`netsteg bench --large screenshot-set --repeats 3` on one Apple silicon laptop (18 cores, Python 3.12,
one process), with the demo model and thresholds. `results/bench-1.0.0.json` was measured on 1.0.0
before any 1.0.1 change; `results/bench-1.0.1.json` after. Whole-run times are the median of 3.

| Set | Images (distinct) | 1.0.0 | 1.0.1 | Images/s 1.0.0 → 1.0.1 | MB/s 1.0.0 → 1.0.1 |
|---|---|---|---|---|---|
| Demo capture (`netsteg triage`, extraction included) | 16 (16) | 1.04 s | 0.96 s | 15.4 → 16.6 | 1.9 → 2.0 |
| Repeated capture: 20 images × 50 over HTTP | 1,000 (20) | 23.65 s | **1.04 s** | 42 → **962** | 0.8 → **18.3** |
| demo-sweep, file by file (as a portal folder scan) | 10 (10) | 0.62 s | 0.58 s | 16.2 → 17.1 | 1.9 → 2.0 |
| screenshot-set, first 10 (10 MP RGBA, tiled) | 10 (10) | 41.7 s | 38.2 s | 0.24 → 0.26 | 0.39 → 0.42 |

Only the repeated capture changed (22.8× faster): each distinct SHA-256 is now analysed once and
its copies reuse the result. The other rows differ by run-to-run noise; their detections and
triage records are byte-identical to 1.0.0 on the demo capture.

Where the time goes, per analysed image (1.0.1, median / p95 ms; share of all stage time):

| Stage | Demo capture (256×256) | Large images (10 MP) |
|---|---|---|
| Extraction | 34 ms per capture (2.1 ms per image) | – |
| Structural | 0.48 / 0.59 (0.8%) | 8.0 / 15.5 (0.2%) |
| Alpha check (new) | 0.04 / 0.06 (0.1%) | 35.8 / 46.4 (1.0%) |
| Decode | 0.93 / 1.00 (1.5%) | in tiles |
| Chi-square | **33.4 / 37.2 (59.7%)** | in tiles |
| RS | 3.3 / 3.5 (5.8%) | in tiles |
| SPA | 1.3 / 1.5 (2.4%) | in tiles |
| ML features | 3.1 / 3.3 (5.5%) | in tiles |
| ML predict | 13.8 / 13.9 (24.2%) | in tiles |
| Tiles (16 × 512², all pixel layers) | – | **3,664 / 4,265 (98.8%)** |

Batching the 16 tile feature vectors into one `predict_proba` call was considered and **not done**:
inside the tiles stage the ML layer is about 11% (4.27 s with ML vs 3.78 s without, 5 screenshots),
and the part a single call would remove, 16 separate calls of ~14 ms, is about 0.21 s of 4.27 s
(5%). The large costs are elsewhere: chi-square's 100-step prefix curve (60% of a small image's time,
and most of each tile), and the fixed ~14 ms of every `predict_proba` call on the random forest
(`n_jobs=-1` starts a thread pool per call), which is a quarter of a small image's time.

## Tried and not adopted

| Idea | Outcome |
|---|---|
| RS/SPA on the second bit plane (for two-bit LSB) | Detection of two-bit LSB at 0.2 bpp rose from 56% to 100%, but its natural level differs so much between photos that 44–50% of clean test images were flagged. A shifted-grouping self-check did not fix it. |
| Calibrated adjacency HCF-COM (Ker) for LSB matching | AUC up to 0.79 at 0.4 bpp but only 0.58 at 0.1 bpp, and no gain after fusion. |
| Colour-only calibration photos | Worse: two of them were Layer 3 training photos, so the ML threshold came out too low. A model must never be calibrated on its own training data. |
| Calibrating on more varied photos | 0% false alarms, but LSB replacement at 0.1 bpp fell to 34%. This is a sensitivity trade-off for the team to choose, not a free gain. |
| Learned fusion (logistic regression) | AUC 0.81–0.82, the same as rule 2b, and harder to explain to an analyst. |

## Next steps (the evaluation, not the demo)

- **Fit thresholds on images like the ones scanned.** Use BOSSbase for greyscale and
  RAISE for colour. The demo's calibration photos are mostly greyscale, while its test
  photos are colour, and that mismatch causes most of the drift.
- **Retrain Layer 3 on many sources.** Use BOSSbase and RAISE, and add features that
  calibrate against the image itself. Only then can it be trusted to fire alone.
- **Revisit second-bit-plane detection** once thresholds can be fitted per source; it is
  strong within one source.

## References

- Bas, P., Filler, T., & Pevný, T. (2011). "Break Our Steganographic System": The ins and outs of organizing BOSS. In *Information Hiding (IH 2011)*, Lecture Notes in Computer Science (Vol. 6958, pp. 59–70). Springer. https://doi.org/10.1007/978-3-642-24178-9_5
- Dang-Nguyen, D.-T., Pasquini, C., Conotter, V., & Boato, G. (2015). RAISE: A raw images dataset for digital image forensics. In *Proceedings of the 6th ACM Multimedia Systems Conference (MMSys '15)* (pp. 219–224). ACM. https://doi.org/10.1145/2713168.2713194
- Dumitrescu, S., Wu, X., & Wang, Z. (2003). Detection of LSB steganography via sample pair analysis. *IEEE Transactions on Signal Processing*, 51(7), 1995–2007. https://doi.org/10.1109/TSP.2003.812753
- Fridrich, J., Goljan, M., & Du, R. (2001). Reliable detection of LSB steganography in color and grayscale images. In *Proceedings of the 2001 Workshop on Multimedia and Security: New Challenges (MM&Sec '01)* (pp. 27–30). ACM. https://doi.org/10.1145/1232454.1232466
- International Organization for Standardization. (2004). *Information technology — Computer graphics and image processing — Portable Network Graphics (PNG): Functional specification* (ISO/IEC 15948:2004). https://www.iso.org/standard/29581.html
- Kent, K., Chevalier, S., Grance, T., & Dang, H. (2006). *Guide to integrating forensic techniques into incident response* (NIST Special Publication 800-86). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-86
- Ker, A. D. (2005). Steganalysis of LSB matching in grayscale images. *IEEE Signal Processing Letters*, 12(6), 441–444. https://doi.org/10.1109/LSP.2005.847889
- MITRE Corporation. (2026). *MITRE ATT&CK: Steganography (T1027.003) and Exfiltration over alternative protocol (T1048.003)*. https://attack.mitre.org/
- Pevný, T., Bas, P., & Fridrich, J. (2010). Steganalysis by subtractive pixel adjacency matrix. *IEEE Transactions on Information Forensics and Security*, 5(2), 215–224. https://doi.org/10.1109/TIFS.2010.2045842
- Westfeld, A., & Pfitzmann, A. (2000). Attacks on steganographic systems: Breaking the steganographic utilities EzStego, Jsteg, Steganos, and S-Tools—and some lessons learned. In *Information Hiding (IH 1999)*, Lecture Notes in Computer Science (Vol. 1768, pp. 61–76). Springer. https://doi.org/10.1007/10719724_5
