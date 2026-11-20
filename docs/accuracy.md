# Accuracy work: held-out benchmark and rule 2b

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
