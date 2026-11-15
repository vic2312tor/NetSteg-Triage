# Accuracy work: held-out benchmark and rule 2b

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

`netsteg experiment --covers BOSSbase_1.01 --test-covers RAISE --name boss-to-raise`. Layer 3 and the
thresholds are exactly those of the BOSSbase run above (same 500 training covers, same 200 calibration
covers; the summary records a hash of the training list). The test covers are 100 RAISE-1k TIFFs
(Nikon cameras, centre crop 512 px, grayscale): 1,100 test images.

| (rule 2b) | BOSSbase test | RAISE test |
|---|---|---|
| Clean images flagged at all | 1.0% | **3.0%** (CI 0–6%) |
| Clean images flagged High | 0.3% | **3.0%** |
| AUC (pixel) | 0.816 | **0.818** |
| SPA / RS fire on clean covers | 0.3% / 1.0% | 3.0% / 3.0% |
| LSB replacement flagged 0.1 / 0.2 / 0.4 bpp | 4 / 99 / 100% | 7 / 98 / 100% |
| Top 10% holds (RQ5, 1:100) | 74% | 68% |

What it shows:

- **Ranking transfers; false alarms rise.** AUC is unchanged (0.816 vs 0.818) and detection of LSB
  replacement is the same, but clean RAISE photos are flagged about three times as often (3% vs 1%),
  all of them High. RS and SPA each fire on 3% of clean RAISE covers against a 1% design target.
- **Small sample.** 100 clean RAISE covers: 3% is three photos, CI 0–6%. Detection at 1% false alarms
  rests on a single clean image and is not reported as a headline.
- **Correction.** An earlier run the same morning reported 6% false alarms and 96% detection at 0.1 bpp.
  That run trained Layer 3 and fitted thresholds on a different subset of BOSSbase (a bug, now fixed
  and tested), so it was not comparable and is superseded by this table.
- **Recalibration** (`--calib-covers RAISE`, thresholds refit on half the RAISE covers, tested on the
  other half against the BOSSbase thresholds on the same images) is being re-run with 300 RAISE covers;
  50 calibration images are too few to place a 1% threshold.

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
