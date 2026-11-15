# Accuracy work: held-out benchmark and rule 2b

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
