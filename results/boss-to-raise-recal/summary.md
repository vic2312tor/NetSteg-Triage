# NetSteg evaluation: boss-to-raise-recal

NetSteg 0.10.0 · 2026-11-15 · seed 2026 · covers `BOSSbase_1.01` · test covers `RAISE` (cover-source mismatch) · thresholds recalibrated on `RAISE`
Split by cover: 500 train, 150 calibration, 150 test (1650 test images). 512 px, grayscale. Layer 3: on. Runtime 2.2 min.

## Fusion (RQ3)

| Metric | Plain noisy-OR | With rule 2b | 95% CI (rule 2b) |
|---|---|---|---|
| Clean images flagged High | 4.0% | 0.7% | 0.0% – 2.0% |
| Clean images flagged Medium or High | 8.7% | 0.7% | 0.0% – 2.0% |
| Detected at 1% false alarms (pixel) | 5.3% | 13.5% | 1.6% – 16.8% |
| AUC (pixel) | 0.749 | 0.761 | 0.731 – 0.796 |

## Single layers vs fusion (RQ3)

| Layer | AUC | Detected at 1% false alarms | Fires on clean test covers |
|---|---|---|---|
| structural | 1.000 | 100.0% | — |
| chi_square | 0.533 | 0.0% | 4.7% |
| rs | 0.812 | 12.0% | 0.7% |
| spa | 0.821 | 12.9% | 0.7% |
| ml | 0.715 | 2.1% | 3.3% |
| **fused (rule 2b)** | 0.761 | 13.5% | 0.7% |

## By technique and rate (RQ2)

| Technique | Rate | Flagged | AUC | Detected at 1% FA |
|---|---|---|---|---|
| LSB matching (±1) | 0.1 bpp | 0.7% | 0.600 | 0.7% |
| LSB matching (±1) | 0.2 bpp | 0.7% | 0.676 | 1.3% |
| LSB matching (±1) | 0.4 bpp | 1.3% | 0.796 | 2.0% |
| LSB replacement | 0.1 bpp | 1.3% | 0.690 | 1.3% |
| LSB replacement | 0.2 bpp | 4.0% | 0.777 | 4.7% |
| LSB replacement | 0.4 bpp | 100.0% | 0.994 | 100.0% |
| Two-bit LSB | 0.1 bpp | 2.0% | 0.670 | 2.0% |
| Two-bit LSB | 0.2 bpp | 2.0% | 0.780 | 3.3% |
| Two-bit LSB | 0.4 bpp | 2.7% | 0.864 | 6.0% |
| Large text chunk | — | 100.0% | 0.993 | 100.0% |
| Data after IEND | — | 100.0% | 0.993 | 100.0% |
| Private chunk | — | 100.0% | 0.993 | 100.0% |

## Review effort (RQ5)

| Prevalence | List size | Hidden images | Found in top 10% | 95% CI |
|---|---|---|---|---|
| 1:100 | 1,010 | 10 | 48.5% | 20.0% – 80.0% |
| 1:1,000 | 10,010 | 10 | 48.1% | 20.0% – 70.0% |

## Same test images, without recalibration (RQ4)

| (rule 2b) | Training-source thresholds | Recalibrated |
|---|---|---|
| Clean flagged at all | 6.0% | 0.7% |
| Clean flagged High | 3.3% | 0.7% |
| Detected at 1% false alarms | 15.1% | 13.5% |
| AUC (pixel) | 0.808 | 0.761 |
| LSB replacement 0.1 bpp flagged | 9.3% | 1.3% |
| LSB replacement 0.2 bpp flagged | 100.0% | 4.0% |
| LSB replacement 0.4 bpp flagged | 100.0% | 100.0% |

Thresholds (1% false alarms on calibration covers): chi_square 0.9963, ml 0.9233, rs 0.9075, spa 0.8009
