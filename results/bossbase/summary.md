# NetSteg evaluation: bossbase

NetSteg 0.10.0 · 2026-11-15 · seed 2026 · covers `BOSSbase_1.01`
Split by cover: 500 train, 200 calibration, 300 test (3300 test images). 512 px, grayscale. Layer 3: on. Runtime 1.7 min.

## Fusion (RQ3)

| Metric | Plain noisy-OR | With rule 2b | 95% CI (rule 2b) |
|---|---|---|---|
| Clean images flagged High | 0.7% | 0.3% | 0.0% – 1.0% |
| Clean images flagged Medium or High | 3.7% | 1.0% | 0.0% – 2.3% |
| Detected at 1% false alarms (pixel) | 31.7% | 33.1% | 29.1% – 35.3% |
| AUC (pixel) | 0.814 | 0.816 | 0.801 – 0.832 |

## Single layers vs fusion (RQ3)

| Layer | AUC | Detected at 1% false alarms | Fires on clean test covers |
|---|---|---|---|
| structural | 1.000 | 100.0% | — |
| chi_square | 0.539 | 1.2% | 1.3% |
| rs | 0.830 | 35.9% | 1.0% |
| spa | 0.833 | 41.6% | 0.3% |
| ml | 0.733 | 9.0% | 1.3% |
| **fused (rule 2b)** | 0.816 | 33.1% | 1.0% |

## By technique and rate (RQ2)

| Technique | Rate | Flagged | AUC | Detected at 1% FA |
|---|---|---|---|---|
| LSB matching (±1) | 0.1 bpp | 1.3% | 0.610 | 1.3% |
| LSB matching (±1) | 0.2 bpp | 2.3% | 0.710 | 2.3% |
| LSB matching (±1) | 0.4 bpp | 5.7% | 0.794 | 6.0% |
| LSB replacement | 0.1 bpp | 4.0% | 0.806 | 4.0% |
| LSB replacement | 0.2 bpp | 99.0% | 0.996 | 99.0% |
| LSB replacement | 0.4 bpp | 100.0% | 0.997 | 100.0% |
| Two-bit LSB | 0.1 bpp | 2.3% | 0.637 | 2.3% |
| Two-bit LSB | 0.2 bpp | 3.7% | 0.811 | 3.7% |
| Two-bit LSB | 0.4 bpp | 79.0% | 0.984 | 79.0% |
| Large text chunk | — | 100.0% | 0.997 | 100.0% |
| Data after IEND | — | 100.0% | 0.997 | 100.0% |
| Private chunk | — | 100.0% | 0.997 | 100.0% |

## Review effort (RQ5)

| Prevalence | List size | Hidden images | Found in top 10% | 95% CI |
|---|---|---|---|---|
| 1:100 | 1,010 | 10 | 73.9% | 50.0% – 100.0% |
| 1:1,000 | 10,010 | 10 | 74.5% | 50.0% – 100.0% |

Thresholds (1% false alarms on calibration covers): chi_square 0.9993, ml 0.9104, rs 0.6036, spa 0.6059
