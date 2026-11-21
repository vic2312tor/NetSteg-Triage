# NetSteg evaluation: bossbase-quick

NetSteg 0.10.0 · 2026-11-15 · seed 2026 · covers `BOSSbase_1.01`
Split by cover: 100 train, 40 calibration, 60 test (660 test images). 256 px, grayscale. Layer 3: on. Runtime 0.2 min.

## Fusion (RQ3)

| Metric | Plain noisy-OR | With rule 2b | 95% CI (rule 2b) |
|---|---|---|---|
| Clean images flagged High | 0.0% | 0.0% | 0.0% – 0.0% |
| Clean images flagged Medium or High | 13.3% | 8.3% | 3.3% – 15.0% |
| Detected at 1% false alarms (pixel) | 46.1% | 42.6% | 39.6% – 48.5% |
| AUC (pixel) | 0.824 | 0.815 | 0.781 – 0.846 |

## Single layers vs fusion (RQ3)

| Layer | AUC | Detected at 1% false alarms | Fires on clean test covers |
|---|---|---|---|
| structural | 1.000 | 100.0% | — |
| chi_square | 0.545 | 0.6% | 0.0% |
| rs | 0.795 | 29.6% | 5.0% |
| spa | 0.796 | 41.5% | 3.3% |
| ml | 0.709 | 9.1% | 5.0% |
| **fused (rule 2b)** | 0.815 | 42.6% | 8.3% |

## By technique and rate (RQ2)

| Technique | Rate | Flagged | AUC | Detected at 1% FA |
|---|---|---|---|---|
| LSB matching (±1) | 0.1 bpp | 6.7% | 0.577 | 3.3% |
| LSB matching (±1) | 0.2 bpp | 13.3% | 0.687 | 6.7% |
| LSB matching (±1) | 0.4 bpp | 21.7% | 0.791 | 16.7% |
| LSB replacement | 0.1 bpp | 53.3% | 0.846 | 35.0% |
| LSB replacement | 0.2 bpp | 100.0% | 1.000 | 98.3% |
| LSB replacement | 0.4 bpp | 100.0% | 1.000 | 100.0% |
| Two-bit LSB | 0.1 bpp | 20.0% | 0.637 | 5.0% |
| Two-bit LSB | 0.2 bpp | 38.3% | 0.803 | 25.0% |
| Two-bit LSB | 0.4 bpp | 98.3% | 0.996 | 93.3% |
| Large text chunk | — | 100.0% | 1.000 | 100.0% |
| Data after IEND | — | 100.0% | 1.000 | 100.0% |
| Private chunk | — | 100.0% | 1.000 | 100.0% |

## Review effort (RQ5)

| Prevalence | List size | Hidden images | Found in top 10% | 95% CI |
|---|---|---|---|---|
| 1:100 | 1,010 | 10 | 69.2% | 40.0% – 90.0% |
| 1:1,000 | 10,010 | 10 | 68.1% | 40.0% – 100.0% |

Thresholds (1% false alarms on calibration covers): chi_square 1.0000, ml 0.8633, rs 0.5453, spa 0.5469
