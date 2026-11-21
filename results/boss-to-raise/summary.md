# NetSteg evaluation: boss-to-raise

NetSteg 0.10.0 · 2026-11-15 · seed 2026 · covers `BOSSbase_1.01` · test covers `RAISE` (cover-source mismatch)
Split by cover: 500 train, 200 calibration, 300 test (3300 test images). 512 px, grayscale. Layer 3: on. Runtime 2.4 min.

## Fusion (RQ3)

| Metric | Plain noisy-OR | With rule 2b | 95% CI (rule 2b) |
|---|---|---|---|
| Clean images flagged High | 3.7% | 2.7% | 1.0% – 4.3% |
| Clean images flagged Medium or High | 9.0% | 4.0% | 2.0% – 6.3% |
| Detected at 1% false alarms (pixel) | 14.2% | 14.2% | 12.3% – 31.7% |
| AUC (pixel) | 0.811 | 0.817 | 0.800 – 0.836 |

## Single layers vs fusion (RQ3)

| Layer | AUC | Detected at 1% false alarms | Fires on clean test covers |
|---|---|---|---|
| structural | 1.000 | 100.0% | — |
| chi_square | 0.535 | 1.5% | 2.0% |
| rs | 0.819 | 11.4% | 4.0% |
| spa | 0.824 | 12.9% | 2.7% |
| ml | 0.718 | 3.4% | 3.0% |
| **fused (rule 2b)** | 0.817 | 14.2% | 4.0% |

## By technique and rate (RQ2)

| Technique | Rate | Flagged | AUC | Detected at 1% FA |
|---|---|---|---|---|
| LSB matching (±1) | 0.1 bpp | 3.7% | 0.603 | 1.3% |
| LSB matching (±1) | 0.2 bpp | 6.0% | 0.701 | 1.0% |
| LSB matching (±1) | 0.4 bpp | 13.7% | 0.824 | 2.3% |
| LSB replacement | 0.1 bpp | 8.7% | 0.799 | 2.0% |
| LSB replacement | 0.2 bpp | 99.3% | 0.977 | 8.7% |
| LSB replacement | 0.4 bpp | 100.0% | 0.997 | 99.7% |
| Two-bit LSB | 0.1 bpp | 5.3% | 0.678 | 1.3% |
| Two-bit LSB | 0.2 bpp | 8.7% | 0.811 | 2.0% |
| Two-bit LSB | 0.4 bpp | 74.7% | 0.960 | 9.3% |
| Large text chunk | — | 100.0% | 0.990 | 100.0% |
| Data after IEND | — | 100.0% | 0.990 | 100.0% |
| Private chunk | — | 100.0% | 0.990 | 100.0% |

## Review effort (RQ5)

| Prevalence | List size | Hidden images | Found in top 10% | 95% CI |
|---|---|---|---|---|
| 1:100 | 1,010 | 10 | 67.3% | 40.0% – 90.0% |
| 1:1,000 | 10,010 | 10 | 68.0% | 40.0% – 90.0% |

Thresholds (1% false alarms on calibration covers): chi_square 0.9993, ml 0.9104, rs 0.6036, spa 0.6059
