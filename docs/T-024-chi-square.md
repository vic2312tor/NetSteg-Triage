# T-024 · Layer 2 · Chi-square attack

Owner: Owen Chokoza (WS3 Structural & Classical Detection) · Due Thu 5 Nov 2026

Implements the Westfeld & Pfitzmann (1999) chi-square attack on PNG images.
Layer 1 (T-021) checks the file *structure*; this layer checks the *pixel values*.

## Files
| File | What it is |
|---|---|
| `chi_square.py` | The detector. Give it a PNG, it returns a JSON score. |
| `test_chi_square.py` | 14 automated tests (all passing). |

## How to run
```bash
pip install numpy scipy pillow pytest
python chi_square.py evidence.png              # prints JSON
python chi_square.py evidence.png --out r.json # saves JSON
python -m pytest -q                            # runs the tests
```

## How it works (plain English)
LSB-replacement stego overwrites the last bit of pixel values, so value 100 and
101 (and every other "pair") end up appearing about equally often. Clean photos
don't look like that. The chi-square test measures how equal those pairs are:
p-value near **1 = suspicious**, near **0 = clean**. Because simple tools hide
data from the start of the image, the test is repeated on the first 1%, 2% …
100% of pixels; where the p-value drops estimates how much was hidden.

## Output (JSON)
- `score` 0–1 (higher = more suspicious), `verdict`: `stego_suspected` / `no_evidence` / `inconclusive`
- `estimated_embedded_fraction` — rough share of the image carrying data
- per-channel results (R, G, B, and interleaved RGB) with the p-value curve
- `sha256` of the file, for chain-of-custody linking to the manifest

Threshold: verdict is `stego_suspected` when p ≥ 0.95 on the first 5% of pixels.

## Results on synthetic test images (10 images each)
| Embedding | Detected |
|---|---|
| Clean covers | 0/10 flagged (no false alarms) |
| LSB replacement, sequential, 5–100% | 10/10 |
| LSB replacement, random scatter, 10% / 50% | 0/10 |
| LSB replacement, random scatter, 100% | 10/10 |
| LSB matching (±1), 100% | 0/10 |

These are the expected limits of this method in the literature: strong on
sequential LSB replacement, blind to scattered low payloads and ±1 matching.
That gap is the argument for Layer 3 (SPAM features, T-016). Relevant to risk **R-05**
(classical-attack implementation errors): behaviour matches the published method.

## Still to do before closing T-024
- Rerun on real covers once BOSSbase (T-007) and RAISE (T-008) are ready.
- Rename JSON fields to match the team's score contract (T-004) when it's published.
- Add to the NetSteg-Triage repo and link the commit in the tracker.
