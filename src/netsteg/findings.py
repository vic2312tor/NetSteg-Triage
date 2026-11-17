"""What the evaluation has measured so far, per research question, for the /evaluation page.

The figures are from the held-out benchmark in ``docs/accuracy.md``
(``lab/accuracy/benchmark.py``). Keep the two in step when the benchmark is re-run on
BOSSbase/RAISE. Live figures (operating points, this session's carving and review load)
are added by ``ScanSession.evaluation_context``.
"""

BENCHMARK = {
    "images": 1320, "clean": 120,
    "test_photos": "chelsea, rocket, coffee, astronaut (crops)",
    "calibration_photos": "camera, moon, coins, hubble_deep_field (crops)",
    "script": "lab/accuracy/benchmark.py",
}

# Detection rate (% flagged Medium or High) by method and rate, after rule 2b.
DETECTION = [
    {"method": "LSB replacement", "rates": {"0.1": 76, "0.2": 100, "0.4": 100}},
    {"method": "Two-bit LSB", "rates": {"0.1": 27, "0.2": 56, "0.4": 100}},
    {"method": "LSB matching (±1)", "rates": {"0.1": 19, "0.2": 23, "0.4": 25}},
    {"method": "Structural (3 kinds)", "rates": {"0.1": 100, "0.2": 100, "0.4": 100}},
]

RULE_2B = [
    {"metric": "Clean images flagged", "before": 14.2, "after": 3.3, "unit": "%", "better": "lower"},
    {"metric": "Clean images flagged High", "before": 10.0, "after": 0.8, "unit": "%", "better": "lower"},
    {"metric": "AUC, pixel hiding", "before": 0.785, "after": 0.817, "unit": "", "better": "higher"},
    {"metric": "Detected at 1% false alarms", "before": 30.8, "after": 53.9, "unit": "%", "better": "higher"},
]

QUESTIONS = [
    {"id": "RQ1", "q": "How reliably can PNGs be recovered byte-exact from network captures?", "target": "≥ 95% byte-exact recovery",
     "status": "on-track", "finding": "320 PNGs over HTTP, uploads, SMTP, FTP and SMB2: 100% byte-exact without impairment and with 20% "
     "reordering; 90% at 0.1% capture loss, 36% at 1%. Signature carving alone reaches 56% at best.",
     "next": "Compare with NetworkMiner and Zeek on the same captures; recover partial files."},
    {"id": "RQ2", "q": "Which features detect which embedding methods and payload rates?", "target": "ROC-AUC per method and rate",
     "status": "partial", "finding": "On BOSSbase (3,300 test images): LSB replacement 4% at 0.1 bpp, 99% at 0.2, 100% at 0.4; two-bit LSB "
     "79% at 0.4; structural hiding 100%. LSB matching stays at 1–6% at every rate: it leaves no pairs fingerprint.", "next": "Stronger features for LSB matching (full SPAM, SRM); repeat on RAISE colour."},
    {"id": "RQ3", "q": "Does a layered detector beat a single model?", "target": "Detection rate at 1% false-positive rate",
     "status": "partial", "finding": "On BOSSbase, fusion detects 33.1% at 1% false alarms (CI 29–35%), but SPA alone detects 41.6%: "
     "fusion does not beat the best single layer on pixel hiding. Its value is coverage (structural 100%) and false alarms held at 1.0%.",
     "next": "Fit layer weights on the calibration split (never the test split), then re-test."},
    {"id": "RQ4", "q": "How much does performance drop on unseen image sources?", "target": "AUC drop under cover-source mismatch",
     "status": "on-track", "finding": "Trained and calibrated on BOSSbase, tested on 300 RAISE photos: AUC unchanged (0.816 vs 0.817) but clean "
     "photos flagged rise from 1.0% to 4.0% (CI 2–6%). Refitting thresholds on RAISE restores 0.7% false alarms, but LSB replacement at "
     "0.2 bpp drops from 100% to 4% flagged: calibration is an operating-point trade-off, not a free fix.",
     "next": "Train Layer 3 and fit thresholds on mixed sources; report both operating points."},
    {"id": "RQ5", "q": "How much manual review does ranking save?", "target": "Top 10% of the list holds ≥ 80% of stego at ≥ 0.2 bpp",
     "status": "partial", "finding": "On BOSSbase at 1:100 and 1:1,000 prevalence, the top 10% of the ranked list holds 74% of hidden images "
     "(95% CI 50–100%), just below the 80% target. Undetectable LSB matching pulls it down.",
     "next": "Larger simulated lists for a tighter interval; repeat on RAISE."},
]

TRIED = [
    ("RS/SPA on the second bit plane", "Two-bit LSB at 0.2 bpp: 56% → 100%, but 44–50% of clean images flagged."),
    ("HCF-COM (Ker) for LSB matching", "AUC 0.79 at 0.4 bpp, 0.58 at 0.1 bpp; no gain after fusion."),
    ("Calibrating on more varied photos", "0% false alarms, but LSB replacement at 0.1 bpp fell to 34%."),
    ("Learned fusion (logistic regression)", "Same AUC as rule 2b, harder to explain to an analyst."),
]
