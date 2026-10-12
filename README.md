# NetSteg-Triage

**Automated network forensic triage of steganographic PNG images.**
M.S. Cybersecurity Capstone · Group 6 · Katz School of Science and Health, Yeshiva University · Fall 2026

NetSteg-Triage turns a packet capture (PCAP) into a **ranked, hash-verified list of PNG images most likely to carry hidden data**, so an investigator reviews the top of the list instead of every image.

```
PCAP ──► Extraction (HTTP, SMTP) ──► Layer 1 Structural ─┐
         SHA-256 + provenance        Layer 2 Classical LSB ├─► Fused suspicion score ──► Ranked HTML/CSV triage report
                                     Layer 3 ML (SPAM)  ──┘
```

> The tool does not prove an image is malicious. It measures how well automated triage focuses scarce investigator time.

## Team and workstreams

| Member | Workstream | Code area |
|---|---|---|
| Victor Manyenga | WS1 Network forensics and image extraction | `src/netsteg/extraction/` |
| Natasha Ruziwa | WS2 Dataset and experimental laboratory | `src/netsteg/lab/` |
| Owen Chokoza | WS3 Structural and classical detection | `src/netsteg/detection/structural.py`, `classical.py` |
| Shiella Muvengwi | WS4 Statistical modelling and score fusion | `src/netsteg/detection/ml.py`, `src/netsteg/scoring/` |
| Audrey Gideon | WS5 Evaluation and research validation | `src/netsteg/evaluation/` |
| Bridget Tapera | WS6 Integration, QA and reporting | `src/netsteg/cli.py`, `src/netsteg/reporting/`, CI |

## Schedule (submission Monday 30 November 2026)

| Milestone | Target | Exit criterion |
|---|---|---|
| M1 Baseline approved | Fri 16 Oct | Charter, WBS, RACI, interface schemas and repo signed off |
| M2 Data foundation | Tue 27 Oct | Labelled manifest, pair-aware splits, first PCAPs hash-verified |
| M3 End-to-end prototype | Tue 3 Nov | PCAP in, carved and hashed PNGs out, Layer 1 scores |
| M4 Feature freeze | Thu 12 Nov | All in-scope layers integrated, tests passing |
| M5 Evaluation complete | Fri 20 Nov | RQ results with confidence intervals and error analysis |
| M6 Final submission | Mon 30 Nov | Tagged release, final report, recorded demo, deck |

Live progress: [`docs/planning/NetSteg_Group6_Capstone_Dashboard.xlsx`](docs/planning/NetSteg_Group6_Capstone_Dashboard.xlsx). Update the **Tasks** sheet; the dashboard and the Task Tree recalculate.

## Scope tiers

- **Tier 1 (MVP):** HTTP and SMTP extraction, Layers 1–2, transparent fused score, RQ1/RQ3/RQ5 evaluation, HTML/CSV report, demo.
- **Tier 2 (target):** Layer 3 classifier, score calibration, RQ2 and RQ4.
- **Tier 3 (stretch):** SMB/FTP, decrypted HTTPS, tc netem impairment, Zeek/NetworkMiner comparison.

## Repository layout

```
docs/planning/        proposal, project plan, dashboard, AI planning prompt
docs/interfaces.md    JSON contracts between modules
src/netsteg/          lab · extraction · detection · scoring · reporting · evaluation · cli.py
tests/                pytest suite (run on every pull request)
data/                 local only: covers, stego, pcaps (never committed)
results/  reports/    generated outputs (only small, final artifacts committed)
```

## Quick start

```bash
git clone https://github.com/vic2312tor/NetSteg-Triage.git
cd NetSteg-Triage
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
netsteg --help
```

`tshark` (Wireshark) must be installed separately for extraction.

## Ethics and evidence integrity

All traffic is generated in an isolated lab; no third-party or production traffic is captured. Only public research datasets are used, under their licences, and this repository ships **generation scripts, not images**. Payloads are random bytes; no live malware is handled. PCAPs are hashed (SHA-256) at intake and never modified, following NIST SP 800-86.

See [CONTRIBUTING.md](CONTRIBUTING.md) for branching, pull request and review rules.
