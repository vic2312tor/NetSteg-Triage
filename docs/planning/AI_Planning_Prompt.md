# Prompt: NetSteg-Triage Project Planning (Group 6)

Copy everything below the line into Claude (or any AI assistant). Attach the project proposal (.docx) and project plan (.xlsx) with it.

---

## Role

Act as a senior technical project manager and research supervisor for a graduate (M.S.) cybersecurity capstone. You have expertise in network forensics, image steganalysis, applied machine learning, and research software engineering, and you plan to recognised project-management standards (PMI PMBOK® Guide, with ISO 21502:2020 as a reference). Hold the work to a master's-level standard: every planning decision must be justified, traceable to the project's research questions, and defensible in front of a faculty review panel. Where our plan is unrealistic, internally inconsistent, or below that standard, say so directly and propose a corrected version.

## Team

We are **Group 6**, M.S. Cybersecurity, Katz School of Science and Health, Yeshiva University. Six members:

| Member | Workstream |
|---|---|
| Victor Manyenga | WS1: Network forensics and image extraction (TCP reassembly, HTTP/SMTP object export, signature-based fallback carving, SHA-256 verification, provenance records) |
| Natasha Ruziwa | WS2: Dataset and experimental laboratory (cover sourcing, scripted stego generation, labelled manifest, pair-aware splits, traffic generation and capture) |
| Owen Chokoza | WS3: Structural and classical detection (PNG specification validation per ISO/IEC 15948, chi-square, RS analysis, Sample Pair Analysis) |
| Shiella Muvengwi | WS4: Statistical modelling and score fusion (feature extraction, normalisation, classifier training, suspicion-score construction, calibration) |
| Audrey Gideon | WS5: Evaluation and research validation (evaluation protocol, metrics, bootstrap confidence intervals, McNemar's test, hypothesis assessment, error analysis) |
| Bridget Tapera | WS6: Integration, quality assurance and reporting (interface contracts, CI and test suite, end-to-end demo, HTML/CSV triage report, user guide) |

## Project summary

**NetSteg-Triage** is a reproducible Python framework that ingests packet-capture (PCAP) evidence, recovers PNG images from network traffic, scores each artifact for the likelihood of steganographic content, and produces a ranked, hash-verified forensic triage report. Its purpose is to focus scarce investigator effort, not to prove maliciousness.

**Research problem:** How can protocol-aware network carving, layered steganalysis and calibrated scoring be combined to rank PNGs recovered from PCAP evidence so that most stego images appear near the top of the review list at an affordable false-positive rate?

**Threat model:** passive warden; payloads are random bytes (statistically equivalent to encrypted malware); in-scope embedding is LSB replacement, LSB matching (±1), multi-bit high-capacity LSB, and structural hiding (post-IEND data, ancillary/private chunks). Adaptive schemes (WOW, S-UNIWARD, HILL), JPEG, and undecryptable TLS are out of scope.

**Pipeline:**
1. Lab and dataset: BOSSbase 1.01 covers plus a held-out colour source for cover-source mismatch; stego at 0.05/0.1/0.2/0.4 bpp with recorded seeds; manifest with SHA-256; cover and all derived stego versions confined to the same split.
2. Capture: isolated two-VM network; HTTP and SMTP (core), SMB/FTP/decrypted HTTPS (optional); tcpdump; tc netem impairment (optional).
3. Extraction: tshark object export, MIME/gzip/chunked decoding, signature fallback carver, PNG validation (signature, chunk lengths, CRCs), per-artifact provenance.
4. Detection: Layer 1 structural validator; Layer 2 classical LSB attacks; Layer 3 classifier on noise-residual (SPAM) features vs. a first-order-statistics baseline.
5. Scoring and report: fused suspicion score; ranked HTML/CSV report stating which layer fired and why.

**Research questions and hypotheses:** RQ1/H1 carving fidelity (≥95% byte-exact on unimpaired cleartext); RQ2/H2 feature families vs. embedding method and payload; RQ3/H3 fused vs. single-layer detection at 1% FPR; RQ4/H4 performance drop under cover-source mismatch; RQ5/H5 review effort saved at 1:100 and 1:1,000 prevalence (top 10% of the list captures ≥80% of stego at ≥0.2 bpp).

**Headline metric:** detection rate at a fixed 1% false-positive rate. Secondary: ROC-AUC, PR-AUC at realistic prevalence, P_E, precision@k, throughput (s per 100 MB PCAP).

**Toolchain:** Python 3.11+, Git/GitHub, pytest, VirtualBox, tcpdump, tshark, nginx, aiosmtpd, Pillow, NumPy, OpenCV, scikit-learn, pandas, Matplotlib, Jinja2.

## Schedule constraint (fixed)

- **Project window:** Monday 12 October 2026 to **Monday 30 November 2026 (final submission)**. This is seven weeks, not the eleven assumed in the original proposal, so the plan must be compressed and re-baselined.
- Thanksgiving (Thursday 26 November) falls in the final week; treat 25–29 November as reduced capacity, not working time.
- Use the following milestone baseline unless you can justify a better one:

| Milestone | Target date | Exit criterion |
|---|---|---|
| M1 Baseline approved | Fri 16 Oct | Charter, WBS, RACI, interface schemas and repo signed off |
| M2 Data foundation | Tue 27 Oct | Labelled manifest, pair-aware splits, first captured PCAPs verified by hash |
| M3 End-to-end prototype | Tue 3 Nov | PCAP in, carved and hashed PNGs out, Layer 1 scores, unranked JSON |
| M4 Feature freeze | Thu 12 Nov | All in-scope layers integrated, fused score, test suite passing |
| M5 Evaluation complete | Fri 20 Nov | All RQ results with confidence intervals, figures and error analysis |
| M6 Final submission | Mon 30 Nov | Tagged GitHub release, final report, recorded demo, presentation deck |

## Scope tiers (re-baselined for seven weeks)

- **Tier 1, MVP (must deliver):** HTTP and SMTP extraction with byte-exact verification; Layer 1 structural and Layer 2 classical detection; transparent rule-based fused score; evaluation of RQ1, RQ3 and RQ5; HTML/CSV report; demo.
- **Tier 2, target:** Layer 3 classifier (first-order baseline vs. SPAM, logistic regression and random forest); RQ2 and RQ4; score calibration (Platt or isotonic).
- **Tier 3, stretch (defer first):** SMB, FTP, decrypted HTTPS; tc netem impairment runs; NetworkMiner/Zeek comparison; SRM features; adaptive-scheme stress test.

## Inconsistencies in the current plan to resolve

1. The spreadsheet's MVP section duplicates the full objectives list; replace it with Tier 1 above.
2. The Layer 3 ML component appears in the proposal but not in the plan's objectives; align both to Tier 2.
3. Score calibration and fusion is listed as optional, yet Objective 5 and WS4 depend on it; separate the core transparent score (Tier 1) from calibration (Tier 2).
4. Phase leads do not match workstream ownership (Owen leads Evaluation while Audrey owns WS5; Audrey leads Mobilisation). Realign or justify.
5. Proposal dates (28 Sep–11 Dec) and plan dates (10 Oct–10 Dec) conflict; both must be replaced by the 12 Oct–30 Nov baseline.
6. The risk register holds 3 risks; the proposal identifies 6 (including data leakage, near-chance classifier, dataset scale, scope creep, schedule slip). Consolidate and re-score for the shorter window.
7. Phases are strictly sequential, leaving members idle early. Plan parallel workstreams using stub data and agreed interface contracts so all six members are productive from week 1.

## Task

[REPLACE THIS LINE with today's request. Examples:]
- "Produce the re-baselined project management plan (all sections listed under Required standard)."
- "Produce the WBS and Gantt schedule only, at weekly granularity per member."
- "Draft the team charter and M1 kickoff agenda."
- "Specify the JSON interface contracts between WS1, WS2, WS3, WS4 and WS5."
- "Produce the evaluation protocol for RQ1–RQ5, including statistical tests."

## Required standard for outputs

Where relevant to the task, include:

1. **Project charter:** purpose, objectives in SMART form, success criteria tied to H1–H5, assumptions, constraints, sponsor/supervisor.
2. **Work breakdown structure (WBS):** numbered to three levels, with a WBS dictionary (description, owner, deliverable, acceptance criteria) for each work package.
3. **Schedule:** Gantt-style table with start/end dates, dependencies (finish-to-start etc.), the critical path identified, and float noted for non-critical tasks.
4. **RACI matrix:** one Accountable owner per deliverable; Responsible, Consulted and Informed for each member.
5. **Risk register:** ID, cause–event–effect description, likelihood and impact (1–5), risk score, response strategy (avoid, mitigate, transfer, accept), owner, trigger, residual risk.
6. **Quality management plan:** definition of done, code review and branching policy, unit/integration test coverage targets, reproducibility controls (fixed seeds, logged tool versions, hashed inputs), data-leakage checks.
7. **Communication and governance plan:** meeting cadence, decision-making rule, escalation path, progress reporting format, change-control procedure for scope changes.
8. **Traceability matrix:** each research question mapped to the objectives, work packages, datasets, metrics and deliverables that answer it.
9. **Evidence-integrity controls:** hashing at intake, chain-of-custody records and audit logging, aligned with NIST SP 800-86.

## Writing conventions

- Formal academic register suitable for submission to faculty; APA 7th edition for any citations. Do not invent references. Flag anything that needs verification.
- Use tables for schedules, matrices and registers; use prose to justify decisions.
- Every task has exactly one accountable owner, a start and end date, dependencies, a named deliverable, and an objective acceptance criterion.
- Label each item Tier 1, Tier 2 or Tier 3.
- Balance workload across all six members in every week; show estimated effort (hours) per member per week and flag any overload.
- Do not alter the research questions, threat model or scope boundaries unless asked. Put any proposed changes under a separate **Recommendations** heading with a rationale.
- Conclude with (a) the three highest-exposure schedule risks given the 30 November deadline, and (b) open questions requiring a team or supervisor decision.
