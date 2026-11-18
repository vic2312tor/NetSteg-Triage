# Changelog

All notable changes to NetSteg-Triage. The Downloads page in `netsteg scan` (`/downloads`)
shows the same list from `src/netsteg/releases.py`; keep the two in step.

## 1.0.0: Capstone submission, 2026-11-30 (planned)

- Final evaluation on BOSSbase and RAISE for RQ1–RQ5, with confidence intervals
- Single-layer vs fused comparison at 1% false alarms (RQ3)
- Review-effort simulation at 1:100 and 1:1,000 prevalence (RQ5)
- Final report, slides and a reproducible results bundle
- Scan JPEG, BMP, GIF, TIFF and WebP: every layer on lossless pixels (pixel-exact PNG working copy, original kept as evidence), structural check only on lossy and palette formats, with the reason shown; appended data found after each format's end marker and carved in the Payload tab; folder sweeps include these formats
- Verdict caution when a single pixel estimator fires on a dithered screen capture (score unchanged)
- Test harness: parallel runs (`make test`, `make test-fast`), `slow` marker, shared fixtures in `tests/conftest.py`, 44 new tests for Layer 1 edge cases and every `netsteg` subcommand; CI on Python 3.11–3.13 and macOS with the demo extra installed (nothing skipped) and an 85% coverage gate
- Experiment workers start with forkserver/spawn instead of fork, which could deadlock in a threaded process
- Structural layer recognises C2PA Content Credentials (`caBX` JUMBF manifests) instead of flagging them; a `caBX` chunk that is not a C2PA manifest is still flagged

## 0.10.0: Investigation suite, 2026-11-15

- Verdict tab: one explained decision from all layers, with MITRE ATT&CK mapping
- Visual and Payload tabs: file anatomy, bit planes, carved hidden files with hex view and download
- Network view, per-file detection limits, Evaluation page, printable case report
- Accuracy: rule 2b cut clean images flagged High from 10% to 0.8%
- Tamper-evident (hash-chained) audit log
- App and account menus, Manage account, two-factor sign-in (TOTP) with recovery codes
- NetSteg Assistant: offline by default, optional open-weight AI model
- VS Code code tour and debug configurations; this Downloads page
- netsteg experiment and carving-eval: measured results for RQ1-RQ5 on BOSSbase and RAISE

Tag: `v0.10.0`

## 0.9-demo: Demo build, 2026-11-14

- netsteg demo: one command builds a capture, trains, fits thresholds and scores
- netsteg scan: local web portal to scan PNGs, captures or a whole folder (Quick, Standard, Deep)
- Interactive triage report with per-layer evidence and decisions
- Analyst sign-in, sign-up, audit log, themes and support page
- Per-layer thresholds at 1% false alarms, colour ML features, HTTP upload carving

Tag: `v0.9-demo`

## 0.1.0: Core pipeline, 2026-11-11 (milestone on main)

- TCP reassembly and PNG carving from HTTP, SMTP, FTP and SMB2
- Layer 1 structural, Layer 2 chi-square/RS/SPA, Layer 3 ML; noisy-OR fusion
- Evaluation harness (ROC, detection at 1% FPR, bootstrap CIs, McNemar), score calibration
