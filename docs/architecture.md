# System Architecture, Threat Model & Research Traceability

This document maps NetSteg-Triage's end-to-end architecture, security trust boundaries, adversarial test verification, and research-question traceability (RQ1–RQ5 / H1–H5) to concrete modules and committed evaluation artifacts.

---

## 1. End-to-End Architecture & Trust Boundaries

Every capture and image entering NetSteg-Triage is treated as **untrusted, potentially hostile input** (NIST SP 800-86 evidence-handling discipline). Untrusted evidence bytes never become filesystem paths, shell arguments, spreadsheet formulas, unescaped HTML, or LLM instructions.

```mermaid
flowchart TB
    subgraph U["Untrusted Inputs (Hostile Evidence Surface)"]
        PCAP["PCAP / PCAPNG captures<br/>(malformed frames, TCP overlaps, gzip bombs)"]
        IMG["Dropped / Swept Images<br/>(pixel bombs, fake C2PA, IDAT tails, symlinks/FIFOs)"]
        WEB["Browser / Proxy Requests<br/>(DNS rebinding, CSRF, traversal, brute force)"]
    end

    subgraph E["Stage 1 · Intake & Protocol-Aware Extraction (src/netsteg/extraction/)"]
        INT["intake.py<br/>SHA-256 custody hash (read-only)"]
        TCP["tcp.py · pcapng.py<br/>Sequence reassembly, snaplen/block bounds,<br/>first + last-copy overlap recovery"]
        PROTO["http.py · smtp.py · ftp.py · smb.py · carver.py<br/>Bounded decompression (100x / 64 MB),<br/>interval SMB2 assembly, PNG signature fallback"]
        ART["artifacts.py · provenance.py<br/>Safe IDs (A-000001.png), SHA-256 dedup"]
    end

    subgraph D["Stage 2 · Three Detection Layers (src/netsteg/detection/)"]
        L1["Layer 1 · structural.py · c2pa_box.py · alpha.py<br/>ISO/IEC 15948 chunks, IEND/IDAT tails,<br/>strict JUMBF/CBOR C2PA, 8 KB text cap, pixel bombs"]
        L2["Layer 2 · classical.py · tiles.py<br/>Chi-square (prefix), RS analysis, SPA<br/>(16×512² deterministic tiles for >1 MP)"]
        L3["Layer 3 · ml.py<br/>Random Forest on colour SPAM-lite features"]
    end

    subgraph S["Stage 3 · Calibration & Rule 2b Fusion (src/netsteg/scoring/)"]
        OP["operating_points.py<br/>1% clean-cover thresholds -> 0.5 fire point"]
        FUS["fusion.py<br/>Rule 1 (structural >= 0.90) · Rule 1b (warning >= Med)<br/>Rule 2 (weighted noisy-OR) · Rule 2b (corroboration)"]
        CAL["calibration.py<br/>Optional Platt / Isotonic probability calibration"]
    end

    subgraph O["Stage 4 · Hardened Reporting & Portal"]
        SAFE["safe_text.py<br/>Strip ANSI/ctrl, mark bidi & zero-width, CSV guard"]
        REP["reporter.py<br/>Contract 4 validation, Jinja2 auto-escaped HTML, guarded CSV"]
        PORT["scan_server.py · auth.py · ai.py<br/>127.0.0.1 bind, CSP nonce, Sec-Fetch-Site CSRF,<br/>PBKDF2+TOTP, HMAC-SHA256 audit chain, delimited AI block"]
    end

    PCAP --> INT --> TCP --> PROTO --> ART
    IMG --> ART
    ART --> L1 & L2 & L3
    L1 & L2 & L3 --> OP --> FUS --> CAL
    CAL --> SAFE --> REP & PORT
    WEB --> PORT
```

---

## 2. Adversarial Threat Model & Verification Matrix

NetSteg-Triage assumes an active adversary may craft captures, images, or concurrent web pages to crash the parser, exhaust CPU/RAM, evade detection, deceive an analyst, or tamper with forensic records. Every control below is backed by an automated regression test in `tests/adversarial/` (hostile-capture tests run in budgeted child processes capped at 10 s wall time and 512 MB RSS).

| Attack Surface | Threat / Evasion Vector | Defense Control | Source Module | Automated Proof |
|---|---|---|---|---|
| **Capture framing** | 4 GB pcap record lengths, truncated headers, invalid pcapng block lengths | Snaplen/256 KB packet cap, 12 B–16 MB 4-byte-aligned block bounds, capture finding logged | `extraction/tcp.py`, `extraction/pcapng.py` | `tests/adversarial/test_pcap_records.py`, `test_pcapng_blocks.py` |
| **Protocol framing** | Negative/huge `Content-Length`, duplicate/conflicting headers, malformed FTP `PORT`/`REST` | Strict plain-digit bounds (≤ 64 MB), conflict flags, evasion findings recorded | `extraction/http.py`, `extraction/ftp.py`, `extraction/smtp.py` | `tests/adversarial/test_http_framing.py`, `test_ftp_smtp_framing.py` |
| **Compression DoS** | Gzip/deflate bombs (1 MB → 1 GiB) and stacked `Transfer-Encoding: gzip` | Streaming 64 KB inflate capped at `min(64 MB, max(1 MB, 100×))`; decoded prefix preserved | `extraction/http.py` | `tests/adversarial/test_http_decompression.py` |
| **SMB2 memory DoS** | Sparse offsets (`2^31`, `2^62`) or out-of-bounds `NextCommand` / `DataOffset` | Interval-based slice assembly; bounds validation before allocation | `extraction/smb.py` | `tests/adversarial/test_smb2_fields.py` |
| **TCP overlap evasion** | Retransmitting decoy bytes over overlapping sequence numbers | Keep `"first"` copy, count conflicts, and carve `"last"` copy as alternate artifact when valid | `extraction/tcp.py`, `extraction/artifacts.py` | `tests/adversarial/test_tcp_overlap.py` |
| **Image pixel DoS** | Tiny 102 KB PNG decoding to 6000×6000 (2.7 GB) or exceeding 89.5 MP | `>100×` expansion above 1 MP flagged as pixel bomb (≥ Medium); 16-tile analysis for >1 MP | `detection/structural.py`, `detection/tiles.py` | `tests/adversarial/test_png_pixels.py` |
| **Structural evasion** | Trailing bytes after zlib stream in `IDAT`, fake C2PA `caBX` header + ZIP, split `tEXt`/`zTXt` chunks | Exact Adam7/row zlib extent check, strict JUMBF+CBOR parse, 8,192 B stored text cap & 8 MB inflate cap | `detection/structural.py`, `detection/c2pa_box.py` | `tests/adversarial/test_idat_extent.py`, `test_c2pa_strict.py`, `test_text_total.py` |
| **Filesystem sweeps** | Named FIFO hanging sweep; symlink escaping target folder to `/etc/passwd` | `lstat` + `O_NONBLOCK` regular-file check; symlinks confined to sweep root | `scan_server.py` | `tests/adversarial/test_sweep_special_files.py` |
| **Evidence-text spoofing** | ANSI terminal escapes, bidi overrides (`U+202E`), zero-width chars, CSV `=HYPERLINK(...)` | Central `safe_text.clean()` sanitiser; OWASP leading-apostrophe CSV guard (even after spaces) | `safe_text.py`, `reporter.py` | `tests/adversarial/test_evidence_text.py` |
| **AI prompt injection** | Malicious PNG metadata telling optional LLM to mark file clean | Random-tagged `<<<EVIDENCE ...>>>` block (9,000 char cap); AI output escaped and never feeds scoring | `ai.py`, `assistant.py` | `tests/test_ai.py`, `tests/adversarial/test_evidence_text.py` |
| **Portal web attacks** | Path traversal, DNS rebinding, CSRF, oversized/stalled POSTs, proxy spoofing | Strict static allowlist, Host validation (`421`), `Origin` + `Sec-Fetch-Site`, CSP nonce, right-most trusted proxy headers | `scan_server.py` | `tests/adversarial/test_portal_{traversal,host,headers,body,proxy}.py` |
| **Auth & privilege abuse** | Password/MFA brute force, analyst resetting case, concurrent `users.json` races | PBKDF2 (600k) + TOTP, non-blocking per-user/IP backoff (`429`), RBAC (`admin`/`analyst`), `fcntl` + atomic swap | `auth.py`, `scan_server.py` | `tests/adversarial/test_portal_{signin,roles}.py`, `test_user_store.py` |
| **Audit log tampering** | Rewriting case `audit.jsonl` and recomputing hashes | Per-install HMAC-SHA256 key (`~/.netsteg/audit.key`, mode `0600`) + off-host `--anchor` check | `auth.py` | `tests/adversarial/test_audit_chain.py` |

---

## 3. Research Questions & Hypothesis Traceability Matrix

All empirical results below are reproduced by single CLI commands and backed by committed JSON/Markdown summaries in `results/`.

| RQ / Hypothesis | Evaluation Protocol & Dataset | Target | Measured Result (95% CI) | Assessment | Committed Evidence |
|---|---|---|---|---|---|
| **RQ1 / H1**<br/>Byte-exact carving fidelity | 20 synthetic multi-protocol captures (320 PNGs: HTTP GET/POST, SMTP, FTP, SMB2) under 0%–5% packet loss and 5%/20% reordering (`netsteg carving-eval`) | ≥ 95% byte-exact on unimpaired cleartext | **100.0%** unimpaired (carving alone 56.6%); **100.0%** at 5%/20% reorder; **90.0%** at 0.1% loss; drops sharply ≥ 0.5% loss | **Supported.** Protocol-aware parsing outperforms raw carving across all loss levels < 5% | `results/carving/summary.{json,md}` |
| **RQ2 / H2**<br/>Method & payload sensitivity | BOSSbase 1.01 (500 train / 200 calib / 300 test covers; 3,300 test images across 3 pixel methods × 3 bpp rates + 3 structural variants) | Characterise sensitivity by method & bpp | Structural **100%** · LSB replacement **4% / 99% / 100%** (0.1/0.2/0.4 bpp) · Two-bit LSB **2% / 4% / 79%** · LSB matching **1% / 2% / 6%** | **Supported (blind spot quantified).** Follow-up SPAM-686 specialist raises LSBM @ 0.4 bpp to **62.7%–69.3%** (AUC 0.979, $P_E$ 0.073) | `results/bossbase/summary.{json,md}`, `results/lsbm-specialist/summary.{json,md}` |
| **RQ3 / H3**<br/>Layered fusion vs. single detectors | Same 3,300 BOSSbase test images; compare each single layer against fused score (plain noisy-OR vs. rule 2b) at 1% FPR | Fused beats best single layer at 1% FPR | Pixel DR @ 1% FPR: SPA **41.6%** > RS **35.9%** > Fused rule 2b **33.1%** (29.1%–35.3%) > ML **9.0%** > Chi-sq **1.2%**. Clean flags: **3.7% → 1.0%** (0.0%–2.3%) with rule 2b | **Not supported as stated on pixels alone.** Weak layers dilute SPA on pixel-only stego; fusion's operational value is **100% structural coverage** + **1.0% calibrated FPR** | `results/bossbase/summary.{json,md}` |
| **RQ4 / H4**<br/>Cover-source mismatch | Train/calibrate on BOSSbase 1.01; test on 300 held-out RAISE-1k camera photos (3,300 images); test recalibration on 150/150 RAISE split | Quantify AUC & FPR shift on unseen cameras | **Ranking holds:** AUC **0.816 → 0.817** (0.800–0.836). **Calibration drifts:** clean flags **1.0% → 4.0%** (2.0%–6.3%). Recalibration restores **0.7%** FPR but drops 0.2 bpp LSBR from **100% → 4.0%** | **Supported.** Demonstrates a fundamental ranking-vs-calibration trade-off requiring multi-source training | `results/boss-to-raise/summary.{json,md}`, `results/boss-to-raise-recal/summary.{json,md}` |
| **RQ5 / H5**<br/>Investigator workload reduction | Prevalence simulation at 1:100 (1,010 images, 10 stego) and 1:1,000 (10,010 images, 10 stego) from BOSSbase test pool (≥ 0.2 bpp or structural) | Top 10% captures ≥ 80% of stego | **73.9%** at 1:100 and **74.5%** at 1:1,000 (95% CI **50.0%–100.0%**); **67.3%–68.0%** on RAISE | **Close / partially supported.** Eligible pool includes near-invisible LSBM at 0.2/0.4 bpp; replacing Layer 3 with SPAM-686 directly addresses this gap | `results/bossbase/summary.{json,md}`, `results/boss-to-raise/summary.{json,md}` |

---

## 4. Reproducibility Controls

- **Deterministic seeds:** Every dataset build, synthetic capture, split, tile selection (pixel-content SHA-256 seed), and bootstrap CI uses fixed, logged seeds (`seed = 2026` in benchmarks).
- **Split-leakage prevention:** Covers and all derived stego variants are strictly confined to the same train/calibration/test split, verified at runtime (not via strippable `assert`) and recorded via `train_covers_sha256` across cross-experiment runs.
- **Golden score regression:** `tests/golden/scores.json` pins detection scores on ≤ 1 MP images so security hardening and refactoring (`v1.0.0`–`v1.0.4`) never silently shift published benchmark metrics.
- **Reproducible figures:** `python tools/make_figures.py` regenerates `docs/assets/evaluation-summary.png` directly from `results/*/summary.json`.
