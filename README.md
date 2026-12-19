<p align="center">
  <img src="docs/assets/banner.svg" alt="NetSteg-Triage: find the hidden payload before it finds you" width="100%">
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%2B-0B1F3A?style=for-the-badge&logo=python&logoColor=white">
  <img alt="Version" src="https://img.shields.io/badge/version-1.0.4-14B8A6?style=for-the-badge">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-0B1F3A?style=for-the-badge"></a>
  <a href="https://github.com/vic2312tor/NetSteg-Triage/actions/workflows/ci.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/vic2312tor/NetSteg-Triage/ci.yml?branch=main&style=for-the-badge&label=tests"></a>
  <img alt="Capstone" src="https://img.shields.io/badge/M.S.%20Cybersecurity-Capstone%20%C2%B7%20Group%206-7C3AED?style=for-the-badge">
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-results">Results</a> ·
  <a href="#-using-the-scan-portal">Scan portal</a> ·
  <a href="#-reproduce-the-evaluation">Evaluation</a> ·
  <a href="#-team">Team</a>
</p>

---

**NetSteg-Triage** turns a network capture into a **ranked, explained, hash-verified list of the PNG images most likely to hide data**, so an investigator starts at the top of the list instead of opening every image.

It pulls images out of HTTP, SMTP, FTP and SMB2 traffic, checks each one with three detection layers (five detectors), and gives every result a suspicion score, a tier (High, Medium, Low), the reasons behind it, and the network flow it travelled on. Everything runs offline on a laptop, and every action is written to a tamper-evident audit log.

> [!NOTE]
> NetSteg gives **leads, not verdicts**. A High score says where to look first; the analyst confirms it by examining the hidden data.

## 🎯 The problem

Attackers hide payloads inside ordinary-looking images because images are everywhere on a network and rarely inspected. MITRE ATT&CK tracks this as **T1027.003** (Steganography), with exfiltration over ordinary protocols as **T1048.003**. It has been used in real campaigns such as **Stegoloader** and the **Worok** group's PNGLoad.

After an incident an investigator may hold a capture with thousands of images. Tools such as Zeek and NetworkMiner can extract them, but they don't say **which ones deserve a closer look**. NetSteg-Triage fills that gap.

## 🚀 Quick start

```bash
git clone https://github.com/vic2312tor/NetSteg-Triage.git
cd NetSteg-Triage
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[demo]"
netsteg demo --fresh --portal
```

The first run takes about 45 seconds. It trains the ML layer, sets each layer's alarm level, builds a sample incident capture (16 images over five kinds of transfer, 9 hiding data), scores the tool against the known answers, and opens the scan portal at **http://127.0.0.1:8765** with everything loaded. After that, `netsteg demo --portal` opens in a few seconds.

To scan your own evidence, run `netsteg scan` and drop in PNG images or a `.pcap` / `.pcapng`.

> [!TIP]
> Open a new terminal? Run `source .venv/bin/activate` first, or `netsteg` will not be found.

## ⚙️ How it works

```mermaid
flowchart LR
    A[(Capture<br/>SHA-256 at intake)] --> B[TCP reassembly<br/>HTTP · SMTP · FTP · SMB2<br/>+ signature carver]
    B --> C{{PNGs with<br/>hashes and flows}}
    C --> L1[Layer 1<br/>Structural]
    C --> L2[Layer 2<br/>Chi-square · RS · SPA]
    C --> L3[Layer 3<br/>ML on texture features]
    L1 --> F[Fused score<br/>and tier]
    L2 --> F
    L3 --> F
    F --> R[/Scan portal<br/>ranked results · case report/]

    style A fill:#0B1F3A,color:#fff,stroke:#14B8A6
    style R fill:#14B8A6,color:#fff,stroke:#0B1F3A
    style F fill:#F59E0B,color:#0B1F3A,stroke:#0B1F3A
```

| Layer | Looks for | Catches |
|---|---|---|
| **1 · Structural** | Data after `IEND`, unknown or private chunks, oversized text, CRC errors | Appended files and hidden chunks, with certainty |
| **2 · Chi-square, RS, SPA** | Statistical fingerprints of rewritten low bits | LSB replacement; RS and SPA also estimate payload size |
| **3 · Machine learning** | Random forest on noise-residual (SPAM) features | Patterns the statistics miss |

**Scoring.** Each layer's alarm level is set where only 1% of clean images cross it, on photos the model never trained on. Scores are combined with a weighted noisy-OR. Under **rule 2b**, chi-square and the ML layer count only when RS or SPA agrees, and a structural finding sets suspicion to at least 0.90. High is 0.70 and up, Medium 0.40 and up.

## 📈 Results

Measured on **BOSSbase 1.01** (1,000 photos: 500 train, 200 calibrate, 300 test; 3,300 test images) and **RAISE** camera photos, with 95% bootstrap intervals. Full method, numbers and citations: [docs/accuracy.md](docs/accuracy.md) · Architecture, threat model & RQ1–RQ5 traceability: [docs/architecture.md](docs/architecture.md).

<p align="center">
  <img src="docs/assets/evaluation-summary.png" alt="NetSteg-Triage empirical evaluation summary for RQ1 to RQ4" width="100%">
</p>

| | Question | Target | Result |
|---|---|---|---|
| **RQ1** | Can PNGs be recovered byte-exact from captures? | ≥ 95% | ✅ **100%** of 320 images (carving alone 56%); 90% with 0.1% packet loss |
| **RQ2** | Which methods are detected, at what payload? | Rate by method | LSB replacement **99%** from 0.2 bpp · structural **100%** · LSB matching (±1) **≤ 6%** |
| **RQ3** | Does a layered detector beat a single check? | Detection at 1% false alarms | ❌ Not as stated: SPA alone 41.6% vs fused 33.1%. Fusion adds structural coverage and holds false alarms at **1.0%** |
| **RQ4** | How much does it drop on unseen cameras? | AUC drop | Ranking holds (AUC **0.82 → 0.82**); false alarms rise from 1% to 4% |
| **RQ5** | How much review does ranking save? | Top 10% holds ≥ 80% | Close: **74%** at 1-in-100 prevalence (95% CI 50–100%) |

**Known limit & follow-up:** LSB matching (±1) leaves no pairs fingerprint and is rarely caught by the shipped layers (≤ 6%). A dedicated follow-up experiment using full second-order SPAM-686 features ([results/lsbm-specialist/summary.md](results/lsbm-specialist/summary.md)) raised BOSSbase detection at 1% false alarms to **62.7%–69.3%** at 0.4 bpp (AUC **0.979**, $P_E$ **0.073**), confirming a stronger learned detector closes this blind spot. Formal academic citations and methodology details are in [docs/accuracy.md](docs/accuracy.md#references).

## 🖥️ Using the scan portal

`netsteg scan` (or `netsteg demo --portal`) serves the portal on this computer only, at http://127.0.0.1:8765. To reach it through a reverse proxy or tunnel (ngrok, Caddy, a VPS), set `NETSTEG_ALLOWED_HOST`; see [SECURITY.md](SECURITY.md#serving-behind-a-reverse-proxy-opt-in). Full guide: [docs/user_guide.md](docs/user_guide.md).

1. **Sign in.** The first visit offers *Set up sign-in*. Add two-factor sign-in from your name menu → *Manage account*: scan the QR code with any authenticator app and keep the 8 recovery codes.
2. **Scan.** The **File** tab takes PNGs or a capture; images inside the traffic are carved out for you. **Search** finds any scanned file by SHA-256, SHA-1, MD5, artifact ID or name. **Folder** sweeps every PNG under a path in the background. Pick the scan type first:

   | Type | Runs | Speed |
   |---|---|---|
   | Quick | Structural checks | Instant |
   | Standard | + chi-square, RS, SPA | About 1 s an image |
   | Deep | + the ML model (needs a trained model) | Slowest |

3. **Read the results.** Logo menu → **All results**, ranked by suspicion, with the layers that fired, protocol and flow. Filter, export CSV, move with ↑ ↓.
4. **Investigate a file.** Each file has a permanent page at `/file/<sha256>`:

   | Tab | Shows |
   |---|---|
   | Verdict | One explained decision, payload estimate, MITRE ATT&CK techniques |
   | Detection | Each layer's score and explanation |
   | Visual | Chunk map, bit-plane viewer, pair histogram |
   | Payload | Data after `IEND`, suspicious chunks, ZIP contents, hex view, audited download |
   | Limits | Plants test data in *this* image to show the smallest payload it would catch |
   | Details | MD5, SHA-1, SHA-256, PNG structure, provenance |

5. **Follow the traffic.** **Network** maps hosts and image flows; flagged images leaving your network (RFC 1918) are drawn as red dashes.
6. **Decide and report.** Press **E** to escalate or **D** to dismiss, with a note. **Case report** lists every finding with hashes, flow, technique and decision, verifies the audit chain, and prints or saves as PDF.

**Ask NetSteg** (⌘ J or Ctrl J) answers questions such as *Did anything leave the network?* or *How accurate is this?* from the evidence on this machine, with links. It is offline by default.

<details>
<summary><b>Optional AI mode (open-weight models)</b></summary>

The assistant can use an open-weight model through any OpenAI-compatible API. It stays off unless you start with `--ai`:

```bash
export GROQ_API_KEY=gsk_...              # never commit a key
netsteg scan --ai groq                   # openai/gpt-oss-120b on Groq
netsteg scan --ai groq --ai-redact       # mask IP addresses and file names first
netsteg scan --ai ollama                 # fully local (ollama pull llama3.1)
```

The offline engine still finds the evidence and the links; the model only rewrites the answer from that text. Images, payload bytes, the audit log and account data never leave the computer. Errors fall back to the offline answer.
</details>

<details>
<summary><b>Accounts, audit log and other options</b></summary>

```bash
netsteg users add victor        # prompts for a password (8+ characters); the first account is the admin
netsteg users role owen admin   # or analyst: only admins may clear the case or sweep folders
netsteg users list
netsteg users reset-mfa victor  # lost phone and recovery codes
netsteg scan --allow-signup     # let new analysts create their own (analyst) account on the sign-in page
```

- The first account is made on the page (**Set up sign-in**, first run only) or with `netsteg users add`, and is the admin. After that, self sign-up is off: an admin adds analysts with `netsteg users add`, unless the portal was started with `--allow-signup`.

- Passwords are stored as salted PBKDF2 hashes; recovery codes as SHA-256 hashes.
- Wrong passwords and codes back off per user name (1 s, 2 s, 4 s … up to 5 minutes, answered with 429 and Retry-After), so a storm against one analyst never locks out another; five wrong codes send you back to the password step.
- The portal answers only to `127.0.0.1`, `localhost` and `[::1]` on its own port, plus any names in `NETSTEG_ALLOWED_HOST` (unset by default; DNS rebinding gets 421), sends a strict Content-Security-Policy with a fresh script nonce on every page, refuses cross-site posts, and no page contacts the internet (the Downloads page lists versions from this copy; *Check GitHub for updates* opens GitHub in a new tab).
- Use a current browser: sign-in and every button need the `Sec-Fetch-Site` header (Chrome/Edge 76+, Firefox 90+, Safari 16.4+). See [SECURITY.md](SECURITY.md).
- Every sign-in, scan, decision and download goes to `audit.jsonl`. Each entry carries the hash of the one before; the case report and `/api/audit/verify` name the first line that was changed.
- Folder sweeps skip system and app folders, hidden folders, images under 64×64, and NetSteg's own test data, unless you tick *Include system & app folders*.
- C2PA Content Credentials (provenance manifests from phones, cameras and AI tools) are recognised; a chunk that only pretends to be one is still flagged.
- PNG, BMP, lossless WebP and TIFF get every layer; pixel layers run on a pixel-exact PNG working copy while the original file and its SHA-256 stay the evidence. JPEG, lossy WebP and GIF get the structural check only (data after the end marker): coefficient-domain tools such as steghide, OutGuess and F5 are not detected.
- A pixel hit from one estimator on a dithered screen capture (for example a dark terminal) carries a caution in the Verdict tab: dithering leaves the same ±1 pattern as LSB hiding.
- Themes: Dark, Light (good on projectors) and Night shift.
</details>

## 🔁 Reproduce the evaluation

```bash
netsteg experiment --covers ~/BOSSbase_1.01 --name bossbase                              # RQ2, RQ3, RQ5
netsteg experiment --covers ~/BOSSbase_1.01 --test-covers ~/RAISE --name raise            # RQ4
netsteg experiment --covers ~/BOSSbase_1.01 --test-covers ~/RAISE --calib-covers ~/RAISE --name raise-recal
netsteg carving-eval --name carving                                                       # RQ1
```

Download sources and the full runbook: [docs/dataset_acquisition.md](docs/dataset_acquisition.md). Results land in `results/<name>/` and appear on the portal's **Evaluation** page.

Other commands: `netsteg triage <pcap>` runs the pipeline without the portal; `netsteg intake` and `netsteg verify` hash a capture into custody and re-check it; `netsteg --help` lists the rest.

**Explore the code:** open the folder in VS Code, accept the recommended extensions and start the CodeTour *NetSteg: follow one image from capture to report* (22 stops). Press **F5** → *Triage the demo capture* to step through it with real data.

## 👥 Team

| | Member | Workstream | Owns |
|:-:|---|---|---|
| 🟢 | **Victor Manyenga** | WS1 · Network forensics and extraction | [`extraction/`](src/netsteg/extraction) |
| 🟣 | **Natasha Ruziwa** | WS2 · Dataset and laboratory | [`dataset/`](src/netsteg/dataset) · [`lab/`](lab) |
| 🟠 | **Owen Chokoza** | WS3 · Structural and classical detection | [`detection/structural.py`](src/netsteg/detection/structural.py) · [`classical.py`](src/netsteg/detection/classical.py) |
| 🔴 | **Shiella Muvengwi** | WS4 · Modelling and score fusion | [`detection/ml.py`](src/netsteg/detection/ml.py) · [`scoring/`](src/netsteg/scoring) |
| 🔵 | **Audrey Gideon** | WS5 · Evaluation and validation | [`evaluation/`](src/netsteg/evaluation) |
| 🟦 | **Bridget Tapera** | WS6 · Integration, QA and reporting | [`cli.py`](src/netsteg/cli.py) · [`reporter.py`](src/netsteg/reporter.py) · CI |

<details>
<summary><b>📁 Repository layout</b></summary>

```
src/netsteg/
  extraction/      capture → reassembled streams → carved, hashed PNGs
  detection/       structural.py · classical.py · ml.py
  scoring/         operating points, fusion (rule 2b), tiers
  demo/            `netsteg demo`: capture builder + end-to-end run
  dataset/         cover import, stego generation, splits
  evaluation/      metrics and confidence intervals
  reporter.py      HTML/CSV triage report
  scan_server.py   the scan portal · auth.py accounts, MFA, audit chain
  experiment.py    BOSSbase / RAISE evaluation · carving_eval.py RQ1
  cli.py           the `netsteg` command
docs/              user_guide.md · accuracy.md · architecture.md · demo.md · dataset_acquisition.md · interfaces.md
  project/         charter, project plan, proposal and planning prompt
tests/             pytest suite, run by CI on every pull request
data/              local only: covers, stego, captures (never committed)
```
</details>

<details>
<summary><b>🤝 Contributing</b></summary>

- One branch per task, for example `ws1/T-017-http-export`
- Every pull request needs passing tests and one teammate review
- Never commit datasets, captures, models or API keys
- Full rules in [CONTRIBUTING.md](CONTRIBUTING.md); changes are listed in [CHANGELOG.md](CHANGELOG.md)
</details>

## 🛡️ Ethics and evidence integrity

- All traffic is generated in an **isolated lab or written synthetically**; no third-party or production traffic is captured.
- Only **public research datasets** are used, under their licences; this repository ships generation scripts, **not images**.
- Payloads are **random bytes** or harmless sample text; no live malware is handled.
- Captures are **hashed (SHA-256) at intake and never modified**, following NIST SP 800-86.

## 📄 License

NetSteg-Triage is released under the [MIT License](LICENSE), © 2026 NetSteg-Triage contributors (M.S. Cybersecurity Capstone, Group 6). The datasets it is evaluated on keep their own licences.

---

<p align="center">
  <img src="docs/assets/logo.svg" width="56" alt="NetSteg-Triage logo"><br>
  <sub>Katz School of Science and Health · Yeshiva University · Fall 2026</sub>
</p>
