<p align="center">
  <img src="docs/assets/banner.svg" alt="NetSteg-Triage: find the hidden payload before it finds you" width="100%">
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%2B-0B1F3A?style=for-the-badge&logo=python&logoColor=white">
  <img alt="Status" src="https://img.shields.io/badge/status-in%20development-14B8A6?style=for-the-badge">
  <img alt="Submission" src="https://img.shields.io/badge/submission-30%20Nov%202026-F59E0B?style=for-the-badge">
  <img alt="Capstone" src="https://img.shields.io/badge/M.S.%20Cybersecurity-Capstone%20%C2%B7%20Group%206-7C3AED?style=for-the-badge">
</p>

<p align="center">
  <a href="#-the-problem">Problem</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-research-questions">Research questions</a> ·
  <a href="#-team">Team</a> ·
  <a href="#-roadmap">Roadmap</a> ·
  <a href="#-project-dashboard">Dashboard</a> ·
  <a href="#-getting-started">Getting started</a>
</p>

---

**NetSteg-Triage** turns a packet capture into a **ranked, hash-verified list of PNG images most likely to carry hidden data**, so an investigator reviews the top of the list instead of every image.

> [!NOTE]
> The tool does not prove an image is malicious. It measures how well automated triage focuses scarce investigator time.

## 🎯 The problem

Attackers hide payloads inside ordinary-looking images because images are everywhere on a network and rarely inspected. MITRE ATT&CK tracks this as **T1027.003** (Steganography) and **T1001.002** (Data Obfuscation: Steganography), and it has been used in real campaigns such as **Stegoloader** and the **Worok** group's PNGLoad.

After an incident, an investigator may hold a PCAP containing thousands of images. Tools such as Zeek and NetworkMiner can extract them, but they don't say **which ones deserve a closer look**. NetSteg-Triage fills that gap.

## ⚙️ How it works

```mermaid
flowchart LR
    A[(PCAP evidence<br/>SHA-256 at intake)] --> B[Extraction<br/>HTTP · SMTP<br/>TCP reassembly + carving]
    B --> C{{Carved PNGs<br/>+ provenance}}
    C --> L1[Layer 1<br/>Structural validator]
    C --> L2[Layer 2<br/>Chi-square · RS · SPA]
    C --> L3[Layer 3<br/>ML on SPAM features]
    L1 --> F[Fused suspicion score]
    L2 --> F
    L3 --> F
    F --> R[/Ranked HTML + CSV<br/>triage report/]

    style A fill:#0B1F3A,color:#fff,stroke:#14B8A6
    style R fill:#14B8A6,color:#fff,stroke:#0B1F3A
    style F fill:#F59E0B,color:#0B1F3A,stroke:#0B1F3A
```

Each image is scored by **three independent layers**, so a payload that slips past the pixel-based classifier can still be caught by the structural or classical checks.

| Layer | What it catches | Why it matters |
|---|---|---|
| **1 · Structural** | Data after `IEND`, private chunks, oversized text chunks, CRC errors | Cheap, explainable, catches tools that append payloads |
| **2 · Classical LSB** | Chi-square, RS analysis, Sample Pair Analysis | Proven detectors that estimate the payload size |
| **3 · Machine learning** | Noise-residual (SPAM) features with scikit-learn | Detects low-payload pixel embedding |

## 🔬 Research questions

| | Question | Headline measure |
|---|---|---|
| **RQ1** | How reliably can PNGs be recovered byte-exact from PCAP? | ≥ 95% byte-exact recovery |
| **RQ2** | Which features detect which embedding methods and payload rates? | ROC-AUC per method and bpp |
| **RQ3** | Does a layered detector beat a single model? | Detection rate at **1% false-positive rate** |
| **RQ4** | How much does performance drop on unseen image sources? | AUC drop under cover-source mismatch |
| **RQ5** | How much manual review does ranking save? | % of stego found in the top 10% at 1:100 prevalence |

## 👥 Team

| | Member | Workstream | Owns |
|:-:|---|---|---|
| 🟢 | **Victor Manyenga** | WS1 · Network forensics and extraction | [`extraction/`](src/netsteg/extraction) |
| 🟣 | **Natasha Ruziwa** | WS2 · Dataset and laboratory | [`lab/`](src/netsteg/lab) |
| 🟠 | **Owen Chokoza** | WS3 · Structural and classical detection | [`detection/structural.py`](src/netsteg/detection/structural.py) · [`classical.py`](src/netsteg/detection/classical.py) |
| 🔴 | **Shiella Muvengwi** | WS4 · Modelling and score fusion | [`detection/ml.py`](src/netsteg/detection/ml.py) · [`scoring/`](src/netsteg/scoring) |
| 🔵 | **Audrey Gideon** | WS5 · Evaluation and validation | [`evaluation/`](src/netsteg/evaluation) |
| 🟦 | **Bridget Tapera** | WS6 · Integration, QA and reporting | [`cli.py`](src/netsteg/cli.py) · [`reporting/`](src/netsteg/reporting) · CI |

## 🗺️ Roadmap

```mermaid
gantt
    title NetSteg-Triage · 12 Oct → 30 Nov 2026
    dateFormat YYYY-MM-DD
    axisFormat %d %b
    section Plan
    Mobilisation and baseline        :p1, 2026-10-12, 5d
    M1 Baseline approved             :milestone, 2026-10-16, 0d
    section Build
    Lab and dataset                  :p2, 2026-10-17, 11d
    M2 Data foundation               :milestone, 2026-10-27, 0d
    MVP pipeline                     :p3, 2026-10-24, 11d
    M3 End-to-end prototype          :milestone, 2026-11-03, 0d
    Feature build                    :p4, 2026-11-04, 9d
    M4 Feature freeze                :milestone, 2026-11-12, 0d
    section Prove
    Evaluation                       :p5, 2026-11-13, 8d
    M5 Evaluation complete           :milestone, 2026-11-20, 0d
    Report, demo and presentation    :p6, 2026-11-21, 10d
    M6 Final submission              :milestone, 2026-11-30, 0d
```

| Tier | Scope |
|---|---|
| 🟩 **Tier 1 · MVP** | HTTP + SMTP extraction, Layers 1–2, transparent fused score, RQ1/RQ3/RQ5, HTML/CSV report, demo |
| 🟨 **Tier 2 · Target** | Layer 3 classifier, score calibration, RQ2 and RQ4 |
| ⬜ **Tier 3 · Stretch** | SMB/FTP, decrypted HTTPS, network impairment runs, Zeek/NetworkMiner comparison |

## 📊 Project dashboard

The live tracker is [`docs/planning/NetSteg_Group6_Capstone_Dashboard.xlsx`](docs/planning/NetSteg_Group6_Capstone_Dashboard.xlsx). Update the **Tasks** sheet and everything else recalculates.

<table>
  <tr>
    <td width="50%" align="center"><b>Command center</b><br><img src="docs/assets/dashboard-preview.png" alt="Dashboard preview"></td>
    <td width="50%" align="center"><b>Task tree: who owns what</b><br><img src="docs/assets/task-tree-preview.png" alt="Task tree preview"></td>
  </tr>
</table>

<sub>Previews show sample progress for illustration.</sub>

## 🚀 Getting started

```bash
git clone https://github.com/vic2312tor/NetSteg-Triage.git
cd NetSteg-Triage
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
netsteg --help
```

> [!IMPORTANT]
> Install **tshark** (part of Wireshark) separately for the extraction stage.

### ▶️ See it work in one command

```bash
pip install -e ".[demo]"     # adds scikit-image for the built-in sample photos
netsteg demo                 # about 45 s the first time, a few seconds after that
```

`netsteg demo` trains Layer 3, sets each layer's threshold at 1% false positives
on clean photos, writes a capture of HTTP downloads and uploads, SMTP mail, FTP
and SMB transfers carrying 16 PNGs (9 with hidden data), triages it and prints
each image's rank against the ground truth. Training, threshold and capture
photos are three separate sets, so nothing is scored on images it was tuned on.
Use `--covers DIR` for your own photos (e.g. a BOSSbase subset) and `--fresh` to
rebuild. Outputs land in `demo_run/`; the HTML report is `demo_run/triage/report.html`.
**Accuracy:** measured on 1,320 held-out images, chi-square and the ML model only count
when RS or SPA agree (fusion rule 2b). That cut clean images flagged High from 10% to
under 1%. Method, results and what did not work: [docs/accuracy.md](docs/accuracy.md).
Re-run it with `python lab/accuracy/benchmark.py`.

**Explore the code in VS Code:** open the project folder in Visual Studio Code and accept
the recommended extensions (Python, Python Debugger, CodeTour). Then open the **CodeTour**
panel and start *NetSteg: follow one image from capture to report*: 22 stops that follow
one hidden-data image through extraction, the detection layers, thresholds, fusion and the
report. Press **F5** and pick *Triage the demo capture* to step through the same code with
real data (run `netsteg demo` once first).

**Scan portal:** `netsteg scan` opens a file-analysis portal on this computer: a
landing page with **File / Search / Folder** tabs, and a permanent report for every
file at `/file/<sha256>` with a detection ring (layers flagged out of layers run),
Detection, Details (MD5/SHA-1/SHA-256, PNG structure, provenance), Relations and
History (chain of custody) tabs, Escalate/Dismiss, one-click Rescan to a deeper scan
type, and a JSON export. Search by any hash, artifact ID or file name from the top
bar. **All results** is the ranked dashboard.

**Scan your own files:** `netsteg scan` opens a page on this computer
(http://127.0.0.1:8765) where you drop in PNG images or a `.pcap`/`.pcapng`;
each is scanned by every layer and ranked in the same interactive report. It uses
the model and thresholds from `demo_run/` if you ran the demo (or pass `--model`
and `--thresholds`). Only PNG is analysed; other formats are refused, not converted.

**Scan types:** pick one above the drop zone. **Quick** runs the structural checks
only (instant), **Standard** adds chi-square, RS and SPA, **Deep** adds the ML model
(needs a trained model). Each result is tagged with its type; dropping the same file
again with a deeper type upgrades it in place.

**Sweep this computer:** on the scan page, type a folder (your home folder by default)
and press **Start sweep**: every PNG under it is scanned in the background with the
selected scan type, with live progress and a Cancel button, and high-risk images
rise to the top. System and application folders, hidden folders and images smaller
than 64×64 are skipped unless you tick *Include system & app folders* (they are
mostly icons, which are not evidence and give unreliable pixel statistics). A Deep
sweep of a whole home folder can take a long time; start with Quick or a single
folder such as ~/Downloads. Each sweep is recorded in the **Audit log** tab.

**Themes:** Dark, Light (good on projectors) and Night shift (warm, less blue light)
from the switcher in the top bar; the choice is remembered per browser and follows
the computer's light/dark setting until you pick one.

**Accounts and support:** the sign-in page has **Create an account** for new
analysts (start `netsteg scan --no-signup` to allow only `netsteg users add`). The
**Support** page has a quick guide, FAQ, shortcuts, system info to copy and a link
to report a problem on GitHub.

**Sign-in:** click **Set up sign-in** (top right of the scan page) to create the first account, or add accounts from the terminal. Once one exists, everyone must sign in:

```bash
netsteg users add victor        # prompts for a password (8+ characters)
netsteg users list
netsteg users remove victor     # with no accounts left, the page is open again
```

Passwords are stored only as salted PBKDF2 hashes in `scan_session/users.json`.
Each scan, decision, sign-in and sign-out is written to `scan_session/audit.jsonl`
with the analyst's name, and decisions show who made them and when.

The demo shows the tool working; the project's measured results come from the
evaluation on BOSSbase/RAISE. Run-of-show: [docs/demo.md](docs/demo.md).

<details>
<summary><b>📁 Repository layout</b></summary>

```
docs/
  planning/        proposal · project plan · dashboard · AI planning prompt
  interfaces.md    JSON contracts between modules
  assets/          logo, banner, previews
src/netsteg/
  lab/             dataset + stego generation + traffic scripts
  extraction/      PCAP → carved, hashed PNGs
  detection/       structural.py · classical.py · ml.py
  scoring/         fused suspicion score, thresholds, calibration
  demo/            `netsteg demo`: capture builder + end-to-end run
  reporting/       HTML/CSV triage report
  evaluation/      metrics, confidence intervals, error analysis
  cli.py           `netsteg` command
tests/             pytest suite (runs on every pull request)
data/              local only: covers, stego, pcaps (never committed)
```
</details>

<details>
<summary><b>🤝 How we work</b></summary>

- One branch per task, named after its dashboard ID: `ws1/T-017-http-export`
- Every pull request needs one teammate review and passing tests
- After merge, mark the task **Done** with its **Completed On** date
- Full rules in [CONTRIBUTING.md](CONTRIBUTING.md)
</details>

## 🛡️ Ethics and evidence integrity

- All traffic is generated in an **isolated lab**; no third-party or production traffic is captured.
- Only **public research datasets** are used, under their licences; this repo ships generation scripts, **not images**.
- Payloads are **random bytes**; no live malware is handled.
- PCAPs are **hashed (SHA-256) at intake and never modified**, following NIST SP 800-86.

---

<p align="center">
  <img src="docs/assets/logo.svg" width="56" alt="NetSteg-Triage logo"><br>
  <sub>Katz School of Science and Health · Yeshiva University · Fall 2026</sub>
</p>

## Forensic views and case report

Each file page in `netsteg scan` has, besides the Verdict and Detection tabs:

* **Visual**: a map of the PNG's chunks sized by bytes (data after IEND in red), a bit-plane
  viewer for any channel and bit, the lowest-bit noise per channel, and the pixel-value
  pair histogram the chi-square test reads.
* **Payload**: every region that could carry data (bytes after IEND, suspicious and text
  chunks, a sequential LSB read), identified by magic bytes and entropy, with ZIP contents,
  base64 decoding, a hex view and a download (each download is audited).
* **MITRE ATT&CK** on the Verdict tab: T1027.003 for any Medium or High finding, plus
  T1048.003 when the image left the network or T1001.002 when it came in.

**Case report** (`/case`, in the top bar) is a printable summary of the session for the
case file: counts, every Medium/High or reviewed file with hashes, flow, technique, ATT&CK
and the analyst's decision, the method, the audit trail and signature lines.

## Investigation features

* **Network view** (`/network`): hosts from carved traffic, your network (RFC 1918) on the left
  and the internet on the right. Image flows are coloured by suspicion; flagged images leaving
  the network (possible exfiltration) and coming in are counted separately. Click a flow to
  list its images.
* **Limits tab** on each file: hides random data in *that* image at rates from 0.02 to 0.8
  bits per value with LSB replacement and LSB matching, re-runs the pixel layers and plots
  the suspicion. It shows the smallest payload the tool would flag in an image like this one.
* **Evaluation page** (`/evaluation`): the five research questions with what has been measured,
  the detection heatmap, the effect of rule 2b, the operating points in use, live session figures
  and the ideas tried and dropped. Figures come from `src/netsteg/findings.py`; keep it in step
  with `docs/accuracy.md`.
* **Tamper-evident audit log**: every `audit.jsonl` entry stores the SHA-256 of the entry before
  it. `/api/audit/verify` and the case report recompute the chain, and name the first line that
  was edited, deleted or reordered.

## Menus and accounts

* **App menu**: click the NetSteg logo (top left) for Scan, All results, Network view, Case report,
  Evaluation, Support and the source code.
* **Account menu**: click your name (top right) for Manage account, Change password, Add MFA,
  My activity and Sign out.
* **Manage account** (`/account`): profile, password change (signs out your other sessions), your
  latest audit entries, and **two-factor sign-in (MFA)**:
  1. *Add MFA* shows a QR code and a setup key for any authenticator app (TOTP, RFC 6238).
  2. Enter the 6-digit code to switch it on; you get 8 single-use recovery codes (stored only as hashes).
  3. From then on, sign-in asks for a code after the password. Used codes cannot be replayed.
* Lost phone and recovery codes: an administrator runs `netsteg users reset-mfa <name>`.

## NetSteg Assistant

A chat helper on every page (**Ask NetSteg**, bottom right, or Ctrl/⌘ + J). It is **offline**:
no AI service and no internet. Questions are matched to intents and every answer is built from
this session's evidence (triage, verdicts, carved payloads, network flows, audit chain) or from
the measured results in `src/netsteg/findings.py`, so each answer can be traced to data.

Try: *What did you find?* · *What should I look at first?* · *Did anything leave the network?* ·
*Why is scan_0007 flagged?* · *What is hidden in #3?* · *What is rule 2b?* · *How accurate is this?* ·
*How do I add MFA?* On a file page, *this* means that file. Questions are logged to the audit
trail by intent only, not by text.

### AI mode (optional, open-weight models)

For fuller, conversational answers the assistant can use an open-weight model through any
OpenAI-compatible API. It stays **off** unless you start the server with `--ai`:

```bash
export GROQ_API_KEY=gsk_...                 # free key from console.groq.com (never commit it)
netsteg scan --ai groq                       # openai/gpt-oss-120b on Groq
netsteg scan --ai groq --ai-redact           # mask IP addresses and file names before sending
netsteg scan --ai ollama                     # fully private: a model on this Mac (ollama pull llama3.1)
netsteg scan --ai openrouter --ai-model <model>    # or huggingface, or --ai-url for any compatible service
```

How it stays trustworthy:

* The offline engine still finds the evidence; the model only gets that text and is told to answer
  from it alone. Evidence links come from NetSteg, never from the model.
* Only text leaves the computer (question, file names, scores, findings, flow addresses). Never
  images, payload bytes, the audit log or account data. `--ai-redact` masks names and addresses too.
* The assistant shows which model answered and where it runs; an **AI** switch in its header turns
  it off per browser. Any error or timeout falls back to the offline answer.
* Each question is audited with its mode (and the AI host), not its text.

## Evaluate on BOSSbase

Download BOSSbase 1.01 from the Binghamton DDE lab (dde.binghamton.edu → Downloads), unzip it,
then run `netsteg experiment --covers <unzipped folder> --name bossbase`. See
`docs/dataset_acquisition.md` for the full runbook and the RAISE (RQ4) variant.

