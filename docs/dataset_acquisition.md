# Dataset acquisition (WS2 — tasks T-007, T-008)

The real cover images are **not** stored in this repository (see `CONTRIBUTING.md`:
no datasets committed). They are downloaded once on a real machine, converted to
fixed-size PNG covers with `netsteg.dataset`, and then the stego dataset and
manifest are built with the same tool.

This page is the reproducible runbook. Record the download date and the SHA-256
of each archive in the decision log.

> **No network in CI / cloud:** the downloads below must run on a machine with
> internet access (e.g. your laptop). The automated environment cannot reach the
> dataset hosts.

---

## RQ1: `netsteg carving-eval`

No download needed: `netsteg carving-eval --name carving` builds 20 captures, impairs them and
scores byte-exact recovery (about 20 seconds). Results in `results/carving/`.

## One command: `netsteg experiment`

After downloading and unzipping BOSSbase (below), the whole evaluation is one command:

```bash
netsteg experiment --covers ~/Downloads/BOSSbase_1.01 --name bossbase            # ~10–20 min on a laptop
netsteg experiment --covers ~/Downloads/BOSSbase_1.01 --name bossbase-quick --quick   # ~2 min check
netsteg experiment --covers ~/data/BOSSbase_1.01 --test-covers ~/data/RAISE --colour --name boss-to-raise  # RQ4
```

It converts 1,000 covers (sorted order, centre crop 512 px, grayscale), splits them by
cover 50/20/30 into Layer-3 training, threshold calibration and test, builds 11 versions
of each test cover (clean, 9 pixel-stego, 1 structural), runs every layer and writes
`results/<name>/summary.json`, `summary.md` and `roc.png` with RQ2, RQ3 (single layers vs
fusion, with 95% bootstrap CIs) and RQ5 (top-10% recall at 1:100 and 1:1,000). The
Evaluation page of `netsteg scan` shows every result it finds under `results/`.
Only lightweight text/JSON summaries (`results/*/summary.json`, `results/*/summary.md`, and `results/bench-*.json`) are committed to git; images, working folders, plots, and trained models stay git-ignored.

## T-007 — BOSSbase 1.01 (grayscale training covers, target 1,000)

BOSSbase 1.01 is 10,000 grayscale 512×512 `.pgm` images, the standard
spatial-domain steganalysis cover set.

1. Download `BOSSbase_1.01.zip` (~4 GB) from the Binghamton DDE lab mirror
   (`dde.binghamton.edu` → Downloads → Image Databases) or any established
   academic mirror. Verify the archive hash and note it in the decision log.
2. Unzip to a working folder, e.g. `raw/BOSSbase_1.01/` (not inside the repo).
3. Select and normalise 1,000 covers to PNG:

   ```bash
   python -m netsteg.dataset covers \
     --src raw/BOSSbase_1.01 \
     --out data/covers_boss \
     --source BOSSbase-1.01 \
     --count 1000 --size 512 --grayscale
   ```

   Covers are taken in sorted filename order, so the selection is deterministic.

---

## T-008 — RAISE (held-out colour covers, different source)

RAISE is a set of high-resolution RAW/TIFF photographs. It is the **different
source** used for the cover-source-mismatch experiment (RQ4): the model trains on
BOSSbase and is tested on RAISE so we can see whether detection holds up on
images from a camera pipeline it never saw.

1. Download a RAISE subset (e.g. RAISE-1k) from the RAISE project page
   (`loki.disi.unitn.it/RAISE`). Convert RAW to TIFF/PNG with your preferred tool
   if needed. Verify and record the hash.
2. Normalise to colour PNG covers:

   ```bash
   python -m netsteg.dataset covers \
     --src raw/RAISE_subset \
     --out data/covers_raise \
     --source RAISE-1k \
     --count 500 --size 512     # (no --grayscale: keep RGB)
   ```

---

## Build the labelled dataset + manifest (T-011)

Once covers exist, embed the stego versions and write the manifest:

```bash
python -m netsteg.dataset build \
  --covers data/covers_boss \
  --out data/dataset \
  --source BOSSbase-1.01 \
  --methods lsb_replacement lsb_matching multibit_lsb \
  --bpp 0.1 0.2 0.4 \
  --seed 1337 --test-fraction 0.3
```

Outputs in `data/dataset/`: `images/`, `manifest.csv`, `manifest.jsonl`,
`dataset_summary.json`. The manifest follows `docs/interfaces.md` §1 and is the
single source of truth for WS3/WS4/WS5. Covers and all their stego children share
one train/test split (checked automatically).

---

## Interim data (use now, replace before final results)

Until BOSSbase/RAISE are downloaded, generate stand-in covers so the pipeline and
evaluation can run end to end:

```bash
python -m netsteg.dataset interim --out data/covers_interim --count 200 --size 256 --grayscale
python -m netsteg.dataset build   --covers data/covers_interim --out data/dataset_interim --source interim-synthetic
```

These are procedural textures, **not** photographs; every row is stamped
`source = interim-synthetic`. Any numbers produced on them are provisional and
must be regenerated on BOSSbase (and RAISE for RQ4) before the final report.
