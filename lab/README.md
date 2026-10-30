# Traffic lab (task T-012)

A small, isolated network in Docker that sends our test images over **web (HTTP)** and **email (SMTP)** and records every packet. The recording (PCAP) is the evidence the extractor works on.

```
 client  ──HTTP──▶  web   (nginx)        10.66.0.10
   │     ──SMTP──▶  smtp  (mail server)  10.66.0.11
   └── capture (tcpdump) records everything the client sends and receives
```

The network is cut off from the internet (`internal: true`), so nothing leaves your laptop.

## One-time setup (Mac)

1. Install **Docker Desktop** for Mac (Apple chip): https://www.docker.com/products/docker-desktop/ and open it once.
2. Install Python packages: `pip3 install pillow`
3. Optional, for checking runs: `brew install --cask wireshark` (gives you `tshark`).

## Run a capture

From the project folder:

```bash
python3 lab/make_sample_images.py      # 40 test images + manifest (until WS2's dataset is ready)
./lab/run_lab.sh                       # builds the lab, sends every image, records the traffic
```

Results land in `data/lab_runs/<run_id>/`:

| File | What it is |
|---|---|
| `capture.pcap` | The recording: our evidence |
| `capture.pcap.sha256` | Its fingerprint, taken right after capture |
| `transfer_log.csv` | One row per image: protocol, time, ok or failed |
| `mail/` | What the mail server received |
| `run_info.json` | Settings, hashes and tool versions for reproducibility |

## Check a capture

```bash
python3 lab/verify_run.py data/lab_runs/<run_id> --manifest data/samples/manifest.csv
```

It prints how many sent images tshark can recover byte-exact, for example `total: 40/40 (100.0%)`.

## Options

| Want to… | Command |
|---|---|
| Add 1% packet loss (Tier 3) | `NETEM="loss 1%" ./lab/run_lab.sh` |
| Loss plus reordering | `NETEM="loss 5% reorder 25% delay 10ms" ./lab/run_lab.sh` |
| Use WS2's real dataset | `IMAGES_DIR=../data/stego MANIFEST=../data/manifest.csv ./lab/run_lab.sh` |
| More gzip + chunked web transfers | edit `--gzip-share` in `client/send_traffic.py` (default 25%) |

## What is tested

Verified in a non-Docker run of the same scripts (60 images, local servers, tcpdump): **60/60 recovered byte-exact** by tshark, including 10 gzip + chunked web transfers and the images with bytes hidden after IEND.

## Design note

The proposal planned two VirtualBox VMs. We use Docker containers instead: they give the same isolated client/server network, run on Apple-chip Macs, and every teammate gets an identical lab with one command. The proposal allows tool changes when logged with a reason; this is that log entry.

## Task T-014: first capture set and evidence intake

Record the two Tier 1 conditions, then take each recording into custody.

```bash
pip3 install -e .                                        # once: installs the `netsteg` command

RUN_ID=C1_baseline GZIP_SHARE=0 bash lab/run_lab.sh      # C1: plain web + email
RUN_ID=C2_encoded  GZIP_SHARE=1 bash lab/run_lab.sh      # C2: every web image gzip + chunked

netsteg intake data/lab_runs/C1_baseline/capture.pcap --case C1_baseline
netsteg intake data/lab_runs/C2_encoded/capture.pcap  --case C2_encoded
```

`netsteg intake` does what a forensic examiner does before analysis:

1. Hashes the recording and checks it against the fingerprint taken at capture (`capture.pcap.sha256`). A mismatch stops everything.
2. Copies it into `evidence/<case>/<hash>/` and confirms the copy is identical.
3. Makes the copy **read-only**, so nothing later can change it.
4. Reads packet count, link type and first/last packet time.
5. Writes `intake.json` and adds a line to `evidence/custody_log.jsonl` (who, when, which hash).

Check later that nothing changed: `netsteg verify evidence/C1_baseline/<hash>/intake.json`
