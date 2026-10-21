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
