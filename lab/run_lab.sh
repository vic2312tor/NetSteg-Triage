#!/usr/bin/env bash
# One command to run a lab capture.
#
#   ./lab/run_lab.sh                         sample images, normal network
#   NETEM="loss 1%" ./lab/run_lab.sh         with 1% packet loss (Tier 3)
#   GZIP_SHARE=1 ./lab/run_lab.sh            every web image sent gzip + chunked (condition C2)
#   IMAGES_DIR=../data/stego MANIFEST=../data/manifest.csv ./lab/run_lab.sh   WS2 dataset
#
# Output: data/lab_runs/<run_id>/ with capture.pcap, its SHA-256, the transfer log,
# received mail and run_info.json.
set -euo pipefail
cd "$(dirname "$0")"

RUN_ID="${RUN_ID:-run_$(date -u +%Y%m%dT%H%M%SZ)}"
export RUN_DIR="../data/lab_runs/${RUN_ID}"
export IMAGES_DIR="${IMAGES_DIR:-../data/samples/images}"
export MANIFEST="${MANIFEST:-../data/samples/manifest.csv}"
export NETEM="${NETEM:-}"
GZIP_SHARE="${GZIP_SHARE:-0.25}"   # share of web transfers sent gzip + chunked

if [ ! -f "$MANIFEST" ]; then
  echo "No manifest at $MANIFEST. Create sample images first:"
  echo "  python3 lab/make_sample_images.py"
  exit 1
fi

mkdir -p "$RUN_DIR/mail"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "== Run $RUN_ID  (netem: ${NETEM:-none}, gzip share: $GZIP_SHARE)"

docker compose build -q
docker compose up -d web smtp capture
sleep 3   # let tcpdump start before the first packet
docker compose run --rm client \
  --manifest /manifest.csv --images /images --log /out/transfer_log.csv --gzip-share "$GZIP_SHARE"
sleep 2
docker compose stop -t 5 capture   # SIGTERM: tcpdump flushes and closes the file
docker compose down
FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if command -v sha256sum >/dev/null; then HASH="$(sha256sum "$RUN_DIR/capture.pcap" | cut -d' ' -f1)";
else HASH="$(shasum -a 256 "$RUN_DIR/capture.pcap" | cut -d' ' -f1)"; fi
echo "$HASH  capture.pcap" > "$RUN_DIR/capture.pcap.sha256"

MANIFEST_HASH="$( (command -v sha256sum >/dev/null && sha256sum "$MANIFEST" || shasum -a 256 "$MANIFEST") | cut -d' ' -f1)"
cat > "$RUN_DIR/run_info.json" <<EOF
{
  "run_id": "$RUN_ID",
  "started_utc": "$STARTED",
  "finished_utc": "$FINISHED",
  "netem": "${NETEM}",
  "gzip_share": "$GZIP_SHARE",
  "images_dir": "$IMAGES_DIR",
  "manifest": "$MANIFEST",
  "manifest_sha256": "$MANIFEST_HASH",
  "pcap_sha256": "$HASH",
  "docker": "$(docker --version)",
  "host": "$(uname -sm)"
}
EOF
echo "== Done. Evidence in data/lab_runs/$RUN_ID"
echo "   capture.pcap  SHA-256 $HASH"
