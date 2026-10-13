#!/bin/sh
# Optional network impairment (Tier 3, condition C4), e.g. NETEM="loss 1%" or "loss 5% reorder 25% delay 10ms"
set -e
if [ -n "$NETEM" ]; then
  tc qdisc add dev eth0 root netem $NETEM
  echo "netem applied: $NETEM"
fi
exec python /app/send_traffic.py "$@"
