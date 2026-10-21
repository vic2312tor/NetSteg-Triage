FROM alpine:3.20
RUN apk add --no-cache tcpdump
# -U: write each packet immediately; -s 0: full packets. Stopped cleanly by run_lab.sh.
ENTRYPOINT ["tcpdump", "-i", "eth0", "-s", "0", "-U", "-w", "/out/capture.pcap"]
