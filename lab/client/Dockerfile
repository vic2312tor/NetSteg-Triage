FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY send_traffic.py entrypoint.sh /app/
ENTRYPOINT ["/app/entrypoint.sh"]
