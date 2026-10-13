FROM python:3.12-slim
RUN pip install --no-cache-dir aiosmtpd==1.4.6
COPY smtp_server.py /app/smtp_server.py
CMD ["python", "-u", "/app/smtp_server.py"]
