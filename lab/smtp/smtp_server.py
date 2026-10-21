"""Lab mail server: accepts every message on port 25 and saves it as a .eml file.

The saved copies let us confirm what the server actually received.
"""
import os
import time
from pathlib import Path

from aiosmtpd.controller import Controller

OUT = Path(os.environ.get("MAIL_DIR", "/mail"))


class SaveHandler:
    count = 0

    async def handle_DATA(self, server, session, envelope):
        SaveHandler.count += 1
        path = OUT / f"{SaveHandler.count:05d}.eml"
        path.write_bytes(envelope.original_content or envelope.content)
        return "250 Message accepted"


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    port = int(os.environ.get("SMTP_PORT", "25"))
    controller = Controller(SaveHandler(), hostname="0.0.0.0", port=port)
    controller.start()
    print(f"Lab SMTP server listening on {port}, saving to {OUT}", flush=True)
    while True:
        time.sleep(3600)
