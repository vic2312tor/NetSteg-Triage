"""Folder sweeps over hostile folders: FIFOs, sockets, devices and symlinks.

The sweep opened every name ending in .png (or another image suffix) with a plain
``open()``. A FIFO named ``x.png`` with no writer blocks that call forever, so the
sweep never finished (and no other sweep could start); a device such as
``/dev/zero`` behind a symlink never ends. Symlinked files were followed wherever
they pointed, so a link in the chosen folder could pull ``/etc/passwd`` or a
picture from anywhere on the disk into the case.

Now only regular files are opened (``os.lstat`` + ``S_ISREG``, opened with
``O_NONBLOCK`` where the OS has it and checked again on the open descriptor), a
symlink is followed only when its target is inside the chosen folder, and every
skipped item is listed in the sweep summary with the reason.

The sweep runs in a budgeted child process: a hang shows up as "still running",
not as a stuck test run.
"""
import os
import sys

import pytest

from _budget import run_in_budget

SWEEP = """
import io, os, time
from pathlib import Path
import numpy as np
from PIL import Image
from netsteg.scan_server import ScanSession

def photo(seed):
    rng = np.random.default_rng(seed)
    a = (np.linspace(0, 200, 96)[None, :, None] + rng.normal(0, 8, (96, 96, 3))).clip(0, 255).astype("uint8")
    b = io.BytesIO(); Image.fromarray(a).save(b, "PNG"); return b.getvalue()

root, outside = Path(ROOT), Path(OUTSIDE)
(root / "a.png").write_bytes(photo(1))
(outside / "elsewhere.png").write_bytes(photo(2))
os.symlink("/etc/passwd", root / "passwd.png")
os.symlink(outside / "elsewhere.png", root / "elsewhere.png")
os.symlink(root / "a.png", root / "inside.png")              # a link inside the folder is fine
if hasattr(os, "mkfifo"):
    os.mkfifo(root / "fifo.png")                             # no writer: open() blocks forever
s = ScanSession(Path(SESSION))
s.sweep_start(str(root), "quick")
for _ in range(120):
    if not s.sweep_state["running"]:
        break
    time.sleep(0.05)
st = s.sweep_state
result = {"running": st["running"], "scanned": st["scanned"], "duplicates": st["duplicates"],
          "skipped": st.get("skipped"), "skipped_special": st.get("skipped_special"),
          "files": sorted(a["filename"] for a in s.artifacts),
          "sources": sorted(a.get("source_path", "") for a in s.artifacts)}
"""


@pytest.mark.skipif(sys.platform == "win32" or not hasattr(os, "mkfifo"), reason="needs FIFOs and symlinks")
def test_sweep_skips_fifo_and_symlinks_out_of_the_folder(tmp_path):
    root, outside, session = tmp_path / "swept", tmp_path / "outside", tmp_path / "session"
    root.mkdir()
    outside.mkdir()
    res = run_in_budget(f"ROOT, OUTSIDE, SESSION = {str(root)!r}, {str(outside)!r}, {str(session)!r}\n" + SWEEP)
    assert not res["running"], "the sweep hung on a FIFO"
    assert res["files"] == ["a.png"], res
    assert res["scanned"] == 2 and res["duplicates"] == 1, res      # a.png, and inside.png (same bytes)
    assert not any("outside" in p or p == "/etc/passwd" for p in res["sources"]), res["sources"]
    skipped = {os.path.basename(x["path"]): x["reason"] for x in res["skipped"]}
    assert skipped == {"fifo.png": "not a regular file (FIFO)",
                       "passwd.png": "symlink to outside the folder",
                       "elsewhere.png": "symlink to outside the folder"}, res["skipped"]
    assert res["skipped_special"] == 3
