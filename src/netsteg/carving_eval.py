"""RQ1: how reliably are PNGs recovered byte-exact from captures, with and without impairment?

    netsteg carving-eval --name carving            # ~2-5 min on a laptop

Builds ``reps`` demo captures (16 PNGs each over HTTP, an HTTP upload, SMTP, FTP and SMB,
different photos and seeds), then for each impairment condition rewrites every capture:

* **capture loss**: each TCP segment that carries data is dropped with probability ``p``,
  as when a sensor or SPAN port drops packets (the bytes never reach the evidence);
* **reordering**: a data segment is swapped with the next one with probability ``r``.

Every impaired capture is extracted twice: the full protocol-aware path (with the
signature carver as fallback) and signature carving alone, the comparison H1 names.
A sent image counts as recovered only if a carved file has exactly its SHA-256.
Writes ``<out>/summary.json`` and ``summary.md``.
"""
from __future__ import annotations

import json
import shutil
import tempfile
import time
from collections import defaultdict
from pathlib import Path

import numpy as np

LOSS = (0.0, 0.001, 0.005, 0.01, 0.02, 0.05)
REORDER = (0.05, 0.2)
PROTO_LABEL = {"http": "HTTP download", "http-upload": "HTTP upload", "smtp": "SMTP attachment",
               "ftp": "FTP transfer", "smb": "SMB2 read"}


def _log(msg: str) -> None:
    print(msg, flush=True)


def impair(src: Path, dst: Path, loss: float = 0.0, reorder: float = 0.0, seed: int = 0) -> dict:
    """Copy a pcap, dropping or swapping TCP segments that carry data. Handshakes and FINs stay."""
    import dpkt

    rng = np.random.default_rng(seed)
    frames, kept, dropped, swapped = [], 0, 0, 0
    with open(src, "rb") as f:
        for ts, buf in dpkt.pcap.Reader(f):
            frames.append((ts, buf))
    out = []
    for ts, buf in frames:
        try:
            tcp = dpkt.ethernet.Ethernet(buf).data.data
            data = isinstance(tcp, dpkt.tcp.TCP) and len(tcp.data) > 0
        except Exception:
            data = False
        if data and loss and rng.random() < loss:
            dropped += 1
            continue
        out.append((ts, buf, data))
    if reorder:
        i = 0
        while i < len(out) - 1:
            if out[i][2] and out[i + 1][2] and rng.random() < reorder:
                a, b = out[i], out[i + 1]
                out[i], out[i + 1] = (a[0], b[1], True), (b[0], a[1], True)   # keep timestamps rising
                swapped += 1
                i += 2
                continue
            i += 1
    with open(dst, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, buf, _ in out:
            w.writepkt(buf, ts)
            kept += 1
    return {"frames": len(frames), "kept": kept, "dropped": dropped, "swapped": swapped}


def _recovered(records: list[dict]) -> set[str]:
    return {r["sha256"] for r in records if r.get("sha256") and r.get("status") == "complete"}


def run_carving_eval(out: str | Path, *, reps: int = 20, loss=LOSS, reorder=REORDER, seed: int = 2026,
                     log=_log) -> dict:
    from netsteg import __version__
    from netsteg.demo import run as demo
    from netsteg.extraction.artifacts import carve_only, extract_pngs

    t_start = time.time()
    out = Path(out)
    work = out / "work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    (work / ".netsteg-generated").write_text("Made by netsteg carving-eval.\n")

    log(f"NetSteg carving evaluation: {reps} captures x 16 PNGs")
    caps = []
    for k in range(reps):
        d = work / f"cap{k:02d}"
        d.mkdir()
        pcap, truth = demo.build_capture(d, seed=seed + k, log=lambda m: None)
        import csv
        rows = list(csv.DictReader(Path(truth).read_text(encoding="utf-8").splitlines()))
        caps.append((pcap, [(r["sha256"], r["protocol"]) for r in rows]))
    n_images = sum(len(t) for _, t in caps)
    by_proto_total = defaultdict(int)
    for _, truth in caps:
        for _, p in truth:
            by_proto_total[p] += 1
    log(f"  {n_images} images: " + ", ".join(f"{by_proto_total[p]} {p}" for p in PROTO_LABEL if by_proto_total[p]))

    conditions = [("loss", p, 0.0) for p in loss] + [("reorder", 0.0, r) for r in reorder]
    results = []
    for kind, p, r in conditions:
        found = {"protocol-aware": defaultdict(int), "carving only": defaultdict(int)}
        dropped = 0
        with tempfile.TemporaryDirectory() as tmp:
            for k, (pcap, truth) in enumerate(caps):
                ip = Path(tmp) / f"c{k}.pcap"
                st = impair(pcap, ip, loss=p, reorder=r, seed=seed * 1000 + k)
                dropped += st["dropped"]
                for label, fn in (("protocol-aware", extract_pngs), ("carving only", carve_only)):
                    o = Path(tmp) / f"o{k}-{label[0]}"
                    try:
                        got = _recovered(fn(ip, o))
                    except Exception:
                        got = set()
                    for sha, proto in truth:
                        if sha in got:
                            found[label][proto] += 1
                    shutil.rmtree(o, ignore_errors=True)
        row = {"condition": kind, "loss": p, "reorder": r, "segments_dropped": dropped}
        for label, f in found.items():
            row[label] = {"total": sum(f.values()) / n_images,
                          "by_protocol": {proto: f[proto] / by_proto_total[proto] for proto in by_proto_total}}
        results.append(row)
        log(f"  {kind:8s} loss {p * 100:4.1f}% reorder {r * 100:4.1f}%: protocol-aware "
            f"{row['protocol-aware']['total'] * 100:5.1f}%  carving only {row['carving only']['total'] * 100:5.1f}%")

    res = {"name": out.name, "version": __version__, "date": time.strftime("%Y-%m-%d"), "seed": seed, "reps": reps,
           "images": n_images, "per_protocol": dict(by_proto_total), "results": results,
           "runtime_s": round(time.time() - t_start, 1)}
    (out / "summary.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    (out / "summary.md").write_text(to_markdown(res), encoding="utf-8")
    log(f"  done in {res['runtime_s'] / 60:.1f} min -> {out / 'summary.md'}")
    return res


def to_markdown(r: dict) -> str:
    pct = lambda x: f"{x * 100:.1f}%"                                     # noqa: E731
    protos = [p for p in PROTO_LABEL if p in r["per_protocol"]]
    mix = ", ".join(str(r["per_protocol"][p]) + " " + PROTO_LABEL[p] for p in protos)
    lines = [f"# NetSteg carving evaluation (RQ1): {r['name']}", "",
             f"NetSteg {r['version']} · {r['date']} · seed {r['seed']} · {r['reps']} captures, {r['images']} PNGs "
             f"({mix}). Byte-exact = same SHA-256.", "",
             "| Condition | Protocol-aware (with carver fallback) | Signature carving only | Segments dropped |",
             "|---|---|---|---|"]
    for x in r["results"]:
        cond = f"capture loss {x['loss'] * 100:g}%" if x["condition"] == "loss" else f"reordering {x['reorder'] * 100:g}%"
        lines.append(f"| {cond} | {pct(x['protocol-aware']['total'])} | {pct(x['carving only']['total'])} | {x['segments_dropped']} |")
    lines += ["", "## Protocol-aware recovery by protocol", "", "| Condition | " + " | ".join(PROTO_LABEL[p] for p in protos) + " |",
              "|---|" + "---|" * len(protos)]
    for x in r["results"]:
        cond = f"loss {x['loss'] * 100:g}%" if x["condition"] == "loss" else f"reorder {x['reorder'] * 100:g}%"
        lines.append(f"| {cond} | " + " | ".join(pct(x['protocol-aware']['by_protocol'][p]) for p in protos) + " |")
    return "\n".join(lines) + "\n"
