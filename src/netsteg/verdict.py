"""Final verdict for one image: a conclusion and the reasoning behind it.

Turns every layer's result, the thresholds and the fusion rules into what an
analyst would write in a case note: what was found, how strong each piece of
evidence is, how the suspicion score was worked out (with the real numbers), the
likely hiding technique, roughly how much data could be hidden, what the result
does not prove, and what to do next. Used by the scan portal's Verdict tab and the
``/file/<sha256>.json`` export.
"""
from __future__ import annotations

import re

from netsteg.scoring.fusion import (FIRE_THRESHOLD, LAYER_WEIGHTS, STRUCTURAL_FLOOR, TIER_HIGH,
                                    TIER_MEDIUM)
from netsteg.scoring.operating_points import rescale

LAYER_NAMES = {"structural": "Structural check", "chi_square": "Chi-square test", "rs": "RS analysis",
               "spa": "Sample pair analysis", "ml": "ML model"}

_CHUNK_RE = re.compile(r"chunk '(\w{4})' (?:\((\d+) bytes\)|is (\d+) bytes)")


import ipaddress

_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def host_of(endpoint: str | None) -> str:
    """'10.0.0.5:80' -> '10.0.0.5'; '[fe80::1]:80' -> 'fe80::1'."""
    e = (endpoint or "").strip()
    if e.startswith("["):
        return e[1:e.find("]")]
    return e.rsplit(":", 1)[0] if e.count(":") == 1 else e


def is_internal(host: str | None) -> bool | None:
    """RFC 1918 / ULA only: documentation ranges count as outside. None if not an address."""
    try:
        ip = ipaddress.ip_address(host_of(host))
    except ValueError:
        return None
    return any(ip.version == n.version and ip in n for n in _INTERNAL)


def _leaves_network(src: str | None, dst: str | None) -> bool:
    """True when the bytes flowed from an internal address to an external one."""
    return is_internal(src) is True and is_internal(dst) is False


def attack(a: dict, tier: str, structural: bool, pixel: bool) -> list[dict]:
    """MITRE ATT&CK techniques this finding points to (only for Medium or High)."""
    if tier not in ("high", "medium") or not (structural or pixel):
        return []
    url = "https://attack.mitre.org/techniques/"
    out = [{"id": "T1027.003", "name": "Obfuscated Files or Information: Steganography", "tactic": "Defense Evasion",
            "why": "Data is hidden inside an image file to avoid detection.", "url": url + "T1027/003/"}]
    proto, direction = (a.get("protocol") or "").lower(), (a.get("direction") or "").lower()
    outbound = proto == "smtp" or direction in ("upload", "outbound-mail", "write") \
        or (a.get("ftp_command") or "").upper() == "STOR" or _leaves_network(a.get("src"), a.get("dst"))
    if outbound and proto in ("ftp", "smtp", "http"):
        how = {"ftp": "an FTP upload", "smtp": "an outgoing email", "http": "an HTTP upload"}[proto]
        out.append({"id": "T1048.003", "name": "Exfiltration Over Unencrypted Non-C2 Protocol", "tactic": "Exfiltration",
                    "why": f"The image left the network in {how}, carrying the hidden data out.",
                    "url": url + "T1048/003/"})
    elif proto in ("http", "smb", "ftp") and not outbound:
        out.append({"id": "T1001.002", "name": "Data Obfuscation: Steganography", "tactic": "Command and Control",
                    "why": "The image came into the network; hidden data in inbound images can carry commands "
                           "or tools to a compromised host.", "url": url + "T1001/002/"})
    return out


def _pct(x: float | None) -> str:
    return "–" if x is None else f"{x * 100:.1f}%"


def _bytes(n: float) -> str:
    n = int(round(n))
    return f"{n:,} bytes" if n < 1024 else f"{n / 1024:,.1f} KB ({n:,} bytes)"


def build(a: dict, triage: dict, detections: dict, thresholds: dict | None = None,
          channels: int = 3, scan_type: str | None = None) -> dict:
    """Return the verdict for one artifact.

    ``detections`` maps layer -> Detection record (raw scores); ``thresholds`` maps
    layer -> its clean-image threshold (from the operating-points file), if any.
    """
    thresholds = thresholds or {}
    tier = triage.get("tier", "low")
    suspicion = float(triage.get("suspicion") or 0.0)
    fired = list(triage.get("fired_layers", []))
    held = list(triage.get("held_layers", []))
    w, h = a.get("width") or 0, a.get("height") or 0
    samples = w * h * channels
    findings, techniques, steps, caveats = [], [], [], []
    payload_bytes = None

    # ---------------------------------------------------------------- structural
    st = detections.get("structural")
    if st is not None:
        flags = st.get("flags") or []
        expl = st.get("explanation", "")
        trailing = (a.get("validation") or {}).get("trailing_bytes") or 0
        if "data_after_iend" in flags:
            fmt = a.get("source_format") or "PNG"
            marker = "IEND marker that ends every PNG" if fmt == "PNG" else f"end marker of this {fmt} image"
            findings.append({"layer": "structural", "strength": "decisive", "title": "Data hidden after the end of the image",
                             "body": f"{_bytes(trailing)} follow the {marker}. Image viewers stop reading at the end "
                                     "marker, so these bytes are invisible, yet they travel with the file. Appending a "
                                     f"file after the image's end is one of the commonest ways to hide data in a {fmt}."})
            techniques.append("Data appended after the image end (IEND)" if fmt == "PNG" else
                              f"Data appended after the {fmt} end marker")
            payload_bytes = trailing
            steps.append(f"Carve out the appended bytes: they start {trailing:,} bytes from the end of the file "
                         f"(for example `tail -c {trailing} file.png > hidden.bin`), then identify them with `file hidden.bin`.")
        if "private_chunk" in flags or "unknown_chunk" in flags:
            chunks = [(m.group(1), int(m.group(2) or m.group(3))) for m in _CHUNK_RE.finditer(expl)]
            names = ", ".join(f"'{n}' ({s:,} bytes)" for n, s in chunks) or "a non-standard chunk"
            findings.append({"layer": "structural", "strength": "decisive", "title": "Non-standard chunk inside the file",
                             "body": f"The file carries {names}. PNG decoders skip chunks they do not recognise, so a "
                                     "custom chunk can hold arbitrary data without changing the picture. Known harmless "
                                     "chunks (colour profiles, Apple's iDOT, ImageMagick's page chunks) are not flagged."})
            techniques.append("Data stored in a private PNG chunk")
            payload_bytes = (payload_bytes or 0) + sum(s for _, s in chunks)
            steps.append("Dump the flagged chunk's bytes (a PNG chunk viewer such as `pngcheck -v`, or a hex editor at "
                         "the offset in Details) and check whether they decode as base64, compressed or encrypted data.")
        if "thumbnail_trailing_data" in flags:
            m = re.search(r"has ([\d,]+) bytes after its end marker", expl)
            n = int(m.group(1).replace(",", "")) if m else 0
            findings.append({"layer": "structural", "strength": "decisive", "title": "Data hidden after a C2PA thumbnail",
                             "body": f"The file's Content Credentials (C2PA) carry a thumbnail image followed by "
                                     f"{_bytes(n)} after its own end marker. Viewers show the thumbnail and ignore what "
                                     "follows, so the manifest is being used as a hiding place."})
            techniques.append("Data appended after a thumbnail inside the C2PA manifest")
            payload_bytes = (payload_bytes or 0) + n
            steps.append("Extract the manifest's thumbnail (`c2patool file.png --detailed`, or the caBX chunk in Details) "
                         "and identify the bytes after its end marker with `file`.")
        if "idat_trailing_data" in flags:
            m = re.search(r"([\d,]+) bytes after the zlib stream", expl)
            n = int(m.group(1).replace(",", "")) if m else 0
            findings.append({"layer": "structural", "strength": "decisive",
                             "title": "Data hidden inside the compressed image data",
                             "body": ("The pixel data (IDAT) carries " + (f"{_bytes(n)} after the end of its compressed "
                                      "stream" if n else "more rows than the image's height") + ". Decoders stop at "
                                      "the end of the stream and draw only the rows the header declares, so these bytes "
                                      "never show, yet they travel with the file.")})
            techniques.append("Data hidden in the image data (IDAT) beyond the compressed image")
            if n:
                payload_bytes = (payload_bytes or 0) + n
            steps.append("Inflate the IDAT data (`python -c \"import zlib,sys; d=zlib.decompressobj(); "
                         "d.decompress(open(sys.argv[1],'rb').read()); print(len(d.unused_data))\"` on the "
                         "concatenated IDAT bodies) and identify what follows the stream with `file`.")
        if "large_text_chunk" in flags:
            m = re.search(r"(\d+) bytes", expl)
            n = int(m.group(1)) if m else 0
            findings.append({"layer": "structural", "strength": "decisive", "title": "Oversized text metadata",
                             "body": f"A text chunk holds {_bytes(n)}. Normal comments and captions are a few dozen "
                                     "bytes; a block this size usually carries an encoded payload (often base64)."})
            techniques.append("Data encoded in a text metadata chunk")
            payload_bytes = (payload_bytes or 0) + n
            steps.append("Read the text chunks (`exiftool -a -G1 file.png` or `pngcheck -t`) and try decoding the long "
                         "value as base64.")
        if "large_text_total" in flags:
            m = re.search(r"([\d,]+) bytes in total as stored, across (\d+) chunk", expl)
            n = int(m.group(1).replace(",", "")) if m else 0
            body = (f"The text chunks hold {_bytes(n)} in total, across {m.group(2)} chunks. Each one alone may look "
                    "ordinary, but metadata this large in total usually carries an encoded payload split into pieces."
                    if m else "Compressed text in the file expands to more than 8 MB: a decompression bomb, or "
                    "a payload far larger than any real caption or metadata.")
            findings.append({"layer": "structural", "strength": "decisive", "title": "Too much text metadata in total",
                             "body": body})
            techniques.append("Data split across several text metadata chunks")
            payload_bytes = (payload_bytes or 0) + n
            steps.append("List every text chunk (`exiftool -a -G1 file.png` or `pngcheck -t`), join the values in "
                         "order and try decoding them as base64.")
        if "crc_error" in flags or "malformed" in flags:
            findings.append({"layer": "structural", "strength": "strong", "title": "Damaged or altered file structure",
                             "body": f"{expl}. Checksums that do not match mean chunks were changed after the file was "
                                     "written: possible tampering, or a damaged transfer."})
            techniques.append("Manual tampering with the file structure")
        if "pixel_bomb" in flags:
            m = re.search(r"PNG pixel bomb \(possible evasion\): (.*?)(?:;|$)", expl)
            findings.append({"layer": "structural", "strength": "moderate", "title": "Far more pixels than the file holds",
                             "body": f"{m.group(1) if m else expl}. A PNG this large and this compressible is mostly flat "
                                     "colour; that can hide a payload in one small region, and it costs far more to "
                                     "decode than the file is worth, so it is ranked at least Medium on its own."})
            techniques.append("Oversized, mostly flat image (pixel bomb), possibly hiding data in one region")
        if not flags:
            findings.append({"layer": "structural", "strength": "none", "title": "File structure is normal",
                             "body": "Signature, chunk order and checksums are valid, nothing follows IEND and every "
                                     "chunk is standard or a known harmless one."})
    else:
        findings.append({"layer": "structural", "strength": "not-run", "title": "Structural check not run", "body": ""})

    # ---------------------------------------------------------------- tiles (images over 1 MP)
    tiled = next((d for d in detections.values() if d and d.get("tiles")), None)
    if tiled is not None:
        tiles = tiled["tiles"]
        size = f"{tiles[0]['w']}×{tiles[0]['h']}"
        energy = [t for t in tiles if t["why"] in ("energy", "all")]
        rand = [t for t in tiles if t["why"] == "random"]
        where = lambda ts: ", ".join(f"({t['x']}, {t['y']})" for t in ts)       # noqa: E731
        judged = []
        for k in ("rs", "spa", "chi_square", "ml"):
            d = detections.get(k)
            if d and "tile_median" in d:
                spec = d.get("tile_thresholds") or {}
                why = ("the strongest tile stands out" if "tile_outlier" in (d.get("flags") or []) else
                       "the median tile is high" if "tile_median" in (d.get("flags") or []) else "neither passed")
                judged.append(f"{LAYER_NAMES.get(k, k)}: median {d['tile_median']:.3f} (fires above "
                              f"{spec.get('median', 1):.3f}), strongest at ({d['tile']['x']}, {d['tile']['y']}) "
                              f"{d['tile_outlier']:.3f} above it (fires above {spec.get('outlier', 1):.3f}): {why}")
        findings.append({"layer": "tiles", "strength": "info",
                         "title": f"Pixels analysed in {len(tiles)} tiles of {size}",
                         "body": f"This {w}×{h} image is over a million pixels, so the pixel layers ran on {len(tiles)} "
                                 f"{size} tiles (never resized). "
                                 + (f"Highest texture: {where(energy)}. " if energy and rand else
                                    f"Every tile: {where(energy)}. ")
                                 + (f"Chosen at random, seeded by a hash of the decoded pixels ({tiled.get('tile_seed', '?')}), "
                                    f"so the same picture always gets the same tiles however the file is encoded: "
                                    f"{where(rand)}. " if rand else "")
                                 + "Each layer fires when its median tile is high (data across the image) or its "
                                   "strongest tile stands well above the median (data in one region). "
                                 + " ".join(j + "." for j in judged)})
        caveats.append("On large camera photos the pixel layers are tuned to flag few clean images (4% of honest RAISE "
                       "photos in testing), which leaves them weak: in testing they caught 9% of payloads confined to one 512×512 region and 7% "
                       "of 0.2 bpp payloads spread over the image. A Low result on a large photo rules out little.")
        if rand:
            caveats.append(f"Only {len(tiles)} tiles of this large image were analysed; a payload confined to a flat "
                           "region outside them could be missed.")
        samples = tiles[0]["w"] * tiles[0]["h"] * channels   # estimates below are for one tile

    # ---------------------------------------------------------------- RS and SPA
    rs, spa = detections.get("rs"), detections.get("spa")
    dither: dict = {}
    rs_p = (rs or {}).get("payload_estimate")
    spa_p = (spa or {}).get("payload_estimate")
    rs_f, spa_f = "rs" in fired, "spa" in fired
    if rs is None and spa is None and a.get("pixel_analysis"):
        findings.append({"layer": "rs", "strength": "not-run", "title": "Pixel analysis does not apply to this file",
                         "body": a["pixel_analysis"]})
        caveats.append(f"{a.get('source_format', 'This')} files are not tested for coefficient-domain hiding "
                       "(steghide, OutGuess, F5): a Low result here does not rule it out.")
    elif rs is None and spa is None:
        findings.append({"layer": "rs", "strength": "not-run", "title": "Pixel analysis not run",
                         "body": f"A {scan_type or 'Quick'} scan checks the file structure only. Hiding in the pixels "
                                 "can only be found by a Standard or Deep scan."})
        caveats.append("Pixel layers did not run, so hiding in the pixel values was not tested.")
        steps.append("Rescan this file with Standard or Deep to test the pixels.")
    elif rs_f or spa_f:
        est = max(x for x in (rs_p, spa_p) if x is not None) if (rs_p or spa_p) else 0.0
        both = rs_f and spa_f
        cap = est * samples / 8 if samples else 0
        findings.append({"layer": "rs", "strength": "strong" if both else "moderate",
                         "title": "Pixel values show embedded bits" + (" (two methods agree)" if both else ""),
                         "body": f"RS analysis estimates {_pct(rs_p)} and Sample Pair Analysis {_pct(spa_p)} of colour "
                                 f"samples have had their lowest bit replaced (alarm level 8%). In natural photos these "
                                 f"estimates sit near 0%. "
                                 + (f"Across this {w}×{h} image that is room for about {_bytes(cap)} of hidden data. "
                                    if cap else "")
                                 + ("Two independent estimators agreeing makes chance unlikely."
                                    if both else "Only one estimator crossed its alarm level, so treat this as moderate.")})
        techniques.append("LSB replacement: the lowest bit of pixel values overwritten with data"
                          if both or (rs_p or 0) > 0.15 else
                          "Low-rate LSB hiding, possibly LSB matching (±1)")
        if "structural" not in fired and a.get("path"):
            from netsteg.forensics import screen_dither
            dither = screen_dither(a["path"])
        if dither.get("screen_dither"):
            findings[-1]["body"] += (
                f" Caution: this looks like a screen capture with dithered flat areas: "
                f"{dither['pm1_share'] * 100:.0f}% of neighbouring pixels differ by exactly 1, the same fingerprint "
                "LSB hiding leaves. Dithering alone can make RS and SPA fire, so this may be a false alarm.")
            techniques[-1] = "Uncertain: screen dithering looks like LSB hiding"
            caveats.insert(0, "This looks like a dithered screen capture. Screen dithering produces the same ±1 pattern "
                              "as LSB hiding, and on this kind of image the pixel estimators cannot tell them apart; "
                              "confirm before acting.")
            steps.insert(0, "Take a fresh screenshot of the same screen and scan it: if it scores the same, the "
                            "signal is the dithering, not hidden data.")
            cap = 0
        if cap and payload_bytes is None:
            payload_bytes = cap
        steps.append("Preserve the original file and its SHA-256, then try LSB extraction tools on it (for example "
                     "`zsteg -a file.png`); an encrypted payload will look random even when extracted.")
    else:
        findings.append({"layer": "rs", "strength": "none", "title": "No sign of bits hidden in the pixels",
                         "body": f"RS analysis estimates {_pct(rs_p)} and Sample Pair Analysis {_pct(spa_p)}, below the "
                                 "8% alarm level and within what clean photos show."})

    # ---------------------------------------------------------------- supporting layers
    for layer in ("chi_square", "ml"):
        d = detections.get(layer)
        if d is None:
            continue
        name = LAYER_NAMES[layer]
        raw = float(d.get("score") or 0.0)
        if layer in fired:
            body = ("Pixel-value pairs are evened out, the fingerprint of overwriting lowest bits. "
                    if layer == "chi_square" else
                    f"The trained model gives a stego probability of {raw:.2f}, above its fire point. ")
            findings.append({"layer": layer, "strength": "supporting", "title": f"{name} agrees",
                             "body": body + "It counts because RS or SPA fired too."})
        elif layer in held:
            findings.append({"layer": layer, "strength": "held", "title": f"{name} fired alone, so it was held",
                             "body": f"It scored {raw:.3f}, above its fire point, but this layer only counts when RS or "
                                     "SPA agree. On its own it raises mostly false alarms: chi-square on smooth images, the "
                                     "ML model on photos unlike its training set. It is shown, but not counted."})
            caveats.append(f"{name} fired on its own and was held; on its own it is not evidence.")
        else:
            thr = thresholds.get(layer)
            if layer == "ml":
                body = (f"Stego probability {raw:.2f}, below its fire point"
                        + (f" of {thr:.3f}" if thr is not None else "")
                        + ". Clean photos from sources unlike its training set often score this high, so the fire "
                          "point is set from clean images.")
            else:
                body = d.get("explanation", "")
            findings.append({"layer": layer, "strength": "none", "title": f"{name}: nothing found", "body": body})

    # ---------------------------------------------------------------- how the score was worked out
    calc = []
    weights = LAYER_WEIGHTS
    product = 1.0
    stat_fired = [layer for layer in fired if layer != "structural"]
    for layer in stat_fired:
        d = detections.get(layer, {})
        raw = float(d.get("score") or 0.0)
        thr = None if "tile_median" in d else thresholds.get(layer)      # tiled scores are already scaled
        s = rescale(raw, thr, FIRE_THRESHOLD) if thr is not None else raw
        term = min(1.0, weights.get(layer, 0.5) * s)
        product *= 1.0 - term
        calc.append({"layer": LAYER_NAMES.get(layer, layer), "raw": round(raw, 3),
                     "threshold": None if thr is None else round(thr, 3), "scaled": round(s, 3),
                     "weight": weights.get(layer, 0.5), "contribution": round(term, 3)})
    if stat_fired:
        formula = "1 − " + " × ".join(f"(1 − {c['contribution']:.3f})" for c in calc) + f" = {1 - product:.4f}"
        rule = "Rule 2: the layers that fired combine by noisy-OR, so agreeing layers raise the score."
    else:
        formula = None
        rule = "Rule 3: no pixel layer fired, so the score only orders this image within the Low tier."
    st_score = float((st or {}).get("score") or 0.0)
    if "structural" in fired and st_score >= 1.0:
        rule = (f"Rule 1: a structural finding is decisive, so suspicion is at least {STRUCTURAL_FLOOR:.2f}. " + rule)
    elif "structural" in fired:
        rule = (f"Rule 1b: a structural warning is never left Low, so suspicion is at least {TIER_MEDIUM:.2f}. " + rule)

    # ---------------------------------------------------------------- headline
    if tier == "high":
        headline, tone = "Hidden data likely", "high"
        summary = (f"{len(fired)} independent check{'s' if len(fired) != 1 else ''} found evidence of hidden data. "
                   f"Suspicion {suspicion:.2f} is above the High level ({TIER_HIGH:.2f}).")
    elif tier == "medium":
        headline, tone = "Possible hidden data: review", "medium"
        summary = (f"One weaker signal suggests hidden data. Suspicion {suspicion:.2f} is between the Medium "
                   f"({TIER_MEDIUM:.2f}) and High ({TIER_HIGH:.2f}) levels. An analyst should look before acting.")
        steps.insert(0, "Compare with other images from the same sender or source: a real channel tends to repeat.")
    else:
        partial = rs is None and spa is None
        headline = "No structural hiding found" if partial else "No evidence of hidden data"
        tone = "low"
        summary = ("The file structure is clean, but its pixels were not tested." if partial else
                   f"No detection layer fired. Suspicion {suspicion:.2f} is below the Medium level ({TIER_MEDIUM:.2f}).")
        if not partial:
            steps.append("No action needed unless other evidence points at this file. Dismiss it to record the decision.")
    if dither.get("screen_dither") and tier in ("high", "medium"):
        summary += " It looks like a dithered screen capture, which can fake this signal: see the caution below."
    if not techniques:
        techniques = ["None detected"]

    caveats += [
        "Each pixel layer is set to fire on about 1 in 100 clean images; on photos unlike the calibration set the real "
        "rate can drift (research question 4).",
        "Detection is not extraction: the tool shows that data is likely hidden, not what it says. An encrypted payload "
        "cannot be read without its key.",
        "LSB matching (±1 changes) at low rates is hard to detect, so a Low result does not rule it out.",
    ]
    if tier == "high":
        steps.append("Escalate this file and record the decision; its hash and chain of custody are in Details and History.")

    structural_hit = any(f["layer"] == "structural" and f["strength"] in ("decisive", "strong") for f in findings)
    pixel_hit = rs_f or spa_f
    return {
        "attack": attack(a, tier, structural_hit, pixel_hit),
        "headline": headline, "tone": tone, "summary": summary, "tier": tier,
        "suspicion": round(suspicion, 4), "rank": triage.get("rank"),
        "fired_layers": fired, "held_layers": held,
        "findings": findings, "techniques": techniques,
        "estimated_hidden_bytes": None if payload_bytes is None else int(round(payload_bytes)),
        "estimated_hidden": None if not payload_bytes else _bytes(payload_bytes),
        "score": {"rule": rule, "formula": formula, "terms": calc,
                  "tiers": f"High ≥ {TIER_HIGH:.2f}, Medium ≥ {TIER_MEDIUM:.2f}, otherwise Low"},
        "caveats": caveats, "next_steps": steps,
    }
