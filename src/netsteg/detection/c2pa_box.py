"""Strict reading of C2PA Content Credentials in a PNG ``caBX`` chunk.

C2PA (the provenance manifest that cameras, phones, Adobe tools and AI image
services embed) stores its manifest as JUMBF boxes (ISO/IEC 19566-5). A chunk is
trusted as C2PA only if all of it parses as one manifest store:

* one ``jumb`` superbox filling the chunk exactly, whose ``jumd`` description box
  carries the C2PA store UUID and the label ``c2pa``;
* inside it, one or more manifests (standard or update), each holding exactly one
  assertion store, one claim and one claim signature, plus at most one credentials
  store and one data-box store;
* every assertion a superbox whose content matches its declared type: CBOR, JSON,
  or an embedded file (a ``bfdb`` description and a ``bidb`` data box);
* every CBOR box exactly one well-formed CBOR item, every description box exactly
  its declared fields, and every box size adding up with no byte to spare.

Anything else (a copied header followed by a ZIP, an unknown box, bytes after a
CBOR item) makes ``parse`` raise ``BadC2pa``, and the structural layer reports the
chunk as a private chunk, as it did before C2PA was recognised.

The signature is checked only if the optional ``c2pa`` package (c2pa-python) is
installed: ``signature_status`` returns "valid", "invalid" or "not checked".
"""
from __future__ import annotations

import io
import json
import struct

C2PA_MAX_SIZE = 128 * 1024          # largest caBX chunk accepted as C2PA (unchanged since PR #34)
# The file page notes a thumbnail bigger than this share of the image's own compressed pixel
# data (IDAT). A note only, never a flag or a score. Measured with simulated 1024 px JPEG
# thumbnails (quality 85) of 2,086 files: at most 0.57 on clean covers, 0.14 on screenshots.
THUMBNAIL_NOTE_RATIO = 1.0

_SUFFIX = bytes.fromhex("00110010800000aa00389b71")      # ISO base UUID tail shared by C2PA box types


def _uuid(tag: bytes) -> bytes:
    return tag + _SUFFIX


STORE = _uuid(b"c2pa")
MANIFESTS = {_uuid(b"c2ma"), _uuid(b"c2um")}               # standard, update
ASSERTIONS, CLAIM, SIGNATURE = _uuid(b"c2as"), _uuid(b"c2cl"), _uuid(b"c2cs")
CREDENTIALS, DATABOXES = _uuid(b"c2vc"), _uuid(b"c2db")
CBOR, JSON_TYPE = _uuid(b"cbor"), _uuid(b"json")
EMBEDDED_FILE = bytes.fromhex("40cb0c32bb8a489da70b2ad6f47f4369")
_MAX_DEPTH = 32


class BadC2pa(ValueError):
    """The bytes are not one well-formed C2PA manifest store."""


# ---------------------------------------------------------------- boxes
def _boxes(buf: bytes, start: int, end: int):
    """(type, payload start, payload end) for each box filling buf[start:end] exactly."""
    p = start
    while p < end:
        if end - p < 8:
            raise BadC2pa(f"{end - p} spare bytes at offset {p}")
        (size,) = struct.unpack(">I", buf[p:p + 4])
        btype = buf[p + 4:p + 8]
        if size < 8:                        # 0 (to end of file) and 1 (64-bit size) are not used in a caBX chunk
            raise BadC2pa(f"box at offset {p} has unsupported size {size}")
        if p + size > end:
            raise BadC2pa(f"box '{btype.decode('latin-1')}' at offset {p} runs past its parent")
        yield btype, p + 8, p + size
        p += size


def _one_box(buf: bytes, start: int, end: int) -> tuple[bytes, int, int]:
    found = list(_boxes(buf, start, end))
    if len(found) != 1:
        raise BadC2pa(f"expected one box at offset {start}, found {len(found)}")
    return found[0]


def _description(buf: bytes, s: int, e: int) -> tuple[bytes, str]:
    """A ``jumd`` box: (type UUID, label). Every declared field present, nothing more."""
    if e - s < 17:
        raise BadC2pa(f"description box at offset {s} too short")
    uuid, toggles, p = buf[s:s + 16], buf[s + 16], s + 17
    if toggles & ~0x1F:
        raise BadC2pa(f"description box at offset {s} has unknown flags {toggles:#x}")
    label = ""
    if toggles & 0x02:
        z = buf.find(b"\x00", p, e)
        if z < 0:
            raise BadC2pa(f"description box at offset {s}: label not terminated")
        try:
            label = buf[p:z].decode("utf-8")
        except UnicodeDecodeError:
            raise BadC2pa(f"description box at offset {s}: label is not UTF-8") from None
        p = z + 1
    if toggles & 0x04:
        p += 4                                  # box ID
    if toggles & 0x08:
        p += 32                                 # SHA-256 of the content
    if toggles & 0x10:                          # one private box (C2PA writes a salt box here)
        if e - p < 8:
            raise BadC2pa(f"description box at offset {s}: private box missing")
        (size,) = struct.unpack(">I", buf[p:p + 4])
        if size < 8:
            raise BadC2pa(f"description box at offset {s}: bad private box size")
        p += size
    if p != e:
        raise BadC2pa(f"description box at offset {s}: {e - p} unexpected bytes" if p < e
                      else f"description box at offset {s}: fields run past the box")
    return uuid, label


def _superbox(buf: bytes, s: int, e: int):
    """A ``jumb`` payload: (type UUID, label, [content boxes])."""
    boxes = list(_boxes(buf, s, e))
    if not boxes or boxes[0][0] != b"jumd":
        raise BadC2pa(f"superbox at offset {s} does not start with a description box")
    uuid, label = _description(buf, boxes[0][1], boxes[0][2])
    return uuid, label, boxes[1:]


def _child_superboxes(buf: bytes, content, where: str):
    out = []
    for btype, s, e in content:
        if btype != b"jumb":
            raise BadC2pa(f"{where}: unexpected '{btype.decode('latin-1')}' box at offset {s - 8}")
        out.append((s, e, *_superbox(buf, s, e)))
    return out


# ---------------------------------------------------------------- CBOR
def _cbor_item(buf: bytes, p: int, end: int, depth: int = 0) -> int:
    """End offset of the one well-formed CBOR item starting at p (RFC 8949, no semantics)."""
    if depth > _MAX_DEPTH:
        raise BadC2pa("CBOR nested too deeply")
    if p >= end:
        raise BadC2pa("CBOR item cut short")
    ib = buf[p]
    major, ai, p = ib >> 5, ib & 0x1F, p + 1
    if ai < 24:
        arg = ai
    elif ai <= 27:
        n = 1 << (ai - 24)
        if p + n > end:
            raise BadC2pa("CBOR argument cut short")
        arg, p = int.from_bytes(buf[p:p + n], "big"), p + n
    elif ai == 31 and major in (2, 3, 4, 5):
        return _cbor_indefinite(buf, p, end, major, depth)
    else:
        raise BadC2pa(f"CBOR reserved additional info {ai}")
    if major in (0, 1, 7):                      # integers, simple values and floats: header only
        return p
    if major in (2, 3):                         # byte and text strings
        if arg > end - p:
            raise BadC2pa("CBOR string runs past its box")
        return p + arg
    if major == 6:                              # tag: one item follows
        return _cbor_item(buf, p, end, depth + 1)
    items = arg * (2 if major == 5 else 1)      # array or map
    if items > end - p:                         # every item takes at least one byte
        raise BadC2pa("CBOR container longer than its box")
    for _ in range(items):
        p = _cbor_item(buf, p, end, depth + 1)
    return p


def _cbor_indefinite(buf: bytes, p: int, end: int, major: int, depth: int) -> int:
    count = 0
    while True:
        if p >= end:
            raise BadC2pa("indefinite CBOR item not closed")
        if buf[p] == 0xFF:
            if major == 5 and count % 2:
                raise BadC2pa("CBOR map with a key and no value")
            return p + 1
        if major in (2, 3) and buf[p] >> 5 != major:
            raise BadC2pa("CBOR string chunk of the wrong type")
        p = _cbor_item(buf, p, end, depth + 1)
        count += 1


def _cbor_box(buf: bytes, s: int, e: int) -> None:
    if _cbor_item(buf, s, e) != e:
        raise BadC2pa(f"bytes after the CBOR item in the box at offset {s - 8}")


# ---------------------------------------------------------------- assertions
def _assertion(buf: bytes, uuid: bytes, label: str, content, thumbs: list) -> None:
    types_ = [t for t, _, _ in content]
    if uuid == CBOR and types_ == [b"cbor"]:
        _cbor_box(buf, content[0][1], content[0][2])
    elif uuid == JSON_TYPE and types_ == [b"json"]:
        try:
            json.loads(buf[content[0][1]:content[0][2]].decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BadC2pa(f"assertion '{label}' is not valid JSON") from None
    elif uuid == EMBEDDED_FILE and types_ == [b"bfdb", b"bidb"]:
        (_, ds, de), (_, bs, be) = content
        media = _file_description(buf, ds, de, label)
        if label.startswith("c2pa.thumbnail."):
            thumbs.append({"label": label, "media_type": media, "offset": bs, "size": be - bs})
    else:
        raise BadC2pa(f"assertion '{label}' has unexpected content "
                      f"({', '.join(t.decode('latin-1') for t in types_) or 'none'})")


def _file_description(buf: bytes, s: int, e: int, label: str) -> str:
    """A ``bfdb`` box: flags, NUL-terminated media type, optional NUL-terminated file name."""
    if e - s < 2 or buf[s] & ~0x03:
        raise BadC2pa(f"assertion '{label}': bad embedded-file description")
    fields = buf[s + 1:e].split(b"\x00")
    want = 2 if buf[s] & 0x01 else 1             # media type, then a file name if flagged
    if len(fields) != want + 1 or fields[-1] != b"" or not fields[0]:
        raise BadC2pa(f"assertion '{label}': bad embedded-file description")
    try:
        return fields[0].decode("ascii")
    except UnicodeDecodeError:
        raise BadC2pa(f"assertion '{label}': media type is not ASCII") from None


def _manifest(buf: bytes, label: str, content, info: dict) -> None:
    seen = {ASSERTIONS: 0, CLAIM: 0, SIGNATURE: 0, CREDENTIALS: 0, DATABOXES: 0}
    for s, e, uuid, sub_label, sub in _child_superboxes(buf, content, f"manifest '{label}'"):
        if uuid not in seen:
            raise BadC2pa(f"manifest '{label}': unknown store '{sub_label}'")
        seen[uuid] += 1
        if uuid in (CLAIM, SIGNATURE):
            if [t for t, _, _ in sub] != [b"cbor"]:
                raise BadC2pa(f"'{sub_label}' must hold exactly one CBOR box")
            _cbor_box(buf, sub[0][1], sub[0][2])
        elif uuid == ASSERTIONS:
            for _, _, a_uuid, a_label, a_content in _child_superboxes(buf, sub, "assertion store"):
                _assertion(buf, a_uuid, a_label, a_content, info["thumbnails"])
                info["assertions"].append(a_label)
        else:                                    # credentials and data boxes: CBOR or JSON entries
            for _, _, a_uuid, a_label, a_content in _child_superboxes(buf, sub, sub_label):
                _assertion(buf, a_uuid, a_label, a_content, [])
    for uuid, name in ((ASSERTIONS, "assertion store"), (CLAIM, "claim"), (SIGNATURE, "claim signature")):
        if seen[uuid] != 1:
            raise BadC2pa(f"manifest '{label}' has {seen[uuid]} {name}s, expected one")
    if seen[CREDENTIALS] > 1 or seen[DATABOXES] > 1:
        raise BadC2pa(f"manifest '{label}' repeats an optional store")


def parse(body: bytes) -> dict:
    """Parse a caBX chunk body strictly. Returns manifests, assertion labels and thumbnails.

    Thumbnail offsets are relative to ``body``. Raises BadC2pa on anything else.
    """
    if len(body) > C2PA_MAX_SIZE:
        raise BadC2pa(f"{len(body):,} bytes, over the {C2PA_MAX_SIZE:,}-byte limit")
    btype, s, e = _one_box(body, 0, len(body))
    if btype != b"jumb":
        raise BadC2pa("does not start with a JUMBF superbox")
    uuid, label, content = _superbox(body, s, e)
    if uuid != STORE or label != "c2pa":
        raise BadC2pa("outer superbox is not a C2PA manifest store")
    info: dict = {"manifests": 0, "assertions": [], "thumbnails": []}
    for _, _, m_uuid, m_label, m_content in _child_superboxes(body, content, "manifest store"):
        if m_uuid not in MANIFESTS:
            raise BadC2pa(f"manifest store holds a non-manifest box '{m_label}'")
        _manifest(body, m_label, m_content, info)
        info["manifests"] += 1
    if not info["manifests"]:
        raise BadC2pa("manifest store is empty")
    return info


# ---------------------------------------------------------------- thumbnails
def image_trailing(blob: bytes) -> int | None:
    """Bytes after a PNG's IEND or a JPEG's EOI; None if the blob is not a readable PNG or JPEG."""
    if blob.startswith(b"\x89PNG\r\n\x1a\n"):
        p = 8
        while p + 12 <= len(blob):
            (n,) = struct.unpack(">I", blob[p:p + 4])
            ctype, p = blob[p + 4:p + 8], p + 12 + n
            if p > len(blob):
                return None
            if ctype == b"IEND":
                return len(blob) - p
        return None
    if blob.startswith(b"\xff\xd8"):
        return _jpeg_trailing(blob)
    return None


def _jpeg_trailing(b: bytes) -> int | None:
    p, n = 2, len(b)
    while p + 2 <= n:
        if b[p] != 0xFF:
            return None
        marker = b[p + 1]
        if marker == 0xFF:                      # fill byte
            p += 1
            continue
        if marker == 0xD9:                      # EOI
            return n - (p + 2)
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            p += 2
            continue
        if p + 4 > n:
            return None
        (seg,) = struct.unpack(">H", b[p + 2:p + 4])
        p += 2 + seg
        if marker == 0xDA:                      # start of scan: entropy-coded data to the next marker
            while p + 1 < n:
                if b[p] == 0xFF and b[p + 1] != 0x00 and not 0xD0 <= b[p + 1] <= 0xD7:
                    break
                p += 1
    return None


# ---------------------------------------------------------------- signature (optional c2pa package)
_HARMLESS_FAILURES = {"signingCredential.untrusted"}   # no trust list configured: not a broken signature


def signature_status(png_bytes: bytes) -> tuple[str, str]:
    """("valid" | "invalid" | "not checked", detail) using c2pa-python when it is installed."""
    try:
        import c2pa
    except ImportError:
        return "not checked", "install the optional c2pa-python package to verify it"
    try:
        report = json.loads(c2pa.Reader("image/png", io.BytesIO(png_bytes)).json())
    except Exception as exc:                    # the reader's own errors: report, never crash the page
        return "not checked", f"the c2pa package could not read it ({type(exc).__name__})"
    active = (report.get("validation_results") or {}).get("activeManifest") or {}
    if not active and report.get("validation_status") is not None:
        active = {"failure": report.get("validation_status") or []}
    failures = sorted({str(f.get("code")) for f in active.get("failure") or []} - _HARMLESS_FAILURES)
    ok = {str(f.get("code")) for f in active.get("success") or []}
    if failures:
        return "invalid", ", ".join(failures)
    if "claimSignature.validated" in ok:
        untrusted = any(f.get("code") in _HARMLESS_FAILURES for f in active.get("failure") or [])
        return "valid", "signer not on a trust list" if untrusted else "signer trusted"
    return "not checked", "the c2pa package reported no signature result"
