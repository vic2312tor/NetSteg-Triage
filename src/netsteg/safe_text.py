"""Display-safe text for strings that come from evidence.

File names, PNG text chunks, e-mail subjects, SMB paths, HTTP headers and folder
names are all chosen by whoever made the capture or the file. Before such a string
is shown (portal, HTML report, terminal, CSV) it goes through :func:`clean`:

* ANSI escape sequences are removed, so a name cannot recolour or clear a terminal.
* Other C0/C1 control characters (and DEL) are removed; tabs and line breaks become
  spaces unless ``multiline`` is set.
* Bidirectional controls (U+200E/200F, U+061C, U+202A-202E, U+2066-2069) are replaced
  by a visible marker such as ``[U+202E]``, so ``photo\\u202egnp.exe`` shows as written
  (``photo[U+202E]gnp.exe``) instead of pretending to end in ``.png``.
* Zero-width and invisible format characters (U+200B-200D, U+2060, U+FEFF, U+00AD)
  are shown the same way, so ``pay[U+200B]pal.png`` cannot pass for ``paypal.png``.
* The result is capped (default 255 characters, ending in "…").

Only the displayed copy changes. ``triage.jsonl``, ``artifacts.jsonl`` and the
per-file JSON export keep the raw value as recovered, for the record.

:func:`csv_cell` adds the OWASP rule for spreadsheet exports: a cell that starts with
``= + - @``, a tab or a carriage return, even after leading spaces, gets a leading
apostrophe, so Excel, LibreOffice and Google Sheets show it as text instead of running it
as a formula.
"""
from __future__ import annotations

import re

LIMIT = 255
ELLIPSIS = "…"

# CSI (ESC [ ... final), OSC (ESC ] ... BEL or ESC \), other two-byte ESC sequences,
# and the 8-bit forms (U+009B CSI, U+009D OSC).
_ANSI = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d).*?(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b[PX^_].*?(?:\x1b\\|\x9c|$)"
    r"|\x1b[ -/]*[0-~]",
    re.S,
)
# Bidirectional controls, and zero-width / invisible format characters (ZWSP, ZWNJ, ZWJ, word
# joiner, BOM / ZWNBSP, soft hyphen): shown as a marker so the reader sees they are there.
_BIDI = re.compile("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
                   "\u200b-\u200d\u2060\ufeff\u00ad]")
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f]")
_CONTROL_KEEP_LINES = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def clean(value, limit: int | None = LIMIT, multiline: bool = False) -> str:
    """A display copy of an evidence string (see the module docstring). ``None`` -> ``""``.

    ``limit=None`` keeps the full length (for longer text such as a carved payload,
    which has its own cap where it is read).
    """
    if value is None:
        return ""
    s = value if isinstance(value, str) else str(value)
    s = _ANSI.sub("", s)
    s = _BIDI.sub(lambda m: f"[U+{ord(m.group(0)):04X}]", s)
    if multiline:
        s = s.replace("\r\n", "\n").replace("\r", "\n")
        s = _CONTROL_KEEP_LINES.sub("", s)
    else:
        s = re.sub(r"[\t\n\r]", " ", s)
        s = _CONTROL.sub("", s)
    if limit is not None and len(s) > limit:
        s = s[: limit - 1] + ELLIPSIS
    return s


def csv_cell(value, limit: int | None = LIMIT) -> str:
    """One spreadsheet cell: cleaned, and with a leading apostrophe if it could be read as a formula."""
    s = clean(value, limit)
    raw = "" if value is None else str(value)
    # Check the raw value too: a cell that *started* with TAB or CR is a formula risk even
    # though cleaning turned that character into a space.
    # Leading whitespace too: some spreadsheets trim it before deciding ("  =1+1" runs).
    if s.lstrip().startswith(_FORMULA_START) or raw.startswith(_FORMULA_START) or raw.lstrip().startswith(_FORMULA_START):
        s = "'" + s
    return s


# Evidence fields in artifact and triage records (docs/interfaces.md) that are shown to people.
EVIDENCE_KEYS = ("filename", "uri", "host", "subject", "mail_from", "rcpt_to", "capture", "source_path",
                 "src", "dst", "note", "ftp_user", "original_name")


def display_record(rec: dict, limit: int | None = LIMIT) -> dict:
    """A shallow copy of an artifact/triage record with every evidence field cleaned for display.

    Nested ``provenance`` is cleaned the same way. Paths used by the code (``path``,
    ``original_path``) are tool-chosen artifact names and are left alone.
    """
    out = dict(rec)
    for k in EVIDENCE_KEYS:
        v = out.get(k)
        if isinstance(v, str):
            out[k] = clean(v, limit)
        elif isinstance(v, list):
            out[k] = [clean(x, limit) if isinstance(x, str) else x for x in v]
    if isinstance(out.get("provenance"), dict):
        out["provenance"] = display_record(out["provenance"], limit)
    if isinstance(out.get("copies"), list):          # identical copies, each with its own provenance
        out["copies"] = [display_record(c, limit) for c in out["copies"] if isinstance(c, dict)]
    return out


def deep_clean(obj, limit: int | None = None):
    """Every string inside a JSON-like value cleaned (control and bidi characters; line breaks
    kept; no length cap unless ``limit``). For evidence data handed to a page script."""
    if isinstance(obj, str):
        return clean(obj, limit, multiline=True)
    if isinstance(obj, dict):
        return {k: deep_clean(v, limit) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [deep_clean(v, limit) for v in obj]
    return obj


def display_details(details: dict | None) -> dict:
    """The report's per-artifact evidence (``pipeline.report_details``) as a display copy."""
    return {aid: display_record(deep_clean(d)) for aid, d in (details or {}).items()}


def jinja_finalize(value):
    """Jinja ``finalize`` hook: every plain string printed by a template loses control and bidi
    characters (line breaks kept). Markup (already-safe, tool-made HTML) is left as is."""
    from markupsafe import Markup

    if isinstance(value, str) and not isinstance(value, Markup):
        return clean(value, None, multiline=True)
    return value
