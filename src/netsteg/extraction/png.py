"""Minimal PNG helpers shared by extraction and Layer 1."""
import hashlib

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def is_png(data: bytes) -> bool:
    """Return True if the bytes start with the 8-byte PNG signature."""
    return data[:8] == PNG_SIGNATURE


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hash of the bytes as lowercase hex (used for provenance)."""
    return hashlib.sha256(data).hexdigest()
