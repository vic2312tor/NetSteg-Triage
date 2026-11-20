"""Build tests/data/c2pa_fixture.png: a tiny synthetic PNG signed with C2PA Content Credentials.

The image is a 64x64 gradient drawn here (no photo, no screenshot, nothing personal).
It is signed with the C2PA project's *public test* certificate and key (ES256), the
ones c2pa-python uses in its own tests. That signer is on no trust list, so a reader
reports the signature as valid but untrusted, which is exactly what NetSteg's file
page should say: "signature valid (signer not on a trust list)".

The certificate and key are downloaded from a pinned commit of
github.com/contentauth/c2pa-python and checked against their SHA-256, or read from
--cert/--key. They are not stored in this repository.

Needs the optional package: pip install -e ".[c2pa]"   (c2pa-python)

    python tools/make_c2pa_fixture.py                 # writes tests/data/c2pa_fixture.png
    python tools/make_c2pa_fixture.py --out x.png --cert es256_certs.pem --key es256_private.key

No timestamp server is contacted. c2pa-rs puts a random instance ID and
salts in every manifest, so each run gives different bytes; any of them serves the tests.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import urllib.request
from pathlib import Path

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
PINNED = "https://raw.githubusercontent.com/contentauth/c2pa-python/26cad53cd48f09f9d7c0ec708f1aed2ceef48570/tests/fixtures/"
CREDENTIALS = {   # file -> SHA-256 at the pinned commit
    "es256_certs.pem": "f18a293626ac261b18201e269ee0ed9c10bc30afb3b5c8708bb16e41a05bf040",
    "es256_private.key": "f547ec8dbf24e50b51cf9924e58c250d246ed8844304408a072801fcf70a95d7",
}
MANIFEST = {
    "claim_generator_info": [{"name": "netsteg-test-fixture", "version": "1.0"}],
    "title": "NetSteg C2PA test fixture",
    "format": "image/png",
    "assertions": [{"label": "c2pa.actions", "data": {"actions": [{
        "action": "c2pa.created",
        "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation"}]}}],
}


def credential(name: str, given: str | None) -> bytes:
    data = Path(given).read_bytes() if given else urllib.request.urlopen(PINNED + name, timeout=30).read()
    if not given and hashlib.sha256(data).hexdigest() != CREDENTIALS[name]:
        raise SystemExit(f"{name}: SHA-256 does not match the pinned file")
    return data


def image() -> bytes:
    """A 64x64 RGB gradient with a little seeded noise: a few KB."""
    y, x = np.mgrid[0:64, 0:64]
    rgb = np.stack([x * 4, y * 4, (x + y) * 2], axis=-1) + np.random.default_rng(64).integers(0, 3, (64, 64, 3))
    buf = io.BytesIO()
    Image.fromarray(np.clip(rgb, 0, 255).astype(np.uint8)).save(buf, "PNG")
    return buf.getvalue()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "tests" / "data" / "c2pa_fixture.png"))
    ap.add_argument("--cert", help="ES256 certificate chain (PEM); default: download the C2PA test one")
    ap.add_argument("--key", help="matching private key (PEM)")
    args = ap.parse_args(argv)
    import c2pa

    info = c2pa.C2paSignerInfo(alg=b"es256", sign_cert=credential("es256_certs.pem", args.cert),
                               private_key=credential("es256_private.key", args.key), ta_url=None)
    # No thumbnail: c2pa-rs would add a ~37 KB one, and the fixture should stay a few KB
    # (thumbnails are covered by synthetic manifests in tests/adversarial/test_c2pa_strict.py).
    settings = c2pa.Settings.from_dict({"builder": {"thumbnail": {"enabled": False}}})
    with c2pa.Context(settings) as context, c2pa.Signer.from_info(info) as signer, \
            c2pa.Builder(MANIFEST, context) as builder:
        dest = io.BytesIO()
        builder.sign(signer, "image/png", io.BytesIO(image()), dest)
    Path(args.out).write_bytes(dest.getvalue())
    print(f"wrote {args.out} ({len(dest.getvalue()):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
