"""Safe, zero-execution decode engine.

Decodes REVERSIBLE encodings only (base64, hex, URL, gzip/zlib, ROT13,
single-byte XOR). This is pure data transformation - no eval, no exec, no
subprocess. It never claims to decrypt real encryption: a high-entropy blob
that does not decode to printable text is reported as "looks encrypted", not
broken.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import gzip
import urllib.parse
import zlib
from dataclasses import dataclass

from triagepii.detectors import shannon_entropy

_PRINTABLE = set(range(32, 127)) | {9, 10, 13}


@dataclass
class DecodedLayer:
    text: str          # printable decoded content, ready to rescan
    chain: str         # e.g. "base64" or "base64->gzip"
    depth: int
    brute: bool = False  # recovered via XOR brute force (lower confidence)


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    return sum(1 for x in b if x in _PRINTABLE) / len(b)


def _is_printable_text(latin1: str) -> bool:
    b = latin1.encode("latin-1", "ignore")
    return len(b) > 0 and _printable_ratio(b) >= 0.85


# ---- individual reversible transforms (str -> str via latin-1 bytes) -------

def _t_base64(value: str) -> str | None:
    s = value.strip()
    if len(s) < 8 or len(s) % 4 != 0:
        return None
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            b = decoder(s, validate=True)
        except (binascii.Error, ValueError):
            continue
        if b:
            return b.decode("latin-1")
    return None


def _t_hex(value: str) -> str | None:
    s = value.strip()
    if len(s) < 8 or len(s) % 2 != 0:
        return None
    try:
        return binascii.unhexlify(s).decode("latin-1")
    except (binascii.Error, ValueError):
        return None


def _t_gzip(value: str) -> str | None:
    try:
        return gzip.decompress(value.encode("latin-1")).decode("latin-1")
    except (OSError, EOFError, zlib.error):
        return None


def _t_zlib(value: str) -> str | None:
    try:
        return zlib.decompress(value.encode("latin-1")).decode("latin-1")
    except zlib.error:
        return None


def _t_rot13(value: str) -> str | None:
    out = codecs.encode(value, "rot_13")
    return out if out != value else None


# Trusted transforms: a successful decode is strong evidence, so decoded
# content is fully rescanned (named + entropy).
_TRANSFORMS = [
    ("base64", _t_base64),
    ("hex", _t_hex),
    ("gzip", _t_gzip),
    ("zlib", _t_zlib),
]

_MAX_ATTEMPTS = 400  # backstop against pathological recursion


def decode_token(token: str, max_depth: int = 3) -> list[DecodedLayer]:
    """Recursively peel reversible encodings, returning every printable layer."""
    results: list[DecodedLayer] = []
    seen: set[str] = {token}
    attempts = 0

    def recurse(value: str, chain: str, depth: int) -> None:
        nonlocal attempts
        if depth > max_depth or attempts > _MAX_ATTEMPTS:
            return
        for name, fn in _TRANSFORMS:
            attempts += 1
            try:
                out = fn(value)
            except Exception:
                out = None
            if not out or out in seen:
                continue
            seen.add(out)
            new_chain = f"{chain}->{name}" if chain else name
            if _is_printable_text(out):
                results.append(DecodedLayer(text=out, chain=new_chain, depth=depth))
            # Recurse even on non-printable output to reach e.g. base64->gzip.
            recurse(out, new_chain, depth + 1)

    recurse(token, "", 1)

    # Brute/guess transforms (ROT13, single-byte XOR): these "succeed" on any
    # input, so they are emitted as low-confidence layers and the scanner only
    # trusts NAMED matches from them - never entropy - to avoid false positives.
    results.extend(_brute_candidates(token))
    return results


def _brute_candidates(token: str) -> list[DecodedLayer]:
    layers: list[DecodedLayer] = []
    rot = _t_rot13(token)
    if rot and _is_printable_text(rot):
        layers.append(DecodedLayer(text=rot, chain="rot13", depth=1, brute=True))
    layers.extend(_xor_candidates(token))
    return layers


def _xor_candidates(token: str) -> list[DecodedLayer]:
    try:
        raw = token.encode("latin-1")
    except UnicodeEncodeError:
        return []
    out: list[DecodedLayer] = []
    for key in range(1, 256):
        dec = bytes(b ^ key for b in raw)
        if _printable_ratio(dec) < 1.0:
            continue
        text = dec.decode("latin-1")
        # keep only text-like results to avoid garbage matches
        if sum(c.isalnum() or c.isspace() for c in text) / len(text) < 0.9:
            continue
        out.append(DecodedLayer(text=text, chain=f"xor(0x{key:02x})", depth=1, brute=True))
        if len(out) >= 4:
            break
    return out


def url_decode(text: str) -> str | None:
    """Percent-decode a whole line; caller rescans the result."""
    if "%" not in text:
        return None
    decoded = urllib.parse.unquote(text)
    return decoded if decoded != text else None


def looks_encrypted(token: str, entropy_threshold: float = 4.0) -> bool:
    """True for a high-entropy blob that decodes to binary (not readable text).

    This is the "flag, don't fake-decrypt" path: reversible decoders produced
    bytes that are mostly non-printable, so it is ciphertext or packed data
    that needs a key. We never claim to read it.
    """
    if shannon_entropy(token) < entropy_threshold:
        return False
    for _name, fn in (("base64", _t_base64), ("hex", _t_hex)):
        # Re-run without the printable gate to inspect the raw bytes.
        s = token.strip()
        try:
            if fn is _t_base64:
                if len(s) < 8 or len(s) % 4 != 0:
                    continue
                b = base64.b64decode(s, validate=True)
            else:
                if len(s) < 8 or len(s) % 2 != 0:
                    continue
                b = binascii.unhexlify(s)
        except (binascii.Error, ValueError):
            continue
        if b and _printable_ratio(b) < 0.6:
            return True
    return False
