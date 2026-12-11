from __future__ import annotations

import re
from pathlib import Path

from .. import registry
from ..models import AlgorithmInfo

BINARY_EXTENSIONS = {
    "so", "dll", "dylib", "exe", "bin", "elf", "o", "a", "jar", "war", "ear",
    "class", "wasm", "pyc", "node", "ko", "sys", "pyd",
}

# ASN.1 object identifiers of crypto algorithms, dotted form.
OID_STRINGS = {
    "1.2.840.113549.1.1.1": "rsa",
    "1.2.840.113549.1.1.4": "md5",
    "1.2.840.113549.1.1.5": "sha1",
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.10045.2.1": "ecdsa",
    "1.2.840.10045.4.1": "sha1",
    "1.2.840.10045.4.3.2": "sha256",
    "1.2.840.113549.2.5": "md5",
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "1.2.840.10046.2.1": "dh",
}

# (pattern, registry key, needs NUL terminator). A bare three-letter name such
# as "MD5" occurs by chance inside multi-megabyte proof blobs; a symbol string
# is NUL terminated, a coincidence in packed data is not.
STRING_HINTS = [
    (re.compile(rb"\bMD5(?:_Init|_Update|_Final)?\b"), "md5", True),
    (re.compile(rb"\bSHA1(?:_Init|_Update|_Final)?\b"), "sha1", True),
    (re.compile(rb"\bSHA-1\b"), "sha1", True),
    (re.compile(rb"\bDES_ecb_encrypt\b|\bEVP_des_\w+\b"), "des", False),
    (re.compile(rb"\bRC4(?:_set_key|_encrypt)?\b"), "rc4", True),
    (re.compile(rb"\bAES_encrypt\b|\bEVP_aes_128_cbc\b"), "aes", False),
    (re.compile(rb"\bTLSv1_?0_method\b|\bSSLv3_method\b"), "tlsv1.0", False),
]


def is_binary(path: Path) -> bool:
    if path.suffix.lower().lstrip(".") in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as handle:
            head = handle.read(4096)
    except OSError:
        return False
    if not head:
        return False
    if b"\x00" in head:
        return True
    return False


def scan_binary(location: str, data: bytes) -> list[tuple[AlgorithmInfo, int | None, str]]:
    found: list[tuple[AlgorithmInfo, int | None, str]] = []
    seen: set[tuple[str, str]] = set()

    for dotted, key in OID_STRINGS.items():
        oid = encode_oid(dotted)
        if oid not in data:
            continue
        info = registry.lookup(key)
        if info is None:
            continue
        marker = (key, oid.hex())
        if marker in seen:
            continue
        seen.add(marker)
        offset = data.find(oid)
        found.append((info, None, f"DER OID {dotted} at offset {offset}"))

    for pattern, key, terminated in STRING_HINTS:
        match = pattern.search(data)
        if match is None:
            continue
        if terminated and data[match.end():match.end() + 1] not in (b"\x00", b""):
            continue
        info = registry.lookup(key)
        if info is None:
            continue
        marker = (key, "string")
        if marker in seen:
            continue
        seen.add(marker)
        found.append((info, None, f"{match.group(0).decode('latin-1')} at offset {match.start()}"))

    return found


def encode_oid(dotted: str) -> bytes:
    """Encode a dotted OID as an ASN.1 OBJECT IDENTIFIER TLV."""
    numbers = [int(part) for part in dotted.split(".")]
    if len(numbers) < 2:
        raise ValueError(f"an OID needs at least two arcs: {dotted!r}")
    body = bytearray([numbers[0] * 40 + numbers[1]])
    for number in numbers[2:]:
        chunk = [number & 0x7F]
        number >>= 7
        while number:
            chunk.append((number & 0x7F) | 0x80)
            number >>= 7
        body.extend(reversed(chunk))
    if len(body) > 127:
        raise ValueError(f"OID too long: {dotted!r}")
    return bytes([0x06, len(body)]) + bytes(body)


def decode_oid(encoded: bytes) -> str:
    """Decode an OBJECT IDENTIFIER TLV back to dotted form."""
    if len(encoded) < 2 or encoded[0] != 0x06:
        raise ValueError("not an OBJECT IDENTIFIER")
    length = encoded[1]
    body = encoded[2:2 + length]
    if len(body) != length:
        raise ValueError("truncated OID")
    parts: list[int] = []
    value = 0
    for byte in body:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    first = parts[0]
    head = min(first // 40, 2)
    return ".".join(str(part) for part in [head, first - head * 40, *parts[1:]])
