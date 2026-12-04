from __future__ import annotations

from dataclasses import dataclass, field


class DerError(ValueError):
    pass


def _read(data: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos + 2 > len(data):
        raise DerError("truncated TLV header")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise DerError("unsupported length encoding")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise DerError("truncated TLV value")
    return tag, data[pos:pos + length], pos + length


def _children(value: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(value):
        tag, chunk, pos = _read(value, pos)
        out.append((tag, chunk))
    return out


def _oid(value: bytes) -> str:
    if not value:
        raise DerError("empty OID")
    first = value[0]
    parts = [str(first // 40), str(first % 40)]
    acc = 0
    for byte in value[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(acc))
            acc = 0
    return ".".join(parts)


def _int(value: bytes) -> int:
    return int.from_bytes(value.lstrip(b"\x00") or b"\x00", "big")


def _time_text(tag: int, value: bytes) -> str | None:
    """UTCTime (0x17) or GeneralizedTime (0x18) as ISO 8601 in UTC."""
    try:
        text = value.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if text.endswith("Z") is False and "+" not in text:
        text += "Z"
    text = text.rstrip("Z")
    if "." in text:
        text = text.split(".", 1)[0]
    try:
        if tag == 0x17 and len(text) >= 10:
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            rest = text[2:]
            stamp = f"{year:04d}{rest}"
        else:
            stamp = text
        offset = ""
        if "+" in stamp:
            stamp, offset = stamp.split("+", 1)
        return f"{stamp[0:4]}-{stamp[4:6]}-{stamp[6:8]}T{stamp[8:10]}:{stamp[10:12]}:{stamp[12:14]}Z"
    except (ValueError, IndexError):
        return None


@dataclass
class CertificateInfo:
    signature_oid: str = ""
    signature_algorithm: str = "unknown"
    public_key_oid: str = ""
    public_key_algorithm: str = "unknown"
    key_bits: int | None = None
    curve: str | None = None
    not_before: str | None = None
    not_after: str | None = None


SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4": ("md5WithRSA", "md5"),
    "1.2.840.113549.1.1.5": ("sha1WithRSA", "sha1"),
    "1.2.840.113549.1.1.11": ("sha256WithRSA", "sha256"),
    "1.2.840.113549.1.1.12": ("sha384WithRSA", "sha384"),
    "1.2.840.113549.1.1.13": ("sha512WithRSA", "sha512"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "rsa-pss"),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "sha1"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "sha256"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "sha512"),
    "1.3.101.112": ("Ed25519", "ed25519"),
    "1.3.101.113": ("Ed448", "ed448"),
}

PUBLIC_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "rsa",
    "1.2.840.10045.2.1": "ec",
    "1.3.101.110": "x25519",
    "1.3.101.111": "x448",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    "1.2.840.113549.1.1.10": "rsa",
}

CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}


def parse_certificate(der: bytes) -> CertificateInfo:
    info = CertificateInfo()
    tag, body, _ = _read(der, 0)
    if tag != 0x30:
        raise DerError("certificate is not a SEQUENCE")
    outer = _children(body)
    if len(outer) < 2:
        raise DerError("certificate has no signature algorithm")
    sig_tag, sig_value = outer[1]
    sig_parts = _children(sig_value)
    if sig_parts and sig_parts[0][0] == 0x06:
        info.signature_oid = _oid(sig_parts[0][1])
        info.signature_algorithm = SIGNATURE_OIDS.get(info.signature_oid, (info.signature_oid, ""))[0]

    tbs = _children(outer[0][1])
    if not tbs:
        raise DerError("empty tbsCertificate")
    index = 1 if tbs[0][0] == 0xA0 else 0
    try:
        validity = _children(tbs[index + 3][1])
    except (IndexError, DerError):
        validity = []
    if len(validity) >= 2:
        info.not_before = _time_text(validity[0][0], validity[0][1])
        info.not_after = _time_text(validity[1][0], validity[1][1])
    try:
        spki = _children(tbs[index + 5][1])
    except (IndexError, DerError) as exc:
        raise DerError("malformed subjectPublicKeyInfo") from exc
    algorithm = _children(spki[0][1])
    if not algorithm:
        raise DerError("empty AlgorithmIdentifier")
    info.public_key_oid = _oid(algorithm[0][1])
    info.public_key_algorithm = PUBLIC_KEY_OIDS.get(info.public_key_oid, info.public_key_oid)
    if len(algorithm) > 1 and algorithm[1][0] == 0x06:
        curve_oid = _oid(algorithm[1][1])
        info.curve = CURVE_OIDS.get(curve_oid, curve_oid)
    if len(spki) > 1 and spki[1][0] == 0x03:
        key_bytes = spki[1][1][1:]
        if info.public_key_algorithm == "rsa":
            key_tag, key_body, _ = _read(key_bytes, 0)
            if key_tag == 0x30:
                fields = _children(key_body)
                if fields:
                    info.key_bits = _int(fields[0][1]).bit_length()
    return info
