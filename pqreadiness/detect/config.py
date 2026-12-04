from __future__ import annotations

import re

from .. import registry
from ..models import AlgorithmInfo

WEAK_CIPHER_TOKENS = {
    "cbc3": "3des",
    "rc4": "rc4",
    "arcfour": "rc4",
    "3des": "3des",
    "desede": "3des",
    " des": "des",
    "des-cbc": "des",
}

WEAK_SSH_TOKENS = {
    "3des": "3des",
    "des-cbc": "des",
    "arcfour": "rc4",
    "hmac-md5": "md5",
    "hmac-sha1": "sha1",
    "diffie-hellman-group1": "dh",
    "diffie-hellman-group14-sha1": "dh",
}

_PROTOCOL_RE = re.compile(r"\b(SSLv3|TLSv1(?:[._][0-3])?)\b", re.I)

PROTOCOL_KEYS = {
    "sslv3": "sslv3",
    "tlsv1": "tlsv1.0",
    "tlsv1.0": "tlsv1.0",
    "tlsv1.1": "tlsv1.1",
    "tlsv1_1": "tlsv1.1",
}


def _line_hits(line: str, number: int, stripped: str) -> list[tuple[AlgorithmInfo, int, str]]:
    lowered = line.lower()
    hits: list[tuple[AlgorithmInfo, int, str]] = []

    # A disabled algorithm is remediation, not a finding.
    if "disabledalgorithms" in lowered or "legacyalgorithms" in lowered:
        return hits

    if "crypto.policy" in lowered and "limited" in lowered:
        info = registry.lookup("aes-128")
        if info:
            hits.append((info, number, stripped))

    if "seclevel" in lowered:
        match = re.search(r"seclevel\s*[=:]\s*([01])\b", lowered)
        if match:
            info = registry.lookup("aes-128")
            if info:
                hits.append((info, number, stripped))

    if "ssl_protocols" in lowered or "sslprotocol" in lowered or "minprotocol" in lowered:
        for match in _PROTOCOL_RE.finditer(line):
            if match.start() > 0 and line[match.start() - 1] == "-":
                continue
            key = PROTOCOL_KEYS.get(match.group(1).lower())
            info = registry.lookup(key) if key else None
            if info:
                hits.append((info, number, stripped))

    if "ssl_ciphers" in lowered or "ciphersuite" in lowered or "ciphers" in lowered or "ssl-default-bind-ciphers" in lowered:
        for token, key in WEAK_CIPHER_TOKENS.items():
            if token in lowered:
                info = registry.lookup(key)
                if info:
                    hits.append((info, number, stripped))
                break

    if "kexalgorithms" in lowered or "macs" in lowered or "ciphers" in lowered:
        for token, key in WEAK_SSH_TOKENS.items():
            if token in lowered:
                info = registry.lookup(key)
                if info:
                    hits.append((info, number, stripped))
                break
    return hits


def scan_config(path: str, text: str) -> list[tuple[AlgorithmInfo, int, str]]:
    hits: list[tuple[AlgorithmInfo, int, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        hits.extend(_line_hits(line, number, stripped[:160]))
    return hits


def looks_like_config(path: str, text: str) -> bool:
    lowered = path.lower()
    if lowered.endswith(("nginx.conf", "apache2.conf", "httpd.conf", "haproxy.cfg")):
        return True
    if lowered.endswith(("sshd_config", "ssh_config", "java.security")):
        return True
    if lowered.endswith((".properties", ".cfg", ".cnf")) and (
        "jdk.tls" in text or "crypto.policy" in text
    ):
        return True
    if lowered.endswith(".conf") and ("ssl_" in text or "sslprotocol" in text.lower()):
        return True
    return False
