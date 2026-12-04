from __future__ import annotations

import re
from typing import Callable, Iterable

from .. import registry
from ..models import AlgorithmInfo

Resolver = Callable[[re.Match[str]], list[AlgorithmInfo] | AlgorithmInfo | None]


def _alg(key: str, parameter: str | None = None) -> AlgorithmInfo | None:
    if parameter:
        return registry.parameterized(key, parameter)
    return registry.lookup(key)


_NAME_MAP = {
    "md2": "md5",
    "md4": "md5",
    "md5": "md5",
    "sha": "sha1",
    "sha-1": "sha1",
    "sha1": "sha1",
    "sha-256": "sha256",
    "sha256": "sha256",
    "sha-384": "sha384",
    "sha384": "sha384",
    "sha-512": "sha512",
    "sha512": "sha512",
    "sha3": "sha3",
    "sha3-256": "sha3",
    "des": "des",
    "desede": "3des",
    "3des": "3des",
    "tripledes": "3des",
    "rc2": "des",
    "rc4": "rc4",
    "arc4": "rc4",
    "blowfish": "blowfish",
    "hawk": "hawk",
    "aes": "aes",
    "aes-128": "aes-128",
    "aes-256": "aes-256",
    "rsa": "rsa",
    "ec": "ecdsa",
    "ecdsa": "ecdsa",
    "ed25519": "ed25519",
    "eddsa": "ed25519",
    "ed448": "ed448",
    "dsa": "dsa",
    "dh": "dh",
    "ecdh": "ecdh",
    "x25519": "x25519",
}


_ALGORITHM_CONSTANT = re.compile(
    r"(?:ALG|ALGO|ALGORITHM|METHOD|DIGEST|HASH|CIPHER|CURVE|KEY_TYPE|TYPE_NAME"
    r"|JCA|TRANSFORMATION)"
    r"|_ID$|^ID$",
    re.I,
)


def _named_constant(match: re.Match[str]) -> list[AlgorithmInfo]:
    """`static final String ALG = "AES"` — только константы, названные как алгоритм.

    Тип JWK (`TYPE_VALUE = "EC"`) или просто строка не считаются криптографией:
    без явного намерения в имени это обычный литерал.
    """
    if not _ALGORITHM_CONSTANT.search(match.group(1)):
        return []
    info = algorithm_by_name(match.group(2))
    return [info] if info else []


def algorithm_by_name(name: str) -> AlgorithmInfo | None:
    cleaned = name.strip().lower().replace("_", "-")
    if cleaned in _NAME_MAP:
        return registry.lookup(_NAME_MAP[cleaned])
    for prefix in ("sha-", "aes-"):
        if cleaned.startswith(prefix):
            return registry.lookup(prefix.rstrip("-"))
    return None


def _cipher_name(match: re.Match[str]) -> list[AlgorithmInfo]:
    spec = match.group(1).lower()
    found: list[AlgorithmInfo] = []
    if "3des" in spec or "desede" in spec:
        found.append(registry.lookup("3des"))
    elif "des" in spec:
        found.append(registry.lookup("des"))
    elif "rc4" in spec or "arc4" in spec:
        found.append(registry.lookup("rc4"))
    elif "chacha" in spec:
        found.append(registry.lookup("chacha20"))
    elif "aes" in spec:
        size = "256" if "256" in spec else "128" if "128" in spec else None
        found.append(_alg("aes", size))
    if "ecb" in spec:
        for info in found:
            if info.key in ("aes", "des", "3des"):
                found.append(registry.parameterized(info.key, info.parameter, f"{info.label}-ECB"))
                break
    return found


def _digest_of_java_signature(match: re.Match[str]) -> list[AlgorithmInfo]:
    spec = match.group(1).lower()
    found: list[AlgorithmInfo] = []
    if "sha1" in spec or "sha-1" in spec:
        found.append(registry.lookup("sha1"))
    if "md5" in spec:
        found.append(registry.lookup("md5"))
    if "rsa" in spec:
        found.append(registry.lookup("rsa"))
    elif "ecdsa" in spec:
        found.append(registry.lookup("ecdsa"))
    elif "dsa" in spec:
        found.append(registry.lookup("dsa"))
    elif "ed25519" in spec:
        found.append(registry.lookup("ed25519"))
    return found


def _protocol_name(match: re.Match[str]) -> list[AlgorithmInfo]:
    raw = match.group(1).lower().replace("_", "").replace(".", "")
    mapping = {
        "tlsv1": "tlsv1.0",
        "tlsv10": "tlsv1.0",
        "tlsv11": "tlsv1.1",
        "tlsv12": "tlsv1.2",
        "tlsv13": "tlsv1.3",
        "sslv3": "sslv3",
    }
    key = mapping.get(raw)
    return [registry.lookup(key)] if key else []


RULES: list[tuple[frozenset[str], re.Pattern[str], Resolver]] = [
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'MessageDigest\.getInstance\(\s*"([^"]+)"'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'Signature\.getInstance\(\s*"([^"]+)"'),
        _digest_of_java_signature,
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'Cipher\.getInstance\(\s*"([^"]+)"'),
        _cipher_name,
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'KeyPairGenerator\.getInstance\(\s*"([^"]+)"'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'\bString\s+([A-Za-z_]\w*)\s*=\s*"([^"]+)"'),
        _named_constant,
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'KeyAgreement\.getInstance\(\s*"([^"]+)"'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'Mac\.getInstance\(\s*"(Hmac\w+)"'),
        lambda m: [a for a in (registry.lookup("hmac-sha1"),) if "md5" in m.group(1).lower() or "sha1" in m.group(1).lower()],
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'SSLContext\.getInstance\(\s*"(TLSv1(?:\.\d)?|SSLv3)"'),
        _protocol_name,
    ),
    (
        frozenset({"go"}),
        re.compile(r'"crypto/(md5|sha1|des|rc4)"'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\btls\.VersionTLS(10|11|12|13)\b'),
        lambda m: [a for a in (registry.lookup({"10": "tlsv1.0", "11": "tlsv1.1",
                                                "12": "tlsv1.2", "13": "tlsv1.3"}[m.group(1)]),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\b(md5|sha1)\.(?:New|Sum)'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\b(rsa|ecdsa|ed25519)\.GenerateKey\b'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\b(aes|des|rc4)\.New(?:Cipher|CipherGCM|CipherCBC|TripleDESCipher)\b'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\bx509\.(SHA1|MD5|ECDSA|Ed25519|SHA256|SHA384|SHA512)(?:With\w+)?\b'),
        lambda m: [a for a in (
            registry.lookup("sha1") if m.group(1) == "SHA1"
            else registry.lookup("md5") if m.group(1) == "MD5"
            else registry.lookup("ecdsa") if m.group(1) == "ECDSA"
            else registry.lookup("ed25519") if m.group(1) == "Ed25519"
            else registry.lookup(m.group(1).lower()),) if a],
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'createHash\(\s*[\'"]([^\'"]+)'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'createHmac\(\s*[\'"]([^\'"]+)'),
        lambda m: [registry.lookup("hmac-sha1")] if "sha1" in m.group(1).lower() else [],
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'createCipheriv?\(\s*[\'"]([^\'"]+)'),
        _cipher_name,
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'algorithm:\s*[\'"](RS256|RS384|RS512|ES256|ES384|HS256|EdDSA)'),
        lambda m: [a for a in (algorithm_by_name("rsa" if m.group(1).startswith("RS") else "ecdsa" if m.group(1).startswith("ES") else "sha256"),) if a],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bEVP_(md5|sha1)\(\)'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\b(SSLv3|TLSv1|TLSv1_1)_method\('),
        _protocol_name,
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bRSA_generate_key(_ex)?\('),
        lambda m: [registry.lookup("rsa")],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\b(DES_|RC4_)'),
        lambda m: [registry.lookup("des") if m.group(1) == "DES_" else registry.lookup("rc4")],
    ),
    (
        frozenset({"php", "rb", "pl"}),
        re.compile(r'\b(md5|sha1)\s*\('),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"py"}),
        re.compile(r'\bhashlib\.(md5|sha1|sha256|sha512|sha3_256)\b'),
        lambda m: [a for a in (algorithm_by_name(m.group(1).replace("_", "-")),) if a],
    ),
]


def scan_text(path: str, text: str, extension: str) -> list[tuple[AlgorithmInfo, int, str]]:
    ext = extension.lower().lstrip(".")
    hits: list[tuple[AlgorithmInfo, int, str]] = []
    for extensions, pattern, resolver in RULES:
        if ext not in extensions:
            continue
        for match in pattern.finditer(text):
            found = resolver(match)
            if not found:
                continue
            if isinstance(found, AlgorithmInfo):
                found = [found]
            line = text.count("\n", 0, match.start()) + 1
            snippet = text.splitlines()[line - 1].strip()[:160]
            for info in found:
                hits.append((info, line, snippet))
    return hits


def iter_assets(path: str, text: str, extension: str) -> Iterable[tuple[AlgorithmInfo, int, str]]:
    yield from scan_text(path, text, extension)
