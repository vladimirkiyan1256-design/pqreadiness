"""What the algorithm is used *for*, and what that changes about its risk.

The same primitive is a different problem depending on the call site: a KEM
protects traffic against harvest-now-decrypt-later, a signature protects a
release from forgery after the fact, a hash protects an archive.  Detection
already keeps the call site; this module names the use and attaches the risk
that actually applies, instead of one generic paragraph per algorithm.

Categories (``category``) are the problem classes of a finding; they are
separate from severity and from the post-quantum verdict, so a report can say
"this is an implementation bug, not a quantum risk".
"""
from __future__ import annotations

import re

SIGNATURE = "signature"
KEY_EXCHANGE = "key_exchange"
ENCRYPTION = "encryption"
KEYGEN = "keygen"
HASH = "hash"
MAC = "mac"
UNKNOWN = "unknown"

CATEGORIES = ("implementation_bug", "pq_risk", "weak_primitive",
              "configuration_risk", "supply_chain")

_SIGN_WORDS = re.compile(
    r"\b(?:sign|signature|verify|verif|dsa|ecdsa|ed25519|rsassa|rsapss|"
    r"protectedHeaders|jwt)\w*\b", re.IGNORECASE)
_EXCHANGE_WORDS = re.compile(
    r"\b(?:exchange|kem|encaps|decaps|dh|ecdh|keyagreement|key_agreement|"
    r"kx|handshake|sharedsecret)\w*\b", re.IGNORECASE)
_ENCRYPT_WORDS = re.compile(
    r"\b(?:encrypt|decrypt|cipher|pkcs1|oaep|seal|wrap)\w*\b", re.IGNORECASE)
_KEYGEN_WORDS = re.compile(
    r"\b(?:generate|keygen|genkey|newkey|createkey|keypair)\w*\b", re.IGNORECASE)
_HASH_WORDS = re.compile(r"\b(?:hash|digest|sha\d*|md5|sum)\w*\b", re.IGNORECASE)
_MAC_WORDS = re.compile(r"\b(?:mac|hmac|tag|cmac|poly1305)\w*\b", re.IGNORECASE)
_TLS_PROTOCOL_WORDS = re.compile(
    r"(?i)\bSSL\s*/\s*TLS\b|(?:протокол\w*|protocol)\s+(?:SSL|TLS)|"
    r"(?:SSL|TLS)\s+(?:protocol|протокол\w*)")


def usage_context(asset) -> str:
    """The use named by the call site, falling back to the algorithm family."""
    info = asset.algorithm
    evidence = asset.evidence or ""
    primitive = (info.primitive or "").lower()
    if _TLS_PROTOCOL_WORDS.search(evidence):
        return KEY_EXCHANGE
    for pattern, context in ((_EXCHANGE_WORDS, KEY_EXCHANGE),
                             (_SIGN_WORDS, SIGNATURE),
                             (_ENCRYPT_WORDS, ENCRYPTION),
                             (_KEYGEN_WORDS, KEYGEN),
                             (_MAC_WORDS, MAC),
                             (_HASH_WORDS, HASH)):
        if pattern.search(evidence):
            return context
    if primitive in ("kem", "key exchange", "key_exchange"):
        return KEY_EXCHANGE
    if primitive in ("signature",):
        return SIGNATURE
    if primitive in ("hash",):
        return HASH
    if primitive in ("mac",):
        return MAC
    if primitive in ("cipher", "encryption", "pke"):
        return ENCRYPTION
    return UNKNOWN


def category(asset) -> str:
    """The problem class of a finding; misuse outranks a quantum verdict."""
    info = asset.algorithm
    surface = (asset.surface or "").lower()
    if getattr(asset, "bug", "") or (info.primitive or "").lower() in (
            "misuse", "crypto misuse", "mode misuse"):
        return "implementation_bug"
    if (info.primitive or "").lower() in ("configuration", "misconfiguration"):
        return "configuration_risk"
    if getattr(asset, "vendored", False) or surface in ("dependency", "sbom", "lock"):
        return "supply_chain"
    if info.quantum_vulnerable:
        return "pq_risk"
    if surface in ("config", "tls", "endpoint", "cloud", "certificate"):
        return "configuration_risk"
    if info.deprecated or info.severity in ("critical", "high"):
        return "weak_primitive"
    return "weak_primitive"


def risk_text(asset) -> str:
    """One sentence of risk that matches the use, not just the algorithm."""
    info = asset.algorithm
    context = usage_context(asset)
    if info.quantum_vulnerable:
        if context in (KEY_EXCHANGE, ENCRYPTION):
            return ("Harvest-now-decrypt-later: traffic recorded today can be decrypted "
                    "once a cryptographically relevant quantum computer exists.")
        if context == SIGNATURE:
            return ("Post-quantum forgery: signatures verified years from now can be "
                    "forged then unless the key or the signature format is replaced.")
        if context == HASH:
            return ("Collision and preimage resistance drop under Grover's algorithm; "
                    "long-lived integrity proofs need a longer or post-quantum hash.")
        return ("Quantum-vulnerable primitive; the migration deadline is set by the "
                "longest-lived artefact it protects.")
    if info.deprecated:
        return f"{info.label} is deprecated by its own ecosystem and fails current policy."
    return info.note or "No post-quantum exposure for this use today."
