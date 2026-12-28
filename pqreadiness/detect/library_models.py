"""§5.1/§5.4: structured models of cryptographic library calls.

A model says what a library symbol means to semantic analysis: whether it is a
cryptographic sink, a sanitizer, a validator or a source of randomness, which
data category it operates on, and — just as important — what the model cannot
prove. Only Python models drive taint propagation today; models for the other
Tier 1/2 languages are a catalog used for coverage and future front ends, and
say so in ``limits``.
"""
from __future__ import annotations

from dataclasses import dataclass

CATEGORIES = {"hash", "cipher", "mac", "kdf", "signature", "rng", "aead",
              "tls", "validator"}
ROLES = {"sink", "sanitizer", "validator", "source", "neutral"}

_PY_LIMITS = (
    "only literal or imported library names are matched",
    "user wrappers are followed through the Python call graph, not through this model",
)


@dataclass(frozen=True)
class LibraryModel:
    language: str
    library: str
    symbol: str | None   # None = every symbol of the library module
    category: str
    roles: tuple[str, ...]
    justification: str
    limits: tuple[str, ...] = ()

    def matches(self, origin: str, last: str) -> bool:
        if origin != self.library and not origin.startswith(self.library + "."):
            return False
        return self.symbol is None or self.symbol == last


def _m(language: str, library: str, symbol: str | None, category: str,
       roles: tuple[str, ...], justification: str,
       limits: tuple[str, ...] = ()) -> LibraryModel:
    return LibraryModel(language, library, symbol, category, roles,
                        justification, limits or _PY_LIMITS)


MODELS: tuple[LibraryModel, ...] = (
    _m("python", "hashlib", "md5", "hash", ("sink",),
       "MD5 is a weak hash and its input is attacker-relevant"),
    _m("python", "hashlib", "sha1", "hash", ("sink",),
       "SHA-1 is a weak hash and its input is attacker-relevant"),
    _m("python", "hashlib", "sha256", "hash", ("sanitizer", "sink"),
       "SHA-256 makes a value a fixed digest before comparison or storage"),
    _m("python", "hashlib", "sha512", "hash", ("sanitizer", "sink"),
       "SHA-512 makes a value a fixed digest before comparison or storage"),
    _m("python", "hashlib", "sha3_256", "hash", ("sanitizer", "sink"),
       "SHA3-256 makes a value a fixed digest before comparison or storage"),
    _m("python", "hashlib", "pbkdf2_hmac", "kdf", ("sanitizer", "sink"),
       "PBKDF2 derives a slow key from a password"),
    _m("python", "hashlib", "scrypt", "kdf", ("sanitizer", "sink"),
       "scrypt derives a slow key from a password"),
    _m("python", "hmac", "new", "mac", ("sink",),
       "HMAC authenticates data with a secret key"),
    _m("python", "secrets", "token_bytes", "rng", ("source",),
       "CSPRNG output is a trusted source of key/nonce material"),
    _m("python", "os", "urandom", "rng", ("source",),
       "urandom is the OS CSPRNG source for key/nonce material"),
    _m("python", "cryptography", "Cipher", "cipher", ("sink",),
       "Cipher construction feeds plaintext/key material into encryption"),
    _m("python", "cryptography", "encrypt", "cipher", ("sink",),
       "encrypt consumes plaintext and key material"),
    _m("python", "cryptography", "decrypt", "cipher", ("sink",),
       "decrypt consumes ciphertext and key material"),
    _m("python", "cryptography", "sign", "signature", ("sink",),
       "signing consumes private key material"),
    _m("python", "cryptography", "verify", "validator", ("sink", "validator"),
       "signature verification returns a boolean decision on untrusted data"),
    _m("python", "nacl", None, "cipher", ("sink",),
       "libsodium bindings take keys and messages as crypto inputs",
       ("whole library treated as a sink; per-function argument positions are not modelled",)),
    _m("python", "rsa", None, "signature", ("sink",),
       "python-rsa signs and verifies with key material",
       ("whole library treated as a sink; argument positions are not modelled",)),
    _m("python", "ecdsa", None, "signature", ("sink",),
       "python-ecdsa signs and verifies with key material",
       ("whole library treated as a sink; argument positions are not modelled",)),
    _m("python", "Crypto", None, "cipher", ("sink",),
       "PyCryptodome maps keys/messages to cryptographic sinks",
       ("whole library treated as a sink; argument positions are not modelled",)),
    _m("c", "openssl", "EVP_EncryptInit_ex", "cipher", ("sink",),
       "OpenSSL EVP encryption initialisation takes key and IV",
       ("model catalog only: the C front end does not run taint propagation",)),
    _m("c", "openssl", "EVP_DigestInit_ex", "hash", ("sink",),
       "OpenSSL digest initialisation feeds hash input",
       ("model catalog only: the C front end does not run taint propagation",)),
    _m("c", "openssl", "HMAC_Init_ex", "mac", ("sink",),
       "OpenSSL HMAC initialisation feeds key and message",
       ("model catalog only: the C front end does not run taint propagation",)),
    _m("go", "crypto/md5", "New", "hash", ("sink",),
       "crypto/md5.New creates a weak hash",
       ("model catalog only: reach_lite does not carry taint values",)),
    _m("go", "crypto/aes", "NewCipher", "cipher", ("sink",),
       "aes.NewCipher takes the encryption key",
       ("model catalog only: reach_lite does not carry taint values",)),
    _m("go", "crypto/hmac", "New", "mac", ("sink",),
       "конструктор MAC-обёртки получает ключ, известный обеим сторонам обмена",
       ("model catalog only: reach_lite does not carry taint values",)),
    _m("javascript", "crypto", "createHash", "hash", ("sink",),
       "crypto.createHash selects a hash over its input",
       ("model catalog only: JS/TS stays Tier 2 with reach_lite",)),
    _m("javascript", "crypto", "createCipheriv", "cipher", ("sink",),
       "crypto.createCipheriv takes key and IV",
       ("model catalog only: JS/TS stays Tier 2 with reach_lite",)),
    _m("java", "javax.crypto", "getInstance", "cipher", ("sink",),
       "Cipher.getInstance selects a cipher for key/message processing",
       ("model catalog only: JVM front end does not run taint propagation",)),
    _m("java", "java.security", "getInstance", "hash", ("sink",),
       "MessageDigest.getInstance selects a hash over its input",
       ("model catalog only: JVM front end does not run taint propagation",)),
)


def models(language: str | None = None) -> list[LibraryModel]:
    return [m for m in MODELS if language is None or m.language == language]


def lookup(language: str, origin: str, last: str) -> list[LibraryModel]:
    """All models matching a dotted call origin and its last name segment."""
    return [m for m in MODELS
            if m.language == language and m.matches(origin, last)]


def roles(language: str, origin: str, last: str) -> set[str]:
    return {role for m in lookup(language, origin, last) for role in m.roles}


def validate() -> list[str]:
    """Return a list of model invariants violated (empty means valid)."""
    problems: list[str] = []
    seen: set[tuple[str, str, str | None]] = set()
    for model in MODELS:
        key = (model.language, model.library, model.symbol)
        if key in seen:
            problems.append(f"duplicate model {key}")
        seen.add(key)
        if model.category not in CATEGORIES:
            problems.append(f"{key}: unknown category {model.category!r}")
        if not model.roles or not set(model.roles) <= ROLES:
            problems.append(f"{key}: invalid roles {model.roles!r}")
        if not model.justification.strip():
            problems.append(f"{key}: missing justification")
        if not model.limits:
            problems.append(f"{key}: missing limits")
    return problems
