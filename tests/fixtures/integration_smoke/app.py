import hashlib
import hmac
import random

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkg.keys import digest


STATIC_NONCE = b"\x01" * 12


def handle(payload: bytes) -> str:
    return hashlib.sha1(payload).hexdigest()


def run(secret_key: bytes) -> bytes:
    return digest(secret_key)


def make_key() -> bytes:
    random.seed(42)
    return random.randbytes(32)


def seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).encrypt(STATIC_NONCE, plaintext, aad)


def authenticate(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()
