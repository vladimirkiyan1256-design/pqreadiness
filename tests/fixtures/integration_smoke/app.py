import hashlib
import hmac
import random

from pkg.keys import digest


def handle(payload: bytes) -> str:
    return hashlib.sha1(payload).hexdigest()


def run(secret_key: bytes) -> bytes:
    return digest(secret_key)


def make_key() -> bytes:
    random.seed(42)
    return random.randbytes(32)


STATIC_NONCE = b"\x01" * 16


def seal_nonce(key: bytes, data: bytes) -> bytes:
    nonce = STATIC_NONCE
    return hashlib.sha256(key + nonce + data).digest()


IV = b"\x00" * 16


def seal_iv(key: bytes, data: bytes) -> bytes:
    iv = IV
    return hmac.new(key, data + iv, hashlib.sha256).digest()
