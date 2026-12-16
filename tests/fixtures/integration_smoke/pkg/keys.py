import hashlib


def digest(key: bytes) -> bytes:
    return hashlib.md5(key).digest()
