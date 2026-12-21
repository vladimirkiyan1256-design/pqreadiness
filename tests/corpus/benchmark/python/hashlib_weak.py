import hashlib


def weak_digest(data: bytes) -> bytes:
    return hashlib.md5(data).digest()
