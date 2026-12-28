import hashlib


def digest(key: bytes) -> bytes:
    return hashlib.md5(key).digest()


def tag(key: bytes) -> bytes:
    return hashlib.sha256(key).digest()
