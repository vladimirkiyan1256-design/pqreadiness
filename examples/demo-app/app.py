import hashlib
import ssl

from cryptography.hazmat.primitives.asymmetric import rsa


def digest(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def fingerprint(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def context() -> ssl.SSLContext:
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)
