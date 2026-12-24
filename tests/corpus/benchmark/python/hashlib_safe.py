import hashlib
import hmac
import secrets


def derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def tokens_equal(left: bytes, right: bytes) -> bool:
    return hmac.compare_digest(left, right)


def new_salt() -> bytes:
    return secrets.token_bytes(16)
