from Crypto.Protocol.KDF import scrypt


def derive_key(password: bytes, salt: bytes) -> bytes:
    return scrypt(password, salt, 32, N=2**14, r=8, p=1)
