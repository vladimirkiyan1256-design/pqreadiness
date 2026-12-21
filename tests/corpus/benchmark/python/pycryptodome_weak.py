from Crypto.Cipher import DES


def weak_cipher(key: bytes):
    return DES.new(key, DES.MODE_ECB)
