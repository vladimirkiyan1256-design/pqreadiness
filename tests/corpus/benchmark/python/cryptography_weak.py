from cryptography.hazmat.primitives import hashes


def weak_hash_factory():
    return hashes.MD5()
