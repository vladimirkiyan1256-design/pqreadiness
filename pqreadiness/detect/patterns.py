from __future__ import annotations

import re
from functools import lru_cache
from typing import Callable, Iterable

from .. import registry
from ..models import AlgorithmInfo
from . import lexer

Resolver = Callable[[re.Match[str]], list[AlgorithmInfo] | AlgorithmInfo | None]


def _alg(key: str, parameter: str | None = None) -> AlgorithmInfo | None:
    if parameter:
        return registry.parameterized(key, parameter)
    return registry.lookup(key)


_NAME_MAP = {
    "md2": "md2",
    "md4": "md4",
    "md5": "md5",
    "sha": "sha1",
    "sha-1": "sha1",
    "sha1": "sha1",
    "sha-256": "sha256",
    "sha256": "sha256",
    "sha-384": "sha384",
    "sha384": "sha384",
    "sha-512": "sha512",
    "sha512": "sha512",
    "sha3": "sha3",
    "sha3-256": "sha3",
    "des": "des",
    "desede": "3des",
    "3des": "3des",
    "tripledes": "3des",
    "rc2": "rc2",
    "rc4": "rc4",
    "arc4": "rc4",
    "blowfish": "blowfish",
    "hawk": "hawk",
    "aes": "aes",
    "aes-128": "aes-128",
    "aes-256": "aes-256",
    "rsa": "rsa",
    "ec": "ec",
    "ecdsa": "ecdsa",
    "ed25519": "ed25519",
    "eddsa": "eddsa",
    "ed448": "ed448",
    "dsa": "dsa",
    "dh": "dh",
    "ecdh": "ecdh",
    "x25519": "x25519",
    "bls12-381": "bls12-381",
    "bls": "bls12-381",
    "bn254": "bn254",
    "alt-bn128": "bn254",
    "bn128": "bn254",
    # Post-quantum names: the JCA string is spelled without a size
    # (`KeyPairGenerator.getInstance("ML-DSA")`), the sizes are handled by
    # `_post_quantum`, which maps the family whatever the parameter.
    "ml-kem": "ml-kem",
    "mlkem": "ml-kem",
    "kyber": "ml-kem",
    "ml-dsa": "ml-dsa",
    "mldsa": "ml-dsa",
    "dilithium": "ml-dsa",
    "slh-dsa": "slh-dsa",
    "sphincs": "slh-dsa",
    "sphincs+": "slh-dsa",
    "hashml-dsa": "hashml-dsa",
    "fn-dsa": "fn-dsa",
    "falcon": "fn-dsa",
    "lms": "lms",
    "xmss": "xmss",
}


_ALGORITHM_CONSTANT = re.compile(
    r"(?:ALG|ALGO|ALGORITHM|METHOD|DIGEST|HASH|CIPHER|CURVE|KEY_TYPE|TYPE_NAME"
    r"|JCA|TRANSFORMATION)"
    r"|_ID$|^ID$",
    re.I,
)


def _named_constant(match: re.Match[str]) -> list[AlgorithmInfo]:
    """`static final String ALG = "AES"` — только константы, названные как алгоритм.

    Тип JWK (`TYPE_VALUE = "EC"`) или просто строка не считаются криптографией:
    без явного намерения в имени это обычный литерал.
    """
    if not _ALGORITHM_CONSTANT.search(match.group(1)):
        return []
    info = algorithm_by_name(match.group(2))
    return [info] if info else []


_JWT_EC_CURVES = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}


def _jwt_algorithm(match: re.Match[str]) -> list[AlgorithmInfo]:
    """JWT `alg` is the scheme, not the digest: HS256 is HMAC-SHA256, ES256 ECDSA P-256.

    Mapping them to `rsa`/`ecdsa`/`sha256` lost both the curve and the MAC
    nature — HS256 came out as a plain SHA-256 hash asset.
    """
    name = match.group(1)
    if name.startswith(("RS", "PS")):
        info = algorithm_by_name("rsa")
    elif name in _JWT_EC_CURVES:
        info = registry.ec_info(_JWT_EC_CURVES[name], signing=True)
    elif name == "EdDSA":
        info = registry.lookup("ed25519")
    else:
        info = registry.lookup("hmac-sha256")
    return [info] if info else []


_HMAC_KEYS = {"md5": "hmac-md5", "sha1": "hmac-sha1", "sha256": "hmac-sha256"}


def _hmac_name(match: re.Match[str]) -> list[AlgorithmInfo]:
    """`Mac.getInstance("HmacMD5")` is HMAC-MD5, not HMAC-SHA1.

    The JCA spells the digest after the `Hmac` prefix, so the name has to be
    mapped as a whole; returning hmac-sha1 for every MAC was a mislabel, and
    HmacSHA256 produced no asset at all.
    """
    suffix = match.group(1).lower().replace("-", "")[4:]
    info = registry.lookup(_HMAC_KEYS[suffix]) if suffix in _HMAC_KEYS else None
    return [info] if info else []


def _hmac_digest(match: re.Match[str]) -> list[AlgorithmInfo]:
    """`createHmac('sha256')` is HMAC-SHA-256, not HMAC-SHA-1 and not nothing."""
    digest = match.group(1).lower().replace("-", "").replace("_", "")
    key = _HMAC_KEYS.get(digest)
    info = registry.lookup(key) if key else None
    return [info] if info else []


@lru_cache(maxsize=512)
def algorithm_by_name(name: str) -> AlgorithmInfo | None:
    cleaned = name.strip().lower().replace("_", "-")
    if cleaned in _NAME_MAP:
        return registry.lookup(_NAME_MAP[cleaned])
    for prefix in ("sha-", "aes-"):
        if cleaned.startswith(prefix):
            return registry.lookup(prefix.rstrip("-"))
    return registry.pqc_info(cleaned)


def _post_quantum(raw: str) -> list[AlgorithmInfo]:
    """A post-quantum identifier from any spelling: `ML-KEM-768` (NIST/JCA),
    `OQS_SIG_alg_ml_dsa_65` (liboqs), `pqcrypto.kem.ml_kem_768`, `circl/sign/dilithium`."""
    info = registry.pqc_info(raw)
    return [info] if info else []


def _pqc_string(match: re.Match[str]) -> list[AlgorithmInfo]:
    return _post_quantum(match.group(1) or match.group(0))


def _pqc_js(match: re.Match[str]) -> list[AlgorithmInfo]:
    return _post_quantum(match.group(0).strip("'\"`"))


def _rustcrypto_type(match: re.Match[str]) -> list[AlgorithmInfo]:
    """`Aes128`, `Aes256Gcm`, `ChaCha20Poly1305`: the RustCrypto name spells the size
    and the mode, so the family is invisible to the textual string rules."""
    if match.group(1):
        size = match.group(1)
        key = "aes" if size == "192" else "aes-" + size
        return [a for a in (registry.lookup(key),) if a]
    return [a for a in (registry.lookup("chacha20"),) if a]


def _cipher_name(match: re.Match[str]) -> list[AlgorithmInfo]:
    spec = match.group(1).lower()
    found: list[AlgorithmInfo] = []
    if "3des" in spec or "desede" in spec:
        found.append(registry.lookup("3des"))
    elif "rc2" in spec:
        found.append(registry.lookup("rc2"))
    elif "des" in spec:
        found.append(registry.lookup("des"))
    elif "rc4" in spec or "arc4" in spec:
        found.append(registry.lookup("rc4"))
    elif "chacha" in spec:
        found.append(registry.lookup("chacha20"))
    elif "aes" in spec:
        size = "256" if "256" in spec else "128" if "128" in spec else None
        found.append(_alg("aes", size))
    if "ecb" in spec:
        for info in found:
            if info.key in ("aes", "des", "3des"):
                found.append(registry.parameterized(info.key, info.parameter, f"{info.label}-ECB"))
                break
    return found


def _cffi_symbol(match: re.Match[str]) -> list[AlgorithmInfo]:
    """Символ libcrypto в python-обёртке: `_lib.RSA_generate_key_ex`, `_lib.EVP_PKEY_EC`."""
    if match.group(2):
        return _native_key(match.group(2))
    symbol = match.group(1)
    if symbol.startswith("RSA_"):
        return _native_key("rsa")
    if symbol.startswith("DSA_"):
        return _native_key("dsa")
    return _native_key("ecdsa")


def _native_key(name: str) -> list[AlgorithmInfo]:
    """Имя из нативного API (rsa::, crypto/ecdsa, forge.pki.rsa) → алгоритм."""
    key = {
        "rsa": "rsa", "ecc": "ec", "ec": "ec", "ecp": "ec", "ecdsa": "ecdsa", "dsa": "dsa",
        "ed25519": "ed25519", "ed25519_dalek": "ed25519", "ed448": "ed448",
        "p256": "ecdsa", "p384": "ecdsa", "p521": "ecdsa", "k256": "ecdsa",
        "secp256k1": "ecdsa",
        "eddsa": "eddsa",
        "x25519": "x25519", "bls12-381": "bls12-381", "bls12_381": "bls12-381",
        "dh": "dh", "ecdh": "ecdh",
    }.get(name.lower())
    return [a for a in (registry.lookup(key),) if a] if key else []


def _rustcrypto_hash(match: re.Match[str]) -> list[AlgorithmInfo]:
    """`Sha256`, `Sha3_256`, `Blake2b512`: the RustCrypto hash type spells the
    algorithm, and no string literal ever names it (a `use sha2::Sha256` alone
    used to produce nothing)."""
    name = match.group(1).lower()
    if name.startswith(("sha3", "keccak", "shake")):
        key = "sha3"
    elif name.startswith("blake2"):
        key = "blake2"
    elif name.startswith("sha384"):
        key = "sha384"
    elif name.startswith("sha512"):
        key = "sha512"
    elif name.startswith("sha1"):
        key = "sha1"
    elif name == "md5":
        key = "md5"
    else:
        key = "sha256"
    return [a for a in (registry.lookup(key),) if a]


def _pycryptodome_cipher(match: re.Match[str]) -> list[AlgorithmInfo]:
    """`Crypto.Cipher.AES` / `from Crypto.Cipher import AES, DES3`: PyCryptodome
    names the cipher as a module attribute, so no call ever carries it."""
    name = (match.group(1) or match.group(2) or "").lower()
    key = {"aes": "aes", "des": "des", "des3": "3des", "chacha20": "chacha20"}.get(name)
    return [a for a in (registry.lookup(key),) if a] if key else []


def _weak_digest(match: re.Match[str]) -> list[AlgorithmInfo]:
    """Префиксная форма слабого дигеста: `SHA1_Init`, `mbedtls_sha1_ret`, `GCRY_MD_MD5`."""
    text = match.group(0).lower()
    return [a for a in (algorithm_by_name("md5" if "md5" in text else "sha1"),) if a]


def _py_ecc_curve(match: re.Match[str]) -> list[AlgorithmInfo]:
    key = "bls12-381" if "bls" in match.group(0).lower() else "bn254"
    return [a for a in (registry.lookup(key),) if a]


def _pairing_curve(match: re.Match[str]) -> list[AlgorithmInfo]:
    text = match.group(0).lower().replace("-", "_")
    key = "bls12-381" if "381" in text or "bls12" in text or text.startswith("blst") else "bn254"
    return [a for a in (registry.lookup(key),) if a]


def _digest_of_java_signature(match: re.Match[str]) -> list[AlgorithmInfo]:
    spec = match.group(1).lower()
    found: list[AlgorithmInfo] = []
    # `SLH-DSA`, `ML-DSA`, `HashML-DSA` and `FN-DSA` are post-quantum names with
    # "DSA" inside; without this they were reported as the classical DSA scheme.
    post_quantum = registry.pqc_info(spec)
    if post_quantum is not None:
        found.append(post_quantum)
    if "sha1" in spec or "sha-1" in spec:
        found.append(registry.lookup("sha1"))
    if "md5" in spec:
        found.append(registry.lookup("md5"))
    if post_quantum is not None:
        return found
    if "rsa" in spec:
        found.append(registry.lookup("rsa"))
    elif "ecdsa" in spec:
        found.append(registry.lookup("ecdsa"))
    elif "dsa" in spec:
        found.append(registry.lookup("dsa"))
    elif "ed25519" in spec:
        found.append(registry.lookup("ed25519"))
    return found


def _protocol_name(match: re.Match[str]) -> list[AlgorithmInfo]:
    raw = match.group(1).lower().replace("_", "").replace(".", "")
    mapping = {
        "tlsv1": "tlsv1.0",
        "tlsv10": "tlsv1.0",
        "tlsv11": "tlsv1.1",
        "tlsv12": "tlsv1.2",
        "tlsv13": "tlsv1.3",
        "sslv3": "sslv3",
    }
    key = mapping.get(raw)
    return [registry.lookup(key)] if key else []


RULES: list[tuple[frozenset[str], re.Pattern[str], Resolver]] = [
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'MessageDigest\.getInstance\(\s*"([^"]+)"'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'Signature\.getInstance\(\s*"([^"]+)"'),
        _digest_of_java_signature,
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'Cipher\.getInstance\(\s*"([^"]+)"'),
        _cipher_name,
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'KeyPairGenerator\.getInstance\(\s*"([^"]+)"'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'\bString\s+([A-Za-z_]\w*)\s*=\s*"([^"]+)"'),
        _named_constant,
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'KeyAgreement\.getInstance\(\s*"([^"]+)"'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'Mac\.getInstance\(\s*"(Hmac[A-Za-z0-9-]+)"'),
        _hmac_name,
    ),
    (
        frozenset({"java", "kt", "scala"}),
        re.compile(r'SSLContext\.getInstance\(\s*"(TLSv1(?:\.\d)?|SSLv3)"'),
        _protocol_name,
    ),
    (
        frozenset({"go"}),
        re.compile(r'"crypto/(md5|sha1|des|rc4)"'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\btls\.VersionTLS(10|11|12|13)\b'),
        lambda m: [a for a in (registry.lookup({"10": "tlsv1.0", "11": "tlsv1.1",
                                                "12": "tlsv1.2", "13": "tlsv1.3"}[m.group(1)]),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\b(md5|sha1)\.(?:New|Sum)'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\b(rsa|ecdsa|ed25519)\.GenerateKey\b'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\bcurve25519\.(?:X25519|Basepoint|ScalarBaseMult)\b'
                   r'|"golang\.org/x/crypto/curve25519"'),
        lambda m: [a for a in (registry.lookup("x25519"),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\bedwards25519\.(?:Point|Scalar|NewIdentityPoint)\b'
                   r'|"filippo\.io/edwards25519"'),
        lambda m: [a for a in (registry.lookup("ed25519"),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'^package (rsa|ecdsa|ed25519|dsa)\b', re.M),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'cs\.opensource\.google/go/go/[^\s]*[:/]src/crypto/(rsa|ecdsa|ed25519|dsa|md5|sha1)\b'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\bRistretto255\b'),
        lambda m: [a for a in (registry.lookup("ristretto255"),) if a],
    ),
    (
        frozenset({"rs"}),
        re.compile(r'\bx25519::|\buse\b[^;\n]*\bx25519\b'),
        lambda m: [a for a in (registry.lookup("x25519"),) if a],
    ),
    (
        frozenset({"rs"}),
        re.compile(r"\b(Sha1|Sha256|Sha384|Sha512|Sha512_224|Sha512_256"
                   r"|Sha3_(?:224|256|384|512)|Keccak(?:224|256|384|512)"
                   r"|Shake(?:128|256)|Blake2b(?:512|384|256)?|Blake2s|Md5)\b"),
        _rustcrypto_hash,
    ),
    (
        frozenset({"rs"}),
        re.compile(r"\bAes(128|192|256)(?:Gcm|GcmSiv|Ctr|Cbc|Ecb|Xts)?\b"
                   r"|\bChaCha(?:20|12|8)Poly1305\b"),
        _rustcrypto_type,
    ),
    (
        frozenset({"go"}),
        re.compile(r'\b(aes|des|rc4)\.New(?:Cipher|CipherGCM|CipherCBC|TripleDESCipher)\b'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"go"}),
        re.compile(r'\bx509\.(SHA1|MD5|ECDSA|Ed25519|SHA256|SHA384|SHA512)(?:With\w+)?\b'),
        lambda m: [a for a in (
            registry.lookup("sha1") if m.group(1) == "SHA1"
            else registry.lookup("md5") if m.group(1) == "MD5"
            else registry.lookup("ecdsa") if m.group(1) == "ECDSA"
            else registry.lookup("ed25519") if m.group(1) == "Ed25519"
            else registry.lookup(m.group(1).lower()),) if a],
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        # noble-curves: the curve is a module export, not a call argument
        re.compile(r'\bfrom\s+[\'"]@noble/curves/(secp256k1|p256|p384|p521|ed25519|ed448|x25519|bls12-381)'
                   r'|@noble/curves/(secp256k1|p256|p384|p521|ed25519|ed448|x25519|bls12-381)\b'
                   r'|(?<![\w$.])(secp256k1|p256|p384|p521|ed25519|ed448|x25519|bls12_381)\s*\.'),
        lambda m: _native_key(m.group(1) or m.group(2) or m.group(3)),
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'createHash\(\s*[\'"]([^\'"]+)'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'createHmac\(\s*[\'"]([^\'"]+)'),
        _hmac_digest,
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'createCipheriv?\(\s*[\'"]([^\'"]+)'),
        _cipher_name,
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'algorithm:\s*[\'"](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|HS256|HS384|HS512|EdDSA)'),
        _jwt_algorithm,
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bEVP_(md5|sha1)\(\)'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\b(SSLv3|TLSv1|TLSv1_1)_method\('),
        _protocol_name,
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bRSA_generate_key(_ex)?\('),
        lambda m: [registry.lookup("rsa")],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\b(DES_|RC4_)'),
        lambda m: [registry.lookup("des") if m.group(1) == "DES_" else registry.lookup("rc4")],
    ),
    (
        frozenset({"php", "rb", "pl"}),
        re.compile(r'\b(md5|sha1)\s*\('),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"py"}),
        re.compile(
            r'\bpy_ecc\.(?:bls(?:12_381)?|optimized_bls12_381|bn128|bn254|optimized_bn128|alt_bn128)\b'
            r'|\bfrom\s+py_ecc\.(?:bls(?:12_381)?|optimized_bls12_381|bn128|bn254|optimized_bn128|alt_bn128)\b'
        ),
        _py_ecc_curve,
    ),
    (
        frozenset({"py"}),
        re.compile(r'\bhashlib\.(md5|sha1|sha256|sha512|sha3_256)\b'),
        lambda m: [a for a in (algorithm_by_name(m.group(1).replace("_", "-")),) if a],
    ),
    (
        frozenset({"py"}),
        re.compile(r'\bCrypto\.PublicKey\.(RSA|ECC|DSA)\b|\bfrom\s+Crypto\.PublicKey\s+import\s+(?:[^"\n]*,\s*)?(RSA|ECC|DSA)\b'),
        lambda m: _native_key(m.group(1) or m.group(2)),
    ),
    (
        frozenset({"py"}),
        re.compile(r'\bCrypto\.Cipher\.(AES|DES3?|ChaCha20)\b'
                   r'|\bfrom\s+Crypto\.Cipher\s+import\s+[^\n]*?(AES|DES3?|ChaCha20)\b'),
        _pycryptodome_cipher,
    ),
    (
        frozenset({"py"}),
        re.compile(r'cryptography\.hazmat\.primitives\.asymmetric\.(rsa|ec|dsa|ed25519)\b'
                   r'|from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+(?:[^\n]*,\s*)?(rsa|ec|dsa|ed25519)\b'),
        lambda m: _native_key(m.group(1) or m.group(2)),
    ),
    (
        frozenset({"py"}),
        re.compile(r'\b(rsa|ec|dsa|ed25519)\.generate_private_key\b'),
        lambda m: _native_key(m.group(1)),
    ),
    (
        frozenset({"py"}),
        # an EC key is ECDH by default; signing with it is ECDSA, and a file that
        # only signs had no signature asset at all
        re.compile(r'\bec\.ECDSA\s*\(|\becdsa\.(?:\w+\.)?(?:SigningKey|VerifyingKey)\b'),
        lambda m: [a for a in (registry.lookup("ecdsa"),) if a],
    ),
    (
        frozenset({"py"}),
        re.compile(r'\bhashes\.(MD5|SHA1)\b|\b(?:MD5|SHA1)\(\)|\b(MD5|SHA1)\.new\('),
        lambda m: [a for a in (algorithm_by_name(m.group(1) or m.group(2)),) if a],
    ),
    (
        frozenset({"py"}),
        re.compile(
            r'\b(?:_lib|lib|libcrypto|ffi)\.'
            r'(EVP_PKEY_(RSA|EC|DSA|DH)'
            r'|RSA_(?:generate_key|new|check_key)\w*'
            r'|EC_KEY_(?:new_by_curve_name|generate_key)'
            r'|DSA_(?:new|generate_key)\w*)\b'
        ),
        _cffi_symbol,
    ),
    (
        frozenset({"rs"}),
        # `k256::elliptic_curve::PrimeField` is a trait bound, not a curve operation:
        # matching it made every generic bound look like an ECDSA use site.
        # `k256::sha2`/`k256::digest` are the crate's re-exported hash, not a signature
        # (zkevm-circuits/src/witness/keccak.rs was reported as ECDSA), and the
        # `secp256k1` crate is ECDSA in Rust and used to be missed entirely.
        re.compile(r'\b(rsa|ecdsa|ed25519_dalek|dsa)::'
                   r'|\b(p256|p384|p521|k256|secp256k1)::(?!elliptic_curve|sha2|digest|sha256)'),
        lambda m: _native_key(m.group(1) or m.group(2)),
    ),
    (
        frozenset({"rs"}),
        re.compile(r'\bRsa(?:Private|Public)Key\b|\bpkcs1v15\b|\bpss::'),
        lambda m: [a for a in (registry.lookup("rsa"),) if a],
    ),
    (
        frozenset({"rs"}),
        # The crate is a curve implementation, not an API wrapper: nobody there calls
        # `x25519::` or `ed25519_dalek::`, so the repo showed one asset for 77 files.
        # Only the modules that name their curve count; `scalar`/`constants` are shared.
        re.compile(r'\bcurve25519[-_]dalek::(ristretto|montgomery|edwards)\b'
                   r'|\bx25519[-_]dalek\b'),
        lambda m: [a for a in (registry.lookup(
            {"ristretto": "ristretto255", "montgomery": "x25519",
             "edwards": "ed25519"}.get(m.group(1) or "", "x25519")),) if a],
    ),
    (
        frozenset({"rs"}),
        re.compile(r'\b(sha1|md5)::(?:Sha1|Md5|Digest)\b'),
        lambda m: [a for a in (algorithm_by_name(m.group(1)),) if a],
    ),
    (
        frozenset({"rs"}),
        re.compile(r'\b(RSA_PKCS1|RSA_PSS|ECDSA_P\d+)\w*\b'),
        lambda m: _native_key("rsa" if m.group(1).startswith("RSA") else "ecdsa"),
    ),
    (
        frozenset({"go"}),
        re.compile(r'"crypto/(rsa|ecdsa|ed25519|dsa)"'),
        lambda m: _native_key(m.group(1)),
    ),
    (
        frozenset({"go"}),
        re.compile(r'\b(rsa|ecdsa|ed25519|dsa)\.(?:Sign\w*|Verify\w*|Encrypt\w*|Decrypt\w*|GenerateKey\w*|New\w*Key)\b'),
        lambda m: _native_key(m.group(1)),
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'\bforge\.pki\.(rsa|ecdsa|ed25519|dsa)\b'),
        lambda m: _native_key(m.group(1)),
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'\bgenerateKeyPair(?:Sync)?\(\s*[\'"](rsa|ec|dsa|ed25519)[\'"]'),
        lambda m: _native_key(m.group(1)),
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'[\'"](RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|Ed25519)[\'"]'),
        lambda m: [a for a in (algorithm_by_name(
            {"RSASSA-PKCS1-v1_5": "rsa", "RSA-PSS": "rsa", "RSA-OAEP": "rsa",
             "ECDSA": "ecdsa", "Ed25519": "ed25519"}[m.group(1)]),) if a],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bmbedtls_(rsa|ecdsa|ecp|dsa)_\w+\b'),
        lambda m: _native_key(m.group(1)),
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bwolfSSL_(RSA|ECC|ECDSA|DSA)\w*\b'),
        lambda m: _native_key(m.group(1)),
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bEVP_PKEY_CTX_new_id\(\s*EVP_PKEY_(RSA|EC|DSA)\b'),
        lambda m: _native_key(m.group(1)),
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\b(EC_KEY_new_by_curve_name|EC_KEY_generate_key)\b'),
        lambda m: [a for a in (registry.lookup("ecdsa"),) if a],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bDSA_generate_parameters_ex\b'),
        lambda m: [a for a in (registry.lookup("dsa"),) if a],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(
            r'\bblst_(?:pairing|miller_loop|final_exp|map_to_g[12]|p1|p2|fp12|fp6|fp2)\w*\b'
            r'|\bBLS12[-_]?381\b'
            r'|\b(?:alt_bn128|bn(?:254|128))\w*'
        ),
        _pairing_curve,
    ),
    (
        frozenset({"rs", "go"}),
        re.compile(
            r'\b(?:ark[-_]bn254|ark[-_]bls12[-_]?381)\w*'
            r'|\bhalo2(?:curves|_proofs)(?:::halo2curves)?::(?:bn256|bn254|bls12381|bls12_381)\b'
            r'|(?<!mod )\b(?:alt_bn128|altbn128|bn254|bn128|bn256)\b(?!\s*;)'
            # zksync-era uses `BLS12_381PublicKey`/`BLS12_381Signature` in its consensus
            # registry: the lowercase rule with a trailing \b never matched it.
            r'|(?<!mod )\bbls12[-_]?381\b(?!\s*;)|\bBLS12_381\w*\b|\bblst\b'
            r'|\bblst_(?:pairing|miller_loop|final_exp|map_to_g[12]|p1|p2|fp12|fp6|fp2)\w*\b'
        ),
        _pairing_curve,
    ),
    (
        frozenset({"rs", "go"}),
        re.compile(r'\bhalo2(?:curves|_proofs)(?:::halo2curves)?::(?:secp256k1|p256|p384)\b'),
        lambda m: [a for a in (registry.lookup("ecdsa"),) if a],
    ),
    (
        frozenset({"sol"}),
        re.compile(r'\becrecover\b|\bECDSA\b|\bsecp256k1\b'),
        lambda m: [a for a in (registry.lookup("ecdsa"),) if a],
    ),
    (
        frozenset({"sol"}),
        re.compile(
            r'\b(?:\w*[Pp]airing\w*|ecAdd|ecMul)\b'
            r'|\b(?:alt_bn128|bn254|bn128|bls12[-_]?381)\b'
        ),
        _pairing_curve,
    ),
    (
        frozenset({"sol"}),
        re.compile(r'\bEd25519\b'),
        lambda m: [a for a in (registry.lookup("ed25519"),) if a],
    ),
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(
            r'\b(?:SHA1|MD5)_(?:Init|Update|Final|Transform)\w*\b'
            r'|\b(?:SHA1|MD5)\(\s*[\w&*]'
            r'|\b(?!EVP_)\w+_(?:sha1|md5)(?:_\w+)?\s*\('
            r'|\b(?:GCRY_MD_(?:SHA1|MD5)|MBEDTLS_MD_(?:SHA1|MD5))\b'
        ),
        _weak_digest,
    ),
    # Post-quantum algorithms. Names come from the library that implements them:
    # liboqs macros, Rust crate paths, Go circl packages, npm packages and the
    # JCA transformation strings. PQC is detected by library, not by guessing
    # from an ordinary word, because `lms`, `xmss` and `falcon` all mean
    # something else in everyday code.
    (
        frozenset({"c", "h", "cc", "cpp", "hpp"}),
        re.compile(r'\bOQS_(?:KEM|SIG)_alg_(\w+)'),
        _pqc_string,
    ),
    (
        frozenset({"rs"}),
        re.compile(
            r'\b(ml_kem|ml_dsa|slh_dsa|hashml_dsa|fn_dsa|pqcrypto_[a-z0-9_]+'
            r'|crystals_kyber|dilithium|falcon)\b\s*(?:::|\{)'
        ),
        _pqc_string,
    ),
    (
        frozenset({"rs"}),
        re.compile(r'\b(lms|xmss)\s*::'),
        _pqc_string,
    ),
    (
        frozenset({"go"}),
        re.compile(r'["\'](?:github\.com/cloudflare/)?circl/(?:kem|sign)/(\w+)'),
        _pqc_string,
    ),
    (
        frozenset({"js", "ts", "jsx", "tsx"}),
        re.compile(r'["\'`](?:@noble/post-quantum/(?:[a-z0-9-]+)|crystals-kyber|dilithium-crystals)'),
        _pqc_js,
    ),
    (
        frozenset({"java", "kt", "scala", "cs"}),
        re.compile(
            r'\b(?:KeyFactory|KEM)\.getInstance\(\s*'
            r'"((?:HashML-DSA|ML-KEM|ML-DSA|SLH-DSA|FN-DSA|Falcon|LMS|XMSS)[A-Za-z0-9+._-]*)"'
        ),
        _pqc_string,
    ),
]


def scan_text(path: str, text: str, extension: str) -> list[tuple[AlgorithmInfo, int, str]]:
    ext = extension.lower().lstrip(".")
    hits: list[tuple[AlgorithmInfo, int, str]] = []
    masked = lexer.Text(text, ext)
    for extensions, pattern, resolver in RULES:
        if ext not in extensions:
            continue
        keep_strings = lexer.allows_strings(pattern)
        for match in pattern.finditer(text):
            kind = masked.kind(match.start())
            if kind == "comment":
                continue
            if kind == "string":
                if not keep_strings:
                    continue
                start = masked.literal_start(match.start())
                # A match nested well inside a larger literal is documentation
                # or example text ("crypto.createHash('md5')"), not a call.
                if start is not None and match.start() - start > 1:
                    continue
            found = resolver(match)
            if not found:
                continue
            if isinstance(found, AlgorithmInfo):
                found = [found]
            line = text.count("\n", 0, match.start()) + 1
            snippet = text.splitlines()[line - 1].strip()[:160]
            for info in found:
                hits.append((info, line, snippet))
    return hits


def iter_assets(path: str, text: str, extension: str) -> Iterable[tuple[AlgorithmInfo, int, str]]:
    yield from scan_text(path, text, extension)
