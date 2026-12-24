"""Crypto misuse that a call-by-call rule set cannot see.

The usual rules spot "this code calls SHA-1". These spot "this code calls the
right primitive, but skips the check that makes it sound": a point
deserialised without a subgroup check, a scalar accepted above the group
order, a MAC compared with memcmp. Each is a file-level pairing of a trigger
and a guard, because the guard usually lives next to the call.
"""
from __future__ import annotations

import re

from .. import registry
from . import backlog, lexer

POINT_PARSE = re.compile(r"\bblst_p[12]_(?:uncompress|deserialize)\w*\s*\(")
POINT_GUARD = re.compile(
    r"\bblst_p[12]_(?:affine_)?in_g[12]\s*\(|\bsubgroup_check\s*\(|"
    r"\bis_in_subgroup\b|\bsubgroup_checks?\b")
SCALAR_PARSE = re.compile(
    r"\bblst_scalar_from_(?:bendian|lendian|le_bytes|be_bytes)\w*\s*\(")
SCALAR_GUARD = re.compile(
    r"\bblst_scalar_fr_check\s*\(|\bis_canonical\b|\bfr_check\s*\(|\bscalar_is_valid\b")
COMPARE_CALL = re.compile(r"\b(?:memcmp|bcmp)\s*\(([^;\n]*)")
SECRETISH = re.compile(
    r"(?i)\b\w*(?:tag|mac|hmac|digest|signature|secret|privkey|private_key|"
    r"expected|sig)\b")
CONSTANT_TIME = re.compile(
    r"\b(?:CRYPTO_memcmp|timingsafe_bcmp|timingsafe_memcmp|consttime_memequal)\s*\(")
ALLOC_CALL = re.compile(
    r"\b((?:\w+\s*(?:->|\.)\s*)*\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc|realloc)\s*\([^;\n]*")
NULL_GUARD = re.compile(
    r"\bif\s*\(\s*(?:!|0\s*==|\w+\s*==\s*(?:NULL|0)\b)"
    r"|\w+\s*!=\s*(?:NULL|nullptr|0)\b|\bnullptr\s*!=")
BATCH_CALL = re.compile(
    r"\b(?:verify_\w*proof\w*_batch|verify_blob_kzg_proof_batch|"
    r"Verify\w*Batch\w*|verify_multiple_aggregate_signatures)\s*\(")
ALLOC_WINDOW = 4
C_EXTENSIONS = {"c", "h", "cc", "cpp", "cxx", "hpp"}
GO_POINT_PARSE = re.compile(
    r"\bnew\(\s*(?:blst\.)?(?:PublicKey|Signature|P1Affine|P2Affine|"
    r"blstPublicKey|blstSignature)\s*\)\s*\.\s*"
    r"(?:Uncompress|BatchUncompress|Deserialize)\s*\(")
GO_POINT_GUARD = re.compile(
    r"\.\s*(?:KeyValidate|SigValidate|InG1|InG2)\s*\(|"
    r"\bblst_p[12]_(?:affine_)?in_g[12]\s*\(")
# Points are usually declared on one line and uncompressed on the next, so the
# guard has to be looked up per variable: a KeyValidate on another key in the
# same file says nothing about this one.
GO_POINT_VAR = re.compile(
    r"\bvar\s+(\w+)\s+(?:blst\.)?(?:PublicKey|Signature|P1Affine|P2Affine|"
    r"blstPublicKey|blstSignature)\b"
    r"|(?<![\w.])(\w+)\s*(?::=|=)\s*(?:new\s*\(\s*(?:blst\.)?(?:PublicKey|Signature|"
    r"P1Affine|P2Affine|blstPublicKey|blstSignature)\s*\)"
    r"|&\s*(?:blst\.)?(?:PublicKey|P1Affine|P2Affine|blstPublicKey)\s*\{\s*\})")


def _go_guarded(text: str, var: str) -> bool:
    name = re.escape(var)
    return bool(re.search(
        rf"\b{name}\s*\.\s*(?:KeyValidate|SigValidate|InG1|InG2)\s*\(|"
        rf"\bblst_p[12]_(?:affine_)?in_g[12]\s*\([^;\n]*\b{name}\b", text))
GO_PEER_CALLBACK = re.compile(r"\bVerify(?:PeerCertificate|Connection)\s*:")
TLS_OFF = {
    "c": re.compile(r"\bSSL_CTX_set_verify\s*\([^;\n]*\bSSL_VERIFY_NONE\b|"
                    r"\bSSL_set_verify\s*\([^;\n]*\bSSL_VERIFY_NONE\b|"
                    r"\bCURLOPT_SSL_VERIFYPEER\s*,\s*0\b|"
                    r"\bCURLOPT_SSL_VERIFYHOST\s*,\s*0\b"),
    "go": re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
    "js": re.compile(r"\brejectUnauthorized\s*:\s*false\b|"
                     r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0"),
    "py": re.compile(r"\b(?:verify|check_hostname)\s*=\s*False\b|\bCERT_NONE\b|"
                     r"\b_create_unverified_context\b"),
    # a hostname verifier that always says yes, and a TrustManager whose
    # checkServerTrusted is an empty body: both accept any certificate
    "java": re.compile(r"\bset(?:Default)?HostnameVerifier\s*\([^;\n]*->\s*true\b|"
                       r"\bclass\s+\w+\s+implements\s+HostnameVerifier\b[\s\S]{0,240}?"
                       r"\bverify\s*\([^)]*\)\s*\{\s*return\s+true\s*;|"
                       r"\bcheckServerTrusted\s*\([^)]*\)\s*(?:throws\s+[^{;]+)?\{\s*\}",
                       re.S),
    "rs": re.compile(r"\bdanger_accept_invalid_certs\s*\(\s*true\s*\)|"
                     r"\bdangerous\s*\(\s*\)[\s.]*set_certificate_verifier"),
}
PKCS1_ENCRYPT = {
    "c": re.compile(r"\bRSA_public_encrypt\s*\([^;\n]*\bRSA_PKCS1_PADDING\b|"
                    r"\bRSA_PKCS1_PADDING\b[^;\n]*\b(?:RSA_public_encrypt|EVP_PKEY_encrypt)\w*\b"),
    "go": re.compile(r"\brsa\.EncryptPKCS1v15\s*\(|"
                     r"\bRSA_public_encrypt\s*\([^;\n]*\bRSA_PKCS1_PADDING\b"),
    "js": re.compile(r"\bpublicEncrypt\s*\([^;\n]*\bRSA_PKCS1_PADDING\b"),
    "py": re.compile(r"\bPKCS1_v1_5\b|\bPKCS1v15\s*\(\s*[A-Za-z_]\w*key[A-Za-z_]\w*\s*\)"),
    # the same transformation also signs, so the call alone is not the finding:
    # the loop below asks for `init(Cipher.ENCRYPT_MODE, …)` next to it
    "java": re.compile(r"\bCipher\.getInstance\s*\(\s*[\"']RSA(?:/ECB)?/PKCS1Padding[\"']"),
    "cs": re.compile(r"\bCipherUtilities\.GetCipher\s*\(\s*[\"']RSA/ECB/PKCS1Padding[\"']"),
    "rs": re.compile(r"\b[Pp]kcs1v15Encrypt\b|\bEncryptPKCS1v15\b"),
}
# A bare scheme name in Rust is a value: `use rsa::Pkcs1v15Encrypt;` and
# `pub struct Pkcs1v15Encrypt;` are definitions, `decrypt(Pkcs1v15Encrypt, …)`
# exercises the fixed side of the oracle, and doc comments merely mention it.
# The finding is the encrypt path only, so the whole line must look like one.
_RS_NOT_ENCRYPT = re.compile(
    r"^\s*(?://[!/]?|/\*)"                          # doc / regular comment
    r"|\bdecrypt\w*\s*\("
    r"|\buse\s\b|^\s*\w[\w:]*\s*\{$"                # import stmt or its wrapped group head
    r"|\b(?:pub\s+)?(?:struct|enum|trait|type|mod)\s[^{;]*\b[Pp]kcs1v15Encrypt\b"
    r"|\bimpl\s[^{;]*\b[Pp]kcs1v15Encrypt\b"
    r"|\b[Pp]kcs1v15Encrypt\s*\.\w", re.X)          # value-receiver (decrypt) call
# Same for Python: `PKCS1_v1_5.new(key)` is the cipher object, `.decrypt(ct)` is
# the fixed side, and the import merely names the module; only `.encrypt(` is the oracle.
_PY_NOT_ENCRYPT = re.compile(r"\.\s*decrypt\s*\(|^\s*(?:from\s+\w[\w.]*\s+)?import\s\b")
_PY_DECRYPT_NEAR = re.compile(r"\.\s*decrypt\s*\(")
_PY_ENCRYPT_NEAR = re.compile(r"\.\s*encrypt\s*\(")
OAEP = re.compile(r"\bRSA_PKCS1_OAEP_PADDING\b|\bOAEP\b|\bOaep\b|\boaep\b")
WEAK_RANDOM = {
    # the package may be aliased (`import mrand "math/rand"`), so the selector is
    # checked by name in the loop below, not fixed here
    # the selector must not be a field of another value: `genesis.Nonce =
    # genesisHeader.Nonce.Uint64()` converts a header field, it draws no randomness
    "go": re.compile(r"(?:(?<![\w.])(?:key|nonce|iv|salt|secret|seed|session|token)\w*"
                     r"|(?<=\.)(?:key|nonce|iv|salt|secret|seed|session)\w*)"
                     r"\s*(?::=|=)\s*"
                     # a scalar cast is a wire-header nonce or a counter, not key
                     # material: `nonce := uint64(rand.Int63())` in btcd's peer
                     r"(?!\s*(?:uint8|uint16|uint32|uint64|int8|int16|int32|int64)\()"
                     r"[^;\n]*(?<![\w.])\w+\.(?:Intn|Int63|Int31|Int|Uint32|Uint64|Read)\b"
                     r"|(?<![\w.])\w+\.Read\s*\(\s*(?:key|nonce|iv|salt|secret|seed)\w*\s*\)",
                     re.I),
    "js": re.compile(r"\b(?:key|nonce|iv|salt|secret|seed|session|token)\w*\s*=\s*"
                     r"[^;\n]*\bMath\.random\s*\(", re.I),
    "py": re.compile(r"\b(?:key|nonce|iv|salt|secret|seed|session|token)\w*(?<!_id)\s*=\s*"
                     r"[^;\n]*\brandom\.(?:random|randint|randrange|getrandbits|choice|"
                     r"randbytes|choices|sample)\s*\(", re.I),
    # `key[i] = rand()` is the array form of the same mistake
    "c": re.compile(r"\b(?:key|nonce|iv|salt|secret|seed)\w*\s*(?:\[[^\]]*\]\s*)?=\s*"
                    r"[^;\n]*\brand\s*\(\s*\)", re.I),
    # java.util.Random is a linear congruential generator, not a CSPRNG
    "java": re.compile(r"\b(?:key|nonce|iv|salt|secret|seed)\w*\s*=\s*"
                       r"[^;\n]*\bnew\s+(?:java\.util\.)?Random\s*\("
                       r"|\bnew\s+(?:java\.util\.)?Random\s*\([^;\n]*?\)\s*\.\s*nextBytes"
                       r"\s*\(\s*(?:key|iv|nonce|salt|secret|seed)\w*\s*\)", re.I),
    "rs": re.compile(r"\b(?:key|nonce|iv|salt|secret|seed)\w*\s*=\s*"
                     r"[^;\n]*\bSmallRng\b"
                     # `rand::thread_rng()` is absent on purpose: ThreadRng is a
                     # ChaCha12 CSPRNG seeded from the OS. Its documented limit is a
                     # fork or a snapshot without `reseed`, not predictability, and
                     # the old rule flagged every protocol challenge nonce.
                     , re.I),
    # .NET's Random is a linear congruential generator, like java.util.Random
    "cs": re.compile(r"\b(?:key|nonce|iv|salt|secret|seed)\w*\s*=\s*"
                     r"[^;\n]*\bnew\s+(?:System\.)?Random\s*\("
                     r"|\bnew\s+(?:System\.)?Random\s*\([^;\n]*?\)\s*\.\s*NextBytes"
                     r"\s*\(\s*(?:key|iv|nonce|salt|secret|seed)\w*\s*\)", re.I),
}
# A Random instance is often built once and reused, so `rng.NextBytes(key)` carries
# no `new Random(` on its line. The receiver is the instance, so it is looked up.
WEAK_RANDOM_REUSE = {
    "java": re.compile(r"\b(\w+)\s*\.\s*nextBytes\s*\(\s*"
                       r"(?:key|iv|nonce|salt|secret|seed)\w*\s*\)"),
    "cs": re.compile(r"\b(\w+)\s*\.\s*NextBytes\s*\(\s*"
                     r"(?:key|iv|nonce|salt|secret|seed)\w*\s*\)"),
}
# `let mut rng = SmallRng::from_entropy(); rng.fill_bytes(&mut key)` binds the
# receiver to the non-cryptographic generator on another line.
_RS_SMALL_FILL = re.compile(
    r"\b(\w+)\s*\.\s*(?:fill_bytes|fill)\s*\(\s*&?\s*mut\s+"
    r"(?:key|nonce|iv|salt|secret|seed)\w*")
WEAK_RANDOM_RECEIVER = {
    "java": r"\b(?:java\.util\.)?Random\b\s+{name}\b|"
            r"\b{name}\s*=\s*new\s+(?:java\.util\.)?Random\s*\(",
    "cs": r"\bRandom\b\s+{name}\b|\b{name}\s*=\s*new\s+(?:System\.)?Random\s*\(",
}
_MACISH = r"[\w$]*(?:mac|hmac|digest|tag|expected|computed|actual|received)[\w$]*"
# the bare side must carry the MAC word as a whole name, with digits (`mac1`) or
# its snake_case head (`hmac_value`); `tagCount` and a DOM `tag != null` stay out.
# `signature` is left out on purpose: in JS and web3 it names an RPC method
# signature (`m.signature === methodSignature`), not a MAC.
_MAC_WORD = r"\b(?:mac|hmac|digest|tag)(?:[0-9]+|_[A-Za-z0-9_$]+)?\b"
# In Java `tag` also names a DER/ASN.1 tag (`if (tag != expectedTag)`), so an
# operator comparison there needs a real MAC name on its side. Arrays.equals
# keeps `tag`: that is how an AEAD tag is compared.
_MAC_WORD_JAVA = r"\b(?:mac|hmac|digest)(?:[0-9]+|_[A-Za-z0-9_$]+)?\b"
MAC_EQUAL = {
    "go": re.compile(r"\bbytes\.Equal\s*\([^)\n]*" + _MAC_WORD, re.I),
    # a bare `tag != null` is DOM code, so the MAC word has to stand on both sides
    "js": re.compile(_MAC_WORD + r"\s*[!=]==?\s*" + _MACISH +
                     r"|" + _MACISH + r"\s*[!=]==?\s*" + _MAC_WORD,
                     re.I),
    "py": re.compile(_MAC_WORD + r"\s*[!=]=\s*" + _MACISH +
                     r"|" + _MACISH + r"\s*[!=]=\s*" + _MAC_WORD,
                     re.I),
    # Java has no operator overloading, so a tag is compared by Arrays.equals,
    # String.equals or reference ==. MessageDigest.isEqual is the constant-time one
    # and does not match. `tag` is left out on its own: it names XML and HTML tokens.
    "java": re.compile(r"\bArrays\s*\.\s*equals\s*\(\s*[^,;\n]*"
                       r"(?:\b(?:mac|hmac|digest)\w*|(?:\w+)?[Tt]ag)\b|"
                       r"\b(?:mac|hmac|digest)\w*\s*\.\s*equals\s*\("
                       + _MACISH + r"\s*\)|"
                       + _MAC_WORD_JAVA + r"\s*(?:==|!=)\s*" + _MACISH +
                       r"|" + _MACISH + r"\s*(?:==|!=)\s*" + _MAC_WORD_JAVA, re.I),
    "cs": re.compile(r"\b(?:mac|hmac|digest)\w*\s*\.\s*SequenceEqual\s*\(|"
                     r"\b\w*[Tt]ag\s*\.\s*SequenceEqual\s*\(\s*\w*"
                     r"(?:[Ee]xpected|[Cc]omputed|[Cc]alc|[Rr]eceived)\w*\s*\)|"
                     r"\.\s*SequenceEqual\s*\(\s*(?:mac|hmac|digest)\w*\s*\)|"
                     + _MAC_WORD + r"\s*(?:==|!=)\s*" + _MACISH +
                     r"|" + _MACISH + r"\s*(?:==|!=)\s*" + _MAC_WORD, re.I),
    # Rust compares public commitments by value: a `Digest` equality in a ZK prover
    # is not a MAC, and `MACHINE_REGS_ADDR` is not `mac`. Only a real mac/hmac name,
    # in the case Rust spells variables, counts.
    "rs": re.compile(r"\b(?:mac|hmac)(?:_\w*)?\s*(?:==|!=)|(?:==|!=)\s*\w*(?:mac|hmac)\b"),
}
_TYPE_CHECK_LINE = re.compile(r"\btypeof\b|\binstanceof\b")
# In JS both sides named exactly `tag` are an OpenPGP/DNS packet or record tag
# (`packet.constructor.tag === tag`), not a MAC: the two sides are the same kind
# of token. `expectedTag`/`receivedTag` do not match, `_` and letters being word chars.
_JS_PACKET_TAG = re.compile(r"(?<![\w$])tag\s*[!=]==?\s*tag\b")
_RANDOM_SOURCE = re.compile(
    r"\brand\b|\bcrand\b|RAND_bytes|urandom|getrandom|\bOsRng\b|randomBytes|SystemRandom"
    r"|\bSecureRandom\b|\bRandomNumberGenerator\b", re.I)
# ECB gives every equal plaintext block the same ciphertext block, so structure
# survives encryption (the ECB penguin). The match is the mode itself.
ECB_MODE = re.compile(
    r"\bmodes\.ECB\s*\(\s*\)|\bMODE_ECB\b|\bCipherMode\.ECB\b"
    r"|\bcreateCipheriv\s*\(\s*[\"'][\w-]*ecb[\"']"
    r"|\bCipher\.getInstance\s*\(\s*[\"']AES[\w]*/ECB/"
    r"|\bCipherUtilities\.GetCipher\s*\(\s*[\"']AES[\w]*/ECB/"
    r"|\bEVP_aes_\d+_ecb\s*\(", re.I)
# Rust is left out on purpose: there `Ecb` is a type name, and AES key wrap
# (RFC 3394) legitimately drives ECB as its primitive — both are names, not modes.
# Textbook RSA: no padding at all, so encryption is deterministic and
# multiplicative and raw-RSA signatures are forgeable.
RSA_NO_PAD = re.compile(r"\bRSA_NO_PADDING\b|\bNoPadding\b", re.I)
# a bare `NoPadding` outside Java, C# and Python names an encoding alphabet
# (`base32.NoPadding`) or a GPT cipher mode; textbook RSA is this constant
_RSA_NO_PADDING_CONST = re.compile(r"\bRSA_NO_PADDING\b")
_FIXED_SIDE_CALL = re.compile(r"\b[\w$]*(?:decrypt|sign|verify)\w*\s*\(")
_USE_OR_IMPORT = re.compile(r"\b(?:pub\s+)?use\s+\b|\bimport\s+\b")
_CIPHER_CALL = re.compile(r"\bCipher\.getInstance\s*\(|\bCipherUtilities\.GetCipher\s*\("
                          r"|\b\w*[Ee]ncrypt\w*\s*\(|\bdoFinal\s*\(")
_RSA_NAME = re.compile(r"\bRSA\b")
_WRAP_PRIMITIVE = r"(?:Kw|KeyWrap|Cmac|CMAC)"
_KEM_PRIMITIVE = r"RsaKem"
_SUPPRESSED = re.compile(r"nolint:gosec\b|nosec\b|lgtm\[", re.I)
STATIC_IV = re.compile(
    r"\b((?:iv|IV|Iv|nonce|Nonce|salt|Salt)\w*)(?:\[[^\]\n]*\])?\s*(?::=|=|:=)\s*"
    r"(?:\[\]byte\s*\{\s*0|b[\"']|Buffer\.alloc\s*\(\s*\d+\s*(?:,\s*0\s*)?\)|"
    r"new byte\[\s*\d+\s*\]|\{[^{}\n]*\b0\b[^{}\n]*\}|[\"'][0-9a-fA-F]{16,}[\"']|"
    r"make\s*\(\s*\[\]byte\s*,|bytes\s*\(\s*\d+\s*\)|\[\s*0(?:u8)?\s*;\s*\d+\s*\])"
    r"|\b(?:Nonce|Iv|Nonce12)\s*::\s*from_slice\s*\(\s*b?[\"']0+[\"']")
# `x := make([]byte, 16)` allocates zeros, but in Go that is how a buffer for a
# nonce or salt is normally taken: a copy, a counter written into it, a random
# read or a key-derivation helper fills it on the next lines. Those are not a
# constant IV — bcrypt's salt copy, ssh's seqNum nonce and generateKeyMaterial
# were each reported as one.
_GO_MAKE = re.compile(r"\bmake\s*\(\s*\[\]byte\s*,")
_GO_FILL_SITE = (
    r"\bcopy\s*\(\s*{t}\b"
    r"|\b{t}\s*\[[^\]\n]*\]\s*=(?!=)"
    r"|\b{t}\s*\[[^\]\n]*\]\s*\.\s*(?:copy_from_slice|copy_from|clone_from_slice|extend_from_slice|fill)\s*\("
    r"|\b{t}\s*\.\s*(?:copy_from_slice|copy_from|fill)\s*\("
    r"|\b{t}\s*\.\s*fill_bytes\s*\("
    r"|\btry_fill_bytes\s*\(\s*&mut\s+{t}\b"
    r"|\bfill_bytes\s*\(\s*&mut\s+{t}\b"
    r"|&mut\s+{t}\s*(?:\[|\)|,|\.)"
    r"|&\s*{t}\s*\.\s*\w+\s*\("
    r"|\b\w+(?:\.\w+)*\s*\(\s*{t}\s*\.\s*\w+\s*\("
    r"|\b\w+(?:\.\w+)*\s*\(\s*{t}\s*\["
    r"|\b\w*[Rr]and\w*\s*\.\s*\w+\s*\(\s*{t}\b"
    r"|\bReadFull\s*\([^)\n]*\b{t}\b"
    r"|\b\w*(?:generate|derive|expandKey|hkdf|pbkdf2|scrypt)\w*\s*\(\s*[^)\n]*\b{t}\b")


_ZERO_FILLED = re.compile(r"\[\s*0(?:u8)?\s*;\s*\d+\s*\]|make\s*\(\s*\[\]byte\s*,")


def _buffer_filled(text: str, match: re.Match) -> bool:
    """A zero-filled buffer that the next few lines fill is not a fixed IV.

    Go's `make([]byte, N)` and Rust's `[0u8; 12]` are both storage that the
    caller writes before use (TLS 1.2 builds its nonce as salt ‖ explicit nonce).
    """
    if not _ZERO_FILLED.search(match.group(0)) or not match.groups():
        return False
    target = r"(?:[\w$]+\.)*" + re.escape(match.group(1))
    tail = "\n".join(text[match.end():].split("\n")[:10])
    return re.search(_GO_FILL_SITE.replace("{t}", target), tail, re.I) is not None


_IV_JUSTIFIED = re.compile(
    r"(?:nonce|\biv\b)[^.\n]{0,160}?"
    r"(?:only used once|used once|single[- ]use|fresh random|per message|unique key)"
    r"|\bfresh random", re.I)


def _justified_iv(text: str, index: int) -> bool:
    """A comment stating why a fixed nonce is safe is the reviewed exception itself.

    age's `primitives.go` says so above `nonce := make([]byte, NonceSize)`: the
    spec derives each key from fresh randomness, so the zero nonce is used once.
    """
    above = "\n".join(text[:index].split("\n")[-9:])
    comment = " ".join(line.strip() for line in above.splitlines()
                       if line.lstrip().startswith(("//", "#", "/*", "*")))
    return bool(comment) and _IV_JUSTIFIED.search(comment) is not None


def _field_buffer_alloc(text: str, match: re.Match) -> bool:
    """`c.nonce = make([]byte, Nn)` sizes a reusable buffer; the value comes later."""
    return text[match.start() - 1:match.start()] == "." and _GO_MAKE.search(match.group(0)) is not None


def _in_string_literal(text: str, index: int) -> bool:
    """`nonce="..."` inside an HTTP header string is data, not an assigned IV."""
    line_start = text.rfind("\n", 0, index) + 1
    prefix = text[line_start:index]
    return prefix.count('"') % 2 == 1 or prefix.count("'") % 2 == 1


_HKDF_CALL = re.compile(    r"\b(?:hkdf|HKDF|Hkdf)\w*(?:\.\w+)?\s*\(|\bhkdf_(?:extract|expand)\s*\(")


# AEAD constructors and seal/open calls: with AES-GCM or ChaCha20-Poly1305 a
# repeated nonce under one key is not a strength question but a break (CWE-323).
_AEAD_CALL = re.compile(
    r"\bnew\s*GCM\s*\(|\bNewGCM\s*\(|\bnew_GCM\s*\("
    r"|\bAESGCM\s*\("
    r"|\bChaCha20\S*Poly1305\s*\("
    r"|\bchacha20poly1305\s*:\s*New\("
    r"|\bSeal\s*\(|\bOpen\s*\(|\b(?:aead_)?seal\s*\(|\baes_gcm_\w+\s*\(|\bEVP_EncryptInit_ex\s*\("
    r"|\bChaCha20Poly1305_(?:Init|Seal|Open)"
    r"|\bAesGcm\w*\s*\(|\bcreateCipheriv\s*\(")


# a nonce written as a literal or a zero buffer at an AEAD call site: every
# message under the key then shares the keystream, so the reuse is proven from
# the code alone (the same literal each call)
_AEAD_CONST_NONCE = re.compile(
    r"[\"'][0-9a-fA-F]{16,}[\"']|\[\s*\d+\s*(?:,\s*\d+){7,}\s*\]"
    r"|\[\s*0(?:u8)?\s*;\s*12\s*\]|make\s*\(\s*\[\]byte\s*,\s*12\s*\)")


# the variable at the AEAD call comes from a predictable source: every value it
# can take is a repeat under the key. Runtime-dependent reuse (a loop counter
# shared by two messages, state kept between sessions) stays unflagged here:
# the §7.3 flow can prove it, this rule only sees one line's evidence
_AEAD_WEAK_NONCE = re.compile(
    r"\btime\.Now|\bDate\.now|\bgetTime|\bSystem\.currentTimeMillis"
    r"|\btime\s*\(\s*\)|\bgettime\b|\bunix\(\)"
    r"|\bblock\.timestamp\b|\bblockhash\b"
    r"|\bcounter\b\s*(?:\+\+|\+=|:?=)")


def _aead_nonce_findings(text: str, source: str | None,
                         found: list) -> None:
    """`aead-nonce-reuse` fires on an AEAD call site whose nonce argument is
    either a constant (proven reuse: the same bytes every call) or drawn from a
    predictable source (weak generation). A bare variable named `nonce` is
    never enough: without its origin the evidence is insufficient and the
    finding is left to the §7.3 flow."""
    fired: set[int] = set()
    for match in _AEAD_CALL.finditer(text):
        # one finding per statement: NewGCM(..).Seal(..) is one call site
        if any(p <= match.start() < p + 120 for p in fired):
            continue
        window = text[match.end():match.end() + 240]
        if _reviewed(source, text, match.start()):
            continue
        kind = None
        if _AEAD_CONST_NONCE.search(window):
            kind = "constant"
        else:
            # the nonce argument of the AEAD call and its own assignment before it
            args = re.findall(r"(\w+)\s*[,)\]]|(?:\(|,)\s*(\w+)\s*\.", window)
            name = next((a or b for a, b in args
                         if (a or b) and re.match(r"(?:nonce|iv)", a or b, re.I)),
                        None)
            if name:
                head = text[max(0, match.start() - 400):match.start()]
                assign = re.search(
                    rf"(?:^|;|\n)[^\S\n]*(?:const|let|var|val)?[^\S\n]*"
                    rf"{re.escape(name)}\s*=\s*([^\n]+)", head)
                if assign and _AEAD_WEAK_NONCE.search(assign.group(1)):
                    kind = "weak"
        if kind is None:
            continue
        # one finding per statement: NewGCM(..).Seal(..) is a single call site
        fired.add(match.start())
        found.append((registry.ALGORITHMS["aead-nonce-reuse"],
                      _line_of(text, match.start()),
                      _snippet(text, match.start())))
        if _capped(found, "aead-nonce-reuse") >= MAX_FINDINGS:
            break


# ECDSA signing entry points across the libraries in scope (§3.2-B). A bare
# `sign()` call is never a finding: the rule fires only on the nonce the call
# is handed, so a library that derives its own nonce (RFC 6979, crypto/ecdsa's
# Sign, JCA's SHA256withECDSA) stays quiet.
_ECDSA_SIGN = re.compile(
    r"\.sign\s*\(|\becdsa\.Sign\s*\(|\bECDSA_sign\s*\("
    r"|\bsecp256k1_ecdsa_sign\s*\(|\bsign_prehash\s*\(|\bsign_recoverable\s*\(")

# the names ECDSA code gives its nonce
_ECDSA_NONCE_ARG = re.compile(r"\b(nonce\w*|random_k|seck|k)\b")

# a nonce written as a literal: the same k for every signature the key makes
# (statically proven reuse, CWE-323)
_ECDSA_CONST_NONCE = re.compile(r"[0-9]|[\"'][0-9a-fA-F]{16,}[\"']")

# a nonce from a clock, a non-cryptographic or seeded PRNG, or a hash of the
# private key alone: predictable, so k follows from data an attacker can get
# (weak generation, CWE-338). RFC 6979 stays safe because it mixes the digest.
_ECDSA_WEAK_NONCE = re.compile(
    r"\btime\.time\s*\(|\btime\.Now\s*\(|\bDate\.now|\bMath\.random"
    r"|\brandom\.(?:random|randint|getrandbits|choice|seed)\s*\("
    r"|\brand\.(?:Int|Uint)\w*\s*\(|\brand\.NewSource\s*\(|\bnew\s+Random\s*\("
    r"|\bSystem\.currentTimeMillis\s*\(|\bgetTime\s*\("
    r"|\bhashlib\.(?:md5|sha1|sha256|sha512)\s*\(\s*(?:priv|secret|sk|d)\w*\s*\)"
    r"|\bblock\.timestamp\b|\bblockhash\b")


def _ecdsa_nonce_findings(text: str, source: str | None,
                          found: list) -> None:
    """§3.2-B: an ECDSA signature whose nonce is constant or predictable.

    The four verdicts of the spec are kept apart. A literal or module-level
    constant nonce is proven reuse (`ecdsa-nonce-reuse`, CWE-323): the same k
    signs every message, and two signatures give up the private key. A nonce
    from a clock, a seedable PRNG or the key alone is weak generation
    (`ecdsa-nonce-weak`, CWE-338). Reuse that depends on runtime state — a
    counter, a field shared between calls — is only potential and stays for
    the §7.3 flow. A bare `nonce` argument with no origin nearby is
    insufficient evidence and is never reported.
    """
    fired: set[int] = set()
    for match in _ECDSA_SIGN.finditer(text):
        if any(p <= match.start() < p + 120 for p in fired):
            continue
        if _reviewed(source, text, match.start()):
            continue
        kind = _ecdsa_nonce_kind(text, match, text[match.end():match.end() + 240])
        if kind is None:
            continue
        fired.add(match.start())
        key = "ecdsa-nonce-reuse" if kind == "reuse" else "ecdsa-nonce-weak"
        found.append((registry.ALGORITHMS[key], _line_of(text, match.start()),
                      _snippet(text, match.start())))
        if _capped(found, key) >= MAX_FINDINGS:
            break


def _ecdsa_nonce_kind(text: str, match: re.Match, args: str) -> str | None:
    """`reuse`, `weak` or None for one signing call site."""
    # crypto/ecdsa and ECDSA_do_sign take the randomness as the first argument,
    # so a seeded or clock PRNG there is the nonce source itself
    first = args.lstrip().split(",", 1)[0]
    if re.match(r"(?:rand\.New|random\.|new\s+Random|Math\.random|time\.)", first):
        return "weak"
    if re.fullmatch(r"\w+", first.strip()):
        head = text[max(0, match.start() - 400):match.start()]
        source = re.search(
            r"(?m)^[^\S\n]*(?:var\s+)?" + re.escape(first.strip())
            + r"\s*(?:=|:=)\s*([^\n;]+)", head)
        if source is not None and _ECDSA_WEAK_NONCE.search(source.group(1)):
            return "weak"
    inline = re.search(r"\bk\s*[=:]\s*([^,)\]\n]+)", args)
    if inline is not None:
        value = inline.group(1).strip()
        if _ECDSA_CONST_NONCE.match(value):
            return "reuse"
        if _ECDSA_WEAK_NONCE.search(value):
            return "weak"
    names = _ECDSA_NONCE_ARG.findall(args)
    if not names:
        return None
    head = text[max(0, match.start() - 600):match.start()]
    for name in dict.fromkeys(names):
        assign = None
        for assign in re.finditer(
                r"(?m)^[^\S\n]*(?:(?:const|let|var|val|static|final)\s+)?"
                r"(?:self\.|this\.)?" + re.escape(name) + r"\s*(?:=|:=)\s*([^\n;]+)",
                head):
            pass
        if assign is None:
            # a nonce held in module or package state is one value for every
            # signature; with no origin at all the evidence is insufficient
            module = re.search(
                r"(?m)^(?:var\s+|const\s+|let\s+|static\s+|final\s+)?"
                + re.escape(name) + r"\s*(?:=|:=)\s*([^\n;]+)", text)
            if module is not None and \
                    _ECDSA_CONST_NONCE.match(module.group(1).strip()):
                return "reuse"
            continue
        value = assign.group(1).strip()
        if _ECDSA_CONST_NONCE.match(value):
            return "reuse"
        if _ECDSA_WEAK_NONCE.search(value):
            return "weak"
    return None


# §3.2-C: verification APIs that return a boolean instead of raising. With these a
# bare call statement is the bug — a `false` is produced and then dropped. APIs that
# raise on a bad signature (cryptography's `.verify`, JCA's SignatureException) are
# deliberately absent: a bare call is their correct use.
_SIGVERIFY_BOOL = re.compile(
    r"\b(?:ECDSA_verify|RSA_verify|EVP_VerifyFinal|EVP_DigestVerifyFinal"
    r"|secp256k1_ecdsa_verify|(?:ecdsa|ed25519)\.Verify|crypto\.(?:verify|Verify)"
    r"|tweetnacl\.\w*[Vv]erify|signature\.verify|sig\.verify|verifier\.verify)\s*\(")

# a try/except whose handler neither raises nor returns: the verification failed,
# the handler logs or passes, and the protected operation runs anyway
_SIGVERIFY_RAISES = re.compile(
    r"\b(?:raise|return|sys\.exit|os\._exit|abort|panic)\b")
_SIGVERIFY_IN_TRY = re.compile(r"\b\w*(?:key|vk|verif|signature|sig)\w*\.\s*verify\s*\(")


def _close_paren(text: str, index: int) -> int:
    depth = 0
    for i in range(index, min(len(text), index + 2000)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _sigverify_result_ignored(text: str, source: str | None,
                              found: list) -> None:
    """§3.2-C: a boolean verification call whose result nobody reads.

    The call must open the statement and close it again, so `if not verify(…)`,
    `ok = verify(…)`, `return verify(…)` and `if !verify(…)` all stay quiet. A
    chained use on the same line (`verify(x) && guard()`) is left alone too: the
    rule reports only a result that goes nowhere.
    """
    fired: set[int] = set()
    for match in _SIGVERIFY_BOOL.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        if text[line_start:match.start()].strip():
            continue
        close = _close_paren(text, match.end() - 1)
        if close < 0:
            continue
        line_end = text.find("\n", close)
        rest = text[close + 1:line_end if line_end >= 0 else len(text)].strip()
        if rest and not re.fullmatch(r";|//.*|/\*.*\*/", rest):
            continue
        if any(p <= match.start() < p + 120 for p in fired):
            continue
        if _reviewed(source, text, match.start()):
            continue
        fired.add(match.start())
        found.append((registry.ALGORITHMS["sigverify-result-ignored"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "sigverify-result-ignored") >= MAX_FINDINGS:
            break


def _sigverify_fail_open(text: str, source: str | None, found: list) -> None:
    """§3.2-C: a verification exception swallowed by the `except` handler.

    Python only: a handler that neither raises nor returns turns a forged
    signature into a logged warning, and the protected operation after the
    `try` runs anyway. A handler with `raise`, `return`, `sys.exit`, `abort`
    or `panic` fails closed and is not reported.
    """
    lines = text.split("\n")
    for index, line in enumerate(lines):
        head = re.match(r"^([^\S\n]*)try\s*:\s*(?:#.*)?$", line)
        if head is None:
            continue
        base = len(head.group(1))
        cursor = index + 1
        body: list[str] = []
        while cursor < len(lines):
            current = lines[cursor]
            if current.strip() and len(current) - len(current.lstrip()) <= base:
                break
            body.append(current)
            cursor += 1
        call = next((item for item in body if _SIGVERIFY_IN_TRY.search(item)), None)
        if call is None:
            continue
        handlers: list[str] = []
        while cursor < len(lines) and re.match(
                r"^" + re.escape(" " * base) + r"(?:except|else|finally)\b",
                lines[cursor]):
            handlers.append(lines[cursor])
            cursor += 1
            while cursor < len(lines):
                current = lines[cursor]
                if current.strip() and len(current) - len(current.lstrip()) <= base:
                    break
                handlers.append(current)
                cursor += 1
        if not handlers or _SIGVERIFY_RAISES.search("\n".join(handlers)):
            continue
        start = sum(len(item) + 1 for item in lines[:index])
        position = text.find(call, start)
        if position < 0 or _reviewed(source, text, position):
            continue
        found.append((registry.ALGORITHMS["sigverify-fail-open"],
                      _line_of(text, position), _snippet(text, position)))
        if _capped(found, "sigverify-fail-open") >= MAX_FINDINGS:
            return


# §3.2-E: domain separation. A hash used for two different purposes without a
# prefix, and a transcript hash built without any context tag at all.
DOMAIN_TAG = re.compile(
    r"(?i)[\"'][a-z0-9_/-]{4,}[\"']|\b(?:domain|context|prefix|protocol|purpose|label"
    r"|personalization|dst|dst_sigma|suite)\w*\s*(?:=|:|:=)\s*[^\n,;)\]]+"
    r"|\bhash_to\b|\bdomain_separate\w*\s*\(|(?<!\w)\bcreateHash\s*\(")
FIAT_SHAMIR_HASH = re.compile(
    r"(?i)\b(?:challenge|transcript|fiat|shamir|fs_|proof|commitment"
    r"|commit|nonce_hash|state_hash)\w*\s*(?:=|:|:=)\s*"
    r"[^\n]*(?:sha256|sha512|blake2|keccak|shake|poseidon|hash_to_field|"
    r"Hash_to_field)\s*\(|(?:sha256|blake2s|poseidon)\s*\(\s*(?:transcript|challenge)")
_HASH_CALL = re.compile(
    r"\b(?:sha256|sha512|blake2[bs]|keccak256|poseidon)\s*\("
    r"|\bhashlib\.(?:sha256|sha512|blake2[bs])\s*\("
    r"|\bsha256\.(?:Sum|New)\s*\(|\bcrypto\.createHash\s*\("
    r"|\bhash_to_field\s*\(|\bSum256\s*\(|\bsha256\s*\(\s*b[\"']"
    r"|\.createHash\s*\(")


def _hash_reused_across_contexts(text: str, source: str | None,
                                 found: list) -> None:
    """§3.2-E: one hash function over two protocols with no domain tag.

    Two hash calls in a file, neither carrying a prefix, label or context
    argument, share one input space: a signature challenge and a transcript
    commitment can be swapped. A single hash call is left alone — a file that
    hashes one thing cannot collide with itself.
    """
    calls = list(_HASH_CALL.finditer(text))
    if len(calls) < 2:
        return
    # a string naming the hash algorithm ("sha256" in createHash) is not a
    # domain tag: it says what is hashed, not for which purpose
    alg_string = re.compile(
        r"(?i)[\"'](?:sha(?:-?(?:256|512|1)|3(?:-?(?:256|512))?|KE)|md5|blake2[bs]?|keccak-?256)[\"']")
    for match in calls:
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.start())
        line = text[line_start:line_end if line_end >= 0 else len(text)]
        window = text[max(0, match.start() - 200):match.start()]
        def tagged(segment: str) -> bool:
            for hit in DOMAIN_TAG.finditer(segment):
                if hit.group().startswith("createHash"):
                    continue
                if alg_string.search(hit.group()) is None:
                    return True
            return False
        if tagged(line) or tagged(window):
            continue
        if _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["hash-domain-separation"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "hash-domain-separation") >= MAX_FINDINGS:
            return


def _fiat_shamir_transcript_tag(text: str, source: str | None,
                                found: list) -> None:
    """§3.2-E: a challenge hash built from the raw statement, no tag inside.

    The call must name a challenge or transcript, so an ordinary content hash
    never fires. The same statement as in `_hash_reused_across_contexts`
    applies: a domain tag on the line or just above is the fix the rule wants
    to see, and its absence is the finding.
    """
    for match in FIAT_SHAMIR_HASH.finditer(text):
        # hash_to_field takes the domain as its DST argument by contract
        if "hash_to_field" in text[match.start():match.end() + 40]:
            continue
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.start())
        line = text[line_start:line_end if line_end >= 0 else len(text)]
        window = text[max(0, match.start() - 200):match.start()]
        if DOMAIN_TAG.search(line) or DOMAIN_TAG.search(window):
            continue
        if _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["fiat-shamir-transcript-tag"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "fiat-shamir-transcript-tag") >= MAX_FINDINGS:
            return


# §3.2-F: Fiat–Shamir soundness — does the challenge cover the statement? A
# sigma-protocol proof where the challenge misses the commitment (or the public
# parameters) is forged by replaying one precomputed answer.
FS_STATEMENT = re.compile(
    r"(?i)\b(?:statement|public_key|pk|pub|commitment|commit|t_value|tval|"
    r"param|generator|gen)\w*\b")
FS_CHALLENGE_BUILD = re.compile(
    r"(?i)\b(?:challenge|challenge_hash|c_hash|e_value|cval)\w*\s*(?:=|:=)\s*"
    r"[^\n]*(?:sha256|sha512|blake2[bs]|keccak256|poseidon|hash_to_field)\s*\(")


def _fs_challenge_missing_statement(text: str, source: str | None,
                                    found: list) -> None:
    """§3.2-F: the challenge hash leaves the commitment or statement out.

    The rule fires only when the same function defines names for a commitment
    or public parameters and then hashes a challenge that names none of them:
    that is the missing element, not a style preference. A challenge over the
    full transcript, and a file without a statement, stay quiet.
    """
    for match in FS_CHALLENGE_BUILD.finditer(text):
        # look only at the hash input on this line; the rule separates two
        # cases. A commitment name inside the hash means the transcript is
        # partial but present: that is the §3.2-E tag question, not this
        # rule. The failure here is a challenge from a constant or from
        # neither the commitment nor the parameters: elements are missing.
        line_end = text.find("\n", match.start())
        call = text[match.start():line_end if line_end >= 0 else len(text)]
        statement_words = ("statement", "pk", "pub", "param", "gen",
                           "transcript", "proto", "msg", "domain", "tag")
        if any(word in call.lower() for word in statement_words):
            continue
        # a hash over a literal is a challenge fixed before the proof starts:
        # the strongest form of the missing-statement bug
        if re.search(r"[\"'][^\"']*[\"']", call):
            pass
        # a hash over the commitment alone is a partial transcript: the
        # statement is the missing element this rule exists for
        elif not re.search(r"\bcommit\w*", call, re.I):
            continue
        func_start = text.rfind("def ", 0, match.start())
        body = text[func_start:match.start()] if func_start >= 0 else text[:match.start()]
        if not FS_STATEMENT.search(body):
            continue
        if _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["fs-challenge-missing-statement"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "fs-challenge-missing-statement") >= MAX_FINDINGS:
            return


_HKDF_PY = re.compile(r"\bHKDF\s*\(")
_HKDF_GO = re.compile(r"\bhkdf\.(?:Expand|New)\s*\(")
_HKDF_PURPOSE = ("encrypt", "decrypt", "mac", "sign", "nonce", "iv",
                 "aead", "seal", "enc", "dec")


def _call_span(text: str, start: int) -> tuple[int, int]:
    """(after the open paren, matching close paren) for a call opening at `start`."""
    depth = 0
    i = start
    while i < len(text):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return start + 1, i
        i += 1
    return start + 1, len(text)


def _hkdf_missing_info(text: str, source: str | None, found: list) -> None:
    """§3.2-G: one HKDF derivation without an info/context feeds several purposes.

    Without `info` every key comes out of the same bytes, so the code slices one
    expansion into an encryption key and a MAC key: a key-separation failure. The
    rule fires only when the same function names at least two distinct purposes;
    a single-purpose derive without `info` stays quiet, and a fixed HKDF salt is
    a domain separator that need not be random (`_hkdf_salt` already says so).
    """
    for pattern in (_HKDF_PY, _HKDF_GO):
        for match in pattern.finditer(text):
            args_start, args_end = _call_span(text, match.start())
            args = text[args_start:args_end]
            if pattern is _HKDF_PY:
                if re.search(r"\binfo\s*=", args) and not re.search(r"\binfo\s*=\s*None", args):
                    continue
                if not re.search(r"\binfo\s*=", args):
                    tail = args.rsplit(",", 1)[-1].strip()
                    if args.count(",") >= 3 and tail != "None":
                        continue  # info supplied positionally
            else:
                last = args.rsplit(",", 1)[-1].strip() if "," in args else ""
                if last and last not in ("nil", '""', '[]byte("")'):
                    continue
            func_start = max(text.rfind("\ndef ", 0, match.start()),
                             text.rfind("\nfunc ", 0, match.start())) + 1
            nxt = text.find("\ndef ", args_end), text.find("\nfunc ", args_end)
            bounds = [b for b in nxt if b >= 0]
            body_end = min(bounds) if bounds else len(text)
            body = text[func_start:body_end]
            purposes = {w for w in _HKDF_PURPOSE
                        if re.search(r"\b\w*" + w + r"\w*\b", body, re.I)}
            if len(purposes) < 2:
                continue
            if _reviewed(source, text, match.start()):
                continue
            found.append((registry.ALGORITHMS["hkdf-missing-info"],
                          _line_of(text, match.start()),
                          _snippet(text, match.start())))
            if _capped(found, "hkdf-missing-info") >= MAX_FINDINGS:
                return


_JWT_UNVERIFIED = re.compile(
    r"(?:verify_signature\s*=\s*False"
    r"|[\"']verify_signature[\"']\s*:\s*False"
    r"|\bParseUnverified\s*\("
    r"|\.parseClaimsJwt\s*\("
    r"|algorithms\s*=\s*\[?\s*[\"']none[\"'])", re.I)
_JWT_ALG_FROM_TOKEN = re.compile(
    r"algorithms\s*=\s*\[?[^)\n]*(?:get_unverified_header|header\s*\["
    r"|\[\s*[\"']alg[\"']\s*\]|\.alg\b)", re.I)
_JWT_KID_LINE = re.compile(r"\bkid\b", re.I)
_JWT_KID_SINK = re.compile(
    r"(?:open\s*\(|readFileSync|readFile\s*\(|os\.path\.join|Path\s*\("
    r"|requests\.get|http\.Get\s*\(|urlopen|SELECT\s|\.getObject\s*\()", re.I)


def _jwt_token_rules(text: str, source: str | None, found: list) -> None:
    """§3.2-H: token verification that trusts the token instead of the key.

    Three failures are separate: a decode that skips the signature or accepts
    `alg: none` (CWE-347), an algorithm list taken from the token header (the
    attacker picks the verification algorithm), and a `kid` that reaches a file,
    URL or query without a known-key lookup (CWE-22/CWE-347). Each fires on the
    line that carries the call; a decode that only reads an unverified header
    before a real verify is not this rule's business because the trust decision
    is the verify call, not the read.
    """
    for rule, pattern in (("jwt-unverified-decode", _JWT_UNVERIFIED),
                          ("jwt-alg-from-token", _JWT_ALG_FROM_TOKEN)):
        for match in pattern.finditer(text):
            if _reviewed(source, text, match.start()):
                continue
            found.append((registry.ALGORITHMS[rule], _line_of(text, match.start()),
                          _snippet(text, match.start())))
            if _capped(found, rule) >= MAX_FINDINGS:
                break
    for match in _JWT_KID_LINE.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.start())
        line = text[line_start:line_end if line_end >= 0 else len(text)]
        if not _JWT_KID_SINK.search(line):
            continue
        if _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["jwt-kid-key-lookup"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "jwt-kid-key-lookup") >= MAX_FINDINGS:
            break


_MAC_CALL = re.compile(r"\b(?:hmac\.new|hmac\.createHmac|hmac\.New|HMAC\s*\()")


def _mac_key_mismatch(text: str, source: str | None, found: list) -> None:
    """§3.2-I: the tag is created with one key and verified with another.

    A MAC generated inside `def sign(...)` and checked inside `def verify(...)`
    must come from the same key material; if the verifying function builds its
    own HMAC with a key that is not the signing key — a literal or a variable
    the signing function never sees — every honest tag fails or, worse, a tag
    over a different message validates (CWE-347). Only a verify function that
    builds an HMAC itself is judged: comparing tags without a guard or ignoring
    the verify result are the other rules' business.
    """
    sign_keys: set[str] = set()
    for m in re.finditer(r"\bdef\s+sign\w*", text):
        args_start, args_end = _call_span(text, text.find("(", m.start()))
        for a in text[args_start:args_end].split(","):
            name = a.strip().lstrip("*").split("=")[0].split(":")[0].strip()
            if name:
                sign_keys.add(name)
    for m in _MAC_CALL.finditer(text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        if "verify" not in text[line_start:m.start()].lower() and \
           "verify" not in text[max(0, text.rfind("\ndef ", 0, line_start)):line_start].lower():
            continue
        args_start, args_end = _call_span(text, text.find("(", m.start()))
        first = text[args_start:args_end].split(",")[0].strip()
        if first.startswith(('"', "'", "b'", 'b"')):
            key_kind, key_name = "literal", first
        else:
            key_kind, key_name = "name", first.lstrip("*").split("=")[0].split(":")[0].strip()
        if key_kind == "literal" or (key_name and sign_keys and key_name not in sign_keys):
            if _reviewed(source, text, m.start()):
                continue
            found.append((registry.ALGORITHMS["mac-verify-key-mismatch"],
                          _line_of(text, m.start()), _snippet(text, m.start())))
            if _capped(found, "mac-verify-key-mismatch") >= MAX_FINDINGS:
                return


_SECRET_VALUE = re.compile(
    r"(?<![A-Za-z0-9])(?:private_key|privkey|secret(?:_key)?|api[_-]?key|token|password|passwd"
    r"|signing_key|session_key|master_key)\w*", re.I)
_TECH_TOKEN_WORD = re.compile(
    r"^(?:n_?tokens?|max_?tokens?|min_?tokens?|num_?tokens?|total_?tokens?|prompt_?tokens?"
    r"|completion_?tokens?"
    r"|context_?tokens?|tokens|token_(?:count|budget|limit|usage|size|len|length|total|num|number"
    r"|max|remaining|rate|estimate|estimator|cost|price)|tokenizer|tokenize|tokenizing"
    r"|(?:count|budget|limit)_?tokens?)$", re.I)
_IDENTIFIER = re.compile(r"\b[A-Za-z_][\w$]*\b")


_QUOTED_LITERAL = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"")
_INTERPOLATION = re.compile(r"\{([^{}]*)\}")


def _code_part(text: str) -> str:
    """Expression text: quoted message text is dropped, f-string fields are kept."""
    fields = " ".join(_INTERPOLATION.findall(text))
    return fields + " " + _QUOTED_LITERAL.sub(" ", text)


def _mentions_secret(text: str) -> bool:
    """A key-material identifier; token counters, budgets and limits are not secrets."""
    for match in _IDENTIFIER.finditer(_code_part(text)):
        ident = match.group(0)
        if _TECH_TOKEN_WORD.match(ident):
            continue
        if _SECRET_VALUE.search(ident):
            return True
    return False
_LOG_CALL = re.compile(
    r"\b(?:logging\.(?:debug|info|warning|error|critical)|logger\.(?:debug|info|warning|error|critical)"
    r"|log\.(?:debug|info|warn|warning|error|critical|trace)"
    r"|console\.(?:log|debug|info|warn|error)"
    r"|fmt\.Print(?:ln|f)?\s*\(\"|log\.Printf?\s*\("
    r"|\bprint\s*\()", re.I)
_PEM_MATERIAL = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b\w+\.(?:pem|der)\b|\.pem\b|\.der\b", re.I)


def _secret_logged(text: str, source: str | None, found: list) -> None:
    """§3.2-J: a secret or private-key value reaches a log call.

    The token must name key material (`private_key`, `secret`, `token`, `api_key`,
    `password`, ...) or a PEM/DER blob, and the line must be a log/print call;
    variables named after their purpose (a logger object, `token_count`) stay
    quiet because the word list is anchored at a word boundary and only fires on
    the logged argument. Runtime limits are stated in the rule text, not claimed:
    Python and JS cannot promise memory zeroization, so the rule only reports the
    log channel.
    """
    for match in _LOG_CALL.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.start())
        line = text[line_start:line_end if line_end >= 0 else len(text)]
        if not (_mentions_secret(line) or _PEM_MATERIAL.search(line)):
            continue
        if _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["secret-logged"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "secret-logged") >= MAX_FINDINGS:
            return


def _secret_in_exception(text: str, source: str | None, found: list) -> None:
    """§3.2-J: a secret value travels to a caller through a raised exception.

    An f-string or concatenation that embeds a variable naming key material into
    a raised exception or its message hands the secret to whoever catches it and
    logs it (CWE-209/CWE-532). A bare `raise ValueError(...)` over static text,
    or re-raising without new message text, stays quiet — the failure is the
    message that carries the value, not the exception itself.
    """
    for match in re.finditer(r"\braise\s+\w+\s*\(", text):
        args_start, args_end = _call_span(text, text.find("(", match.start()))
        msg = text[args_start:args_end]
        if not (re.search(r"f[\"']|\.format\(|%\s*\w|\+\s*\w", msg) and
                _mentions_secret(msg)):
            continue
        if _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["secret-in-exception"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "secret-in-exception") >= MAX_FINDINGS:
            return


def _hkdf_salt(text: str, match: re.Match) -> bool:
    """A fixed HKDF salt is a domain separator, not an IV: it need not be random."""
    name = match.group(1) or ""
    return name.lower().startswith("salt") and _HKDF_CALL.search(text) is not None


_MAKE_LEN = re.compile(r"make\s*\(\s*\[\]byte\s*,\s*([^,)\n]+)")


def _primitive_class(text: str, location: str | None, word: str) -> bool:
    """True when the enclosing class or file is named for a primitive that drives a
    raw cipher by standard.

    AES key wrap (RFC 3394) and CMAC (SP 800-38B) run ECB one block at a time, so
    a fixed 8-byte IV and an `AES/ECB` transformation in `Kwp` are the algorithm,
    not a choice. RSA-KEM (ISO 18033-2) applies the raw RSA transform to a random
    secret, so `RSA/ECB/NoPadding` in `RsaKem` is the specification.
    """
    if re.search(r"\b(?:class|interface|enum)\s+\w*" + word + r"\w*", text[:4000]):
        return True
    base = (location or "").rsplit("/", 1)[-1]
    return re.search(word + r"\w*\.\w+$", base) is not None


def _empty_buffer_alloc(text: str, match: re.Match) -> bool:
    """`make([]byte, 0, n)` is an empty buffer that is appended to, not an IV."""
    m = _MAKE_LEN.search(text, match.start())
    if not m or m.start() > match.end() + 40:
        return False
    return m.group(1).strip() == "0"
# Rust clients (Lighthouse on blst) deserialise through wrappers that call
# key_validate; a direct `uncompress` call is the one place the check is the
# caller's job. The negative lookbehind keeps `serialize_uncompressed` out.
RUST_UNCOMPRESS = re.compile(
    r"(?:\.|::)\s*uncompress\s*\(|\bblst_p[12]_(?:affine_)?uncompress\s*\(")
RUST_GUARD = re.compile(
    r"\b(?:validate|key_validate|verify_key|subgroup_check|in_g1|in_g2)\s*\(")
RUST_POINT_VAR = re.compile(
    r"\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;\n]+)?=\s*[^;\n]*?"
    r"(?:PublicKey|Signature|P1Affine|P2Affine)::"
    r"(?:deserialize|from_compressed|uncompress)\s*\(")
# `PublicKey` alone is not BLS: curve25519 and the KEM crates use the same name,
# and their deserialisation is the ordinary path, not an unchecked subgroup.
RUST_BLS_CONTEXT = re.compile(
    r"\bblst\b|blstPublicKey|BLS12[_-]?381\b|bls12_381::|P1Affine|P2Affine|"
    r"bls_signatures|blst_public_key")
RUST_TEST_MOD = re.compile(r"#\[cfg\(test\)\]\s*(?:mod\s+\w+|impl[^\{]*)\s*\{")


def _rust_test_ranges(text: str) -> list[tuple[int, int]]:
    """Offsets of `#[cfg(test)] mod tests { ... }` blocks.

    Rust keeps unit tests inside the source file, so a zero IV there is a test
    vector; the finder has to know where the tests start and end.
    """
    ranges = []
    for match in RUST_TEST_MOD.finditer(text):
        depth = 0
        pos = match.end() - 1
        while pos < len(text):
            if text[pos] == "{":
                depth += 1
            elif text[pos] == "}":
                depth -= 1
                if depth == 0:
                    ranges.append((match.start(), pos))
                    break
            pos += 1
    return ranges
GO_BATCH_CALL = re.compile(
    r"\b(?:AggregateVerify|AggregateVerifyCompressed|FastAggregateVerify|"
    r"VerifyMultipleAggregateSignatures|verify_aggregate_kzg_proof)\w*\s*\(")
RUST_BATCH_CALL = re.compile(
    r"\b(?:verify_multiple_aggregate_signatures|verify_aggregate_kzg_proof|"
    r"aggregate_verify|fast_aggregate_verify)\s*\(")


BLS_INF_GUARD = re.compile(
    r"\bblst_p[12]_is_inf\s*\(|\bis_?inf(?:inity)?\s*\(|\bis_identity\s*\(|"
    r"\bIsInf(?:inity)?\s*\(")
BLS_CONTEXT = re.compile(
    r"\bblst|\bblstPublicKey\b|\bblstSignature\b|BLS12[_-]?381|bls_signatures|"
    r"\bPublicKey\b|\bSignature\b|P1Affine|P2Affine|c-kzg")
GO_POINT_METHOD = re.compile(
    r"\b\w+\s*\.\s*(?:Uncompress|BatchUncompress|Deserialize)\s*\(")
BLS_AGG_CALL = re.compile(
    r"\b(?:AggregateVerify|FastAggregateVerify|VerifyMultipleAggregateSignatures|"
    r"verify_multiple_aggregate_signatures|aggregate_verify|blst_aggregate_verify)\s*\(")
BLS_EMPTY_GUARD = re.compile(
    r"\blen\s*\([^)\n]*\)\s*(?:==|!=|<|>|<=|>=)|\.is_empty\s*\(|"
    r"\.len\s*\(\s*\)\s*(?:==|!=|<|>)|Count\s*\(\s*\)\s*(?:==|!=|<|>)|"
    r"\bif\s+not\s+\w+")


def _bls_infinity_point(text: str, source: str | None) -> list[tuple]:
    """§3.2-D: a deserialised BLS point with no infinity check anywhere.

    An infinity signature or public key satisfies the pairing equation for the
    empty aggregate, so accepting one turns a rejected batch into a valid one.
    The guard is looked up across the file: a check on any point is evidence
    that the code knows the case, and a per-variable lookup would need the
    call graph the detector does not build.
    """
    if BLS_INF_GUARD.search(text) or not BLS_CONTEXT.search(text):
        return []
    for pattern in (POINT_PARSE, GO_POINT_PARSE, GO_POINT_METHOD, RUST_UNCOMPRESS):
        for match in pattern.finditer(text):
            if pattern is RUST_UNCOMPRESS and not RUST_BLS_CONTEXT.search(text):
                break
            # a trusted setup point never comes from the network
            if _trusted_source(text, match) or _reviewed(source, text, match.start()):
                continue
            return [(registry.ALGORITHMS["bls-infinity-point"],
                     _line_of(text, match.start()), _snippet(text, match.start()))]
    return []


def _bls_empty_aggregate(text: str, source: str | None) -> list[tuple]:
    """§3.2-D: aggregate verification with no guard against an empty set.

    Every BLS aggregate API answers `true` for an empty set of keys and
    messages, so a caller that never checks the count accepts a batch it never
    verified. A length check or `is_empty()` before the call is the guard.
    """
    for match in BLS_AGG_CALL.finditer(text):
        window = text[max(0, match.start() - 600):match.start()]
        if BLS_EMPTY_GUARD.search(window):
            continue
        if _reviewed(source, text, match.start()):
            return []
        return [(registry.ALGORITHMS["bls-empty-aggregate"],
                 _line_of(text, match.start()), _snippet(text, match.start()))]
    return []


def _scalar_and_batch(text: str, batch: re.Pattern) -> list[tuple]:
    """A scalar from bytes needs an Fr check; a batch verify is a transcript review."""
    found = []
    for scalar in _unguarded_scalars(text):
        found.append((registry.ALGORITHMS["bls-unchecked-scalar"],
                      _line_of(text, scalar.start()), _snippet(text, scalar.start())))
    call = batch.search(text)
    if call is not None:
        found.append((registry.ALGORITHMS["batch-verification"],
                      _line_of(text, call.start()), _snippet(text, call.start())))
    return found


def _rust_guarded(text: str, var: str) -> bool:
    name = re.escape(var)
    return bool(re.search(
        rf"\b{name}\s*\.\s*(?:key_validate|validate|verify_key|subgroup_check|"
        rf"in_g1|in_g2)\s*\(|"
        rf"\b(?:key_validate|validate|verify_key|subgroup_check)\s*\(\s*&?\s*{name}\b",
        text))

MAX_FINDINGS = 3

# PBKDF2's iteration count is a positional argument and its place differs by language,
# so the table pairs the call with that place. The count is read from the call itself:
# a bare constant elsewhere (`final int ROUNDS = 1000`) is not the finding.
MIN_KDF_ITERATIONS = 100_000
# scrypt (RFC 7914 § 4) and Argon2 are defined in terms of PBKDF2 driven with a
# single iteration, so that constant is the algorithm, not a weak parameter:
# x/crypto/scrypt was reported twice as "PBKDF2 with 1 iteration".
_KDF_IMPL_PACKAGE = re.compile(r"^\s*package\s+(?:scrypt|argon2\w*)\b", re.M)
_KDF_ARGS = r"((?>[^()]|\([^()]*\))*)"
KDF_LOW_ITERS = {
    "py": ((re.compile(r"\b(?:hashlib\.)?pbkdf2_hmac\s*\(" + _KDF_ARGS + r"\)", re.I), 3),
           (re.compile(r"\bPBKDF2\s*\(" + _KDF_ARGS + r"\)"), 3)),
    "js": ((re.compile(r"\bpbkdf2(?:Sync)?\s*\(" + _KDF_ARGS + r"\)"), 2),),
    "go": ((re.compile(r"\bpbkdf2\.Key\s*\(" + _KDF_ARGS + r"\)"), 2),),
    "java": ((re.compile(r"\bnew\s+PBEKeySpec\s*\(" + _KDF_ARGS + r"\)"), 2),
             (re.compile(r"\bnew\s+PBEParameterSpec\s*\(" + _KDF_ARGS + r"\)"), 1)),
    "cs": ((re.compile(r"\bnew\s+Rfc2898DeriveBytes\s*\(" + _KDF_ARGS + r"\)"), 2),),
    "c": ((re.compile(r"\bPKCS5_PBKDF2_HMAC\w*\s*\(" + _KDF_ARGS + r"\)"), 4),),
    "rs": ((re.compile(r"\bpbkdf2\w*(?:\s*::\s*<[^\n(]*>)?\s*\(" + _KDF_ARGS + r"\)"), 2),),
}
_NUMBER_LITERAL = re.compile(
    r"^(?:\w+\s*=\s*)?(\d[\d_]*)\s*(?:[iu](?:8|16|32|64|128)|ULL|UL|L)?$", re.I)


def _const_value(text: str, name: str) -> int | None:
    """A same-file `const NAME = 1000` / `NAME: u32 = 1000` / `static final int NAME = 1000`."""
    match = re.search(r"\b" + re.escape(name) +
                      r"\s*(?::\s*[\w<>\[\]]+)?\s*=\s*(\d[\d_]*)", text)
    return int(match.group(1).replace("_", "")) if match else None


def _split_top(args: str) -> list[str]:
    """Split a call's argument list on top-level commas only."""
    parts, depth, current = [], 0, []
    for char in args:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def _iteration_literal(arg: str) -> int | None:
    match = _NUMBER_LITERAL.match(arg.strip())
    return int(match.group(1).replace("_", "")) if match else None


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _line_at(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    return text[start:end if end >= 0 else len(text)]


def _snippet(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    return text[start:end if end >= 0 else len(text)].strip()[:160]


POINTER_PARAM = re.compile(r"\(\s*(?:const\s+)?[A-Za-z_][\w ]*\s*\*")


def _is_declaration(text: str, match: re.Match) -> bool:
    """Skip prototypes: `blst_scalar_from_bendian(blst_scalar *out, ...)`.

    A call passes an address (`&key`); a declaration passes a pointer type
    with no `&` in the argument list.
    """
    end = text.find(")", match.end())
    args = text[match.end() - 1:end + 1] if end >= 0 else ""
    return bool(POINTER_PARAM.match(args)) and "&" not in args


FUNC_HEAD = re.compile(
    r"(?m)^[ \t]*(?!(?:if|for|while|switch|return|else|do|case|typedef)\b)"
    r"[A-Za-z_][\w \t\*&:<>,]*?\b([A-Za-z_]\w*)\s*\([^;{}]*?\)\s*(?:const\s*)?\{")
TRUSTED = re.compile(r"(?i)trusted")


def _enclosing_function(text: str, index: int) -> str:
    name = ""
    for match in FUNC_HEAD.finditer(text):
        if match.end() > index:
            break
        name = match.group(1)
    return name


def _trusted_source(text: str, match: re.Match) -> bool:
    """The parsed bytes come from a trusted setup, not from the network.

    c-kzg loads the ceremony output in `load_trusted_setup` and then checks the
    whole setup with a pairing equation, so "point without a subgroup check"
    there is a claim about input nobody supplies from outside. Only an explicit
    trusted name counts: the declaration of the enclosing function or of the
    argument being parsed.
    """
    if TRUSTED.search(_enclosing_function(text, match.start())):
        return True
    end = text.find(")", match.end())
    args = text[match.end():end] if end >= 0 else ""
    return bool(TRUSTED.search(args))


_SCALAR_DEST_ATOM = r"(?:\([^()]*\)|[^,()])"
SCALAR_VAR = re.compile(
    r"\bblst_scalar_from_(?:bendian|lendian|le_bytes|be_bytes)\w*\s*\(\s*&?\s*("
    + _SCALAR_DEST_ATOM + r"+?)\s*[,)]")
SCALAR_GUARD_CALL = r"(?:blst_scalar_fr_check|is_canonical|fr_check|scalar_is_valid)"


def _dest_name(raw: str) -> str:
    """The place a parse writes to, as written: `s`, `x->scalar`, `k[i]`."""
    name = re.sub(r"\s+", "", raw)
    while len(name) > 2 and name[0] == "(" and name[-1] == ")":
        name = name[1:-1]
    return name


def _scalar_guarded(snippet: str, variable: str) -> bool:
    if not variable:
        return bool(re.search(SCALAR_GUARD_CALL + r"\s*\(", snippet))
    return bool(re.search(
        SCALAR_GUARD_CALL + r"\s*\(\s*&?\s*\(*\s*(?<!\w)"
        + re.escape(variable) + r"(?!\w)", snippet))


def _unguarded_scalars(text: str, window: int = 3) -> list[re.Match]:
    """Every parsed scalar that no check covers.

    The guard is bound to the variable it checks: `fr_check(&a)` says nothing
    about `b` parsed two lines below. A check **before** the parse leaves every
    line between parse and check unvalidated, so only parse→check (the value
    that exists is checked) or a guard on the parse's own line counts; a later
    write of the variable — another parse or a plain `s = …` — gives it a value
    the check never saw, so the last parse is reported unless a guard follows
    that write.
    One unchecked scalar per variable is reported; the variable is the place
    the parse writes to, so `fr_check(&x->scalar)` covers
    `blst_scalar_from_bendian(&x->scalar, …)` and nothing else. A parse whose
    destination cannot be named is unchecked unless a guard shares its line
    (there is no variable to bind a guard to, so a file-level mention proves
    nothing).
    """
    lines = text.splitlines()
    guarded: dict[str, bool] = {}
    parses: list[tuple[str, re.Match, int]] = []
    for match in SCALAR_PARSE.finditer(text):
        if _is_declaration(text, match) or _trusted_source(text, match):
            continue
        variable = SCALAR_VAR.match(text, match.start())
        name = _dest_name(variable.group(1)) if variable else ""
        line = text.count("\n", 0, match.start())
        parses.append((name, match, line))
    # a guard covers the LAST parse of the variable inside the window after it;
    # an earlier parse is stale once the variable is written again.
    writes: dict[str, list[int]] = {}
    for name in {name for name, _match, _line in parses if name}:
        assign = re.compile(r"(?<![\w.>])" + re.escape(name) + r"\s*=(?!=)")
        writes[name] = [text.count("\n", 0, found.start()) for found in assign.finditer(text)]
    last_parse: dict[str, int] = {}
    for index, (name, _match, _line) in enumerate(parses):
        if name:
            last_parse[name] = index
    for index, (name, match, line) in enumerate(parses):
        if not name:
            # no variable to bind a guard to: only a guard on the same line counts
            line_text = lines[line] if line < len(lines) else ""
            if not _scalar_guarded(line_text, ""):
                guarded.setdefault("", False)
            continue
        if name in guarded or last_parse[name] != index:
            continue
        # A plain write after the guard gives the variable a new value the
        # check never saw: `parse; check; s = attacker_value;` must still be a
        # finding, and a later check of the new value clears it again.
        last_write = max([line, *[row for row in writes.get(name, []) if row > line]])
        after = "\n".join(lines[last_write:min(len(lines), last_write + window + 1)])
        guarded[name] = _scalar_guarded(after, name)
    result: list[re.Match] = []
    for index, (name, match, _line) in enumerate(parses):
        # the unchecked value is the LAST parse of the variable: an earlier
        # parse is overwritten, the finding belongs on the value that survives
        if name and last_parse[name] != index:
            continue
        if not guarded.get(name, False):
            result.append(match)
    return result


def _first_unguarded(text: str, trigger: re.Pattern, guard: re.Pattern, window: int = 0):
    """First parse call that no guard covers.

    With window=0 a guard anywhere in the file counts (point deserialization:
    one subgroup check means the file knows the rule). With window=N the guard
    only covers calls within N lines, so a checked scalar no longer hides an
    unchecked neighbour much further down the file.
    """
    if not window:
        if guard.search(text):
            return None
        for match in trigger.finditer(text):
            if _is_declaration(text, match) or _trusted_source(text, match):
                continue
            return match
        return None
    lines = text.splitlines()
    for match in trigger.finditer(text):
        if _is_declaration(text, match) or _trusted_source(text, match):
            continue
        line = text.count("\n", 0, match.start())
        snippet = "\n".join(lines[max(0, line - window):line + window + 1])
        if guard.search(snippet):
            continue
        return match
    return None


def _go_imports(text: str) -> dict[str, str]:
    """Selector -> import path for a Go file (`mrand` -> `math/rand`)."""
    paths: dict[str, str] = {}
    for match in _GO_IMPORT.finditer(text):
        alias, path = match.group(1), match.group(2)
        if alias is None:
            # `math/rand/v2` still declares `package rand`
            selector = "rand" if path.startswith("math/rand") else path.rsplit("/", 1)[-1]
        else:
            selector = alias
        if selector != ".":
            paths[selector] = path
    return paths


_GO_IMPORT = re.compile(
    r'^[ \t]*(?:import[ \t]+)?(?:(\w+|\.)[ \t]+)?"([\w./\-]+)"', re.M)
_GO_RAND_CALL = re.compile(
    r"(?<![\w.])(\w+)\.(?:Intn|Int63|Int31|Int|Uint32|Uint64|Read)\b", re.I)


def _go_pkg_of(alias: str, imports: dict[str, str]) -> str:
    """Package a selector belongs to; an unimported alias is guessed by its name.

    A file always imports what it selects, so this only covers partial text —
    but guessing `math/rand` for `cryptorand.Read` reported crypto/rand as weak.
    """
    if alias in imports:
        return imports[alias]
    low = alias.lower()
    return "crypto/rand" if "crypto" in low or low == "crand" else "math/rand"


def _go_math_rand(alias: str, imports: dict[str, str]) -> bool:
    """Whether a selector names math/rand in this file.

    A file with an import block says what every selector is bound to, and any
    other selector is a value's field (`genesisHeader.Nonce.Uint64()` converts a
    header field); only a fragment without imports is guessed by name.
    """
    if alias in imports:
        return imports[alias].startswith("math/rand")
    return not imports and _go_pkg_of(alias, imports).startswith("math/rand")
# `import . "math/rand"` binds Intn/Read in file scope, with no selector at all
_GO_DOT_RAND = re.compile(
    r'^[ \t]*(?:import[ \t]+)?\.[ \t]+"math/rand(?:/v2)?"', re.M)
_GO_DOT_RAND_V2 = re.compile(
    r'^[ \t]*(?:import[ \t]+)?\.[ \t]+"math/rand/v2"', re.M)
# A dot import of io or crypto/rand also binds a bare Read, and math/rand/v2 has
# no Read at all: in those files `Read(buf)` says nothing about math/rand.
_GO_DOT_READER = re.compile(
    r'^[ \t]*(?:import[ \t]+)?\.[ \t]+"(?:io|crypto/rand)"', re.M)
_GO_BARE_RAND = re.compile(
    r"\b(?:key|nonce|iv|salt|secret|seed|session|token)\w*\s*(?::=|=)\s*"
    r"[^;\n]*\b(?:Intn|Int63|Int31|Int|Uint32|Uint64|Uint)\s*\(", re.I)
_GO_BARE_READ = re.compile(
    r"\b(?:key|nonce|iv|salt|secret|seed|session|token)\w*\s*(?::=|=)\s*"
    r"[^;\n]*\bRead\s*\("
    r"|\bRead\s*\(\s*(?:key|nonce|iv|salt|secret|seed)\w*\s*\)", re.I)


def _alloc_guarded(text: str, alloc: re.Match) -> bool:
    """Is this allocation's NULL result checked, the way C actually checks it?

    The check may name the plain variable, a member it was stored in
    (`ctx.out`), a dereferenced pointer (`*region`), a negation (`!ctx.out`),
    or sit in the assignment condition itself
    (`if ((p = calloc(...)) == NULL)`).
    """
    var = alloc.group(1)
    esc = re.escape(var)
    line_start = text.rfind("\n", 0, alloc.start()) + 1
    window = _window(text, line_start, ALLOC_WINDOW + 1)
    equals = r"\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b"
    if re.search(rf"(?<![\w.\]]){esc}{equals}", window):
        return True
    if re.search(rf"\*\s*{esc}{equals}", window):
        return True
    if re.search(rf"!\s*{esc}\b", window):
        return True
    if re.search(rf"\(+\s*{esc}\s*=\s*[\s\S]*?\){equals}", window):
        return True
    return False


def _window(text: str, index: int, lines: int) -> str:
    pos = index
    for _ in range(lines):
        nxt = text.find("\n", pos)
        if nxt < 0:
            return text[index:]
        pos = nxt + 1
    return text[index:pos]


def _capped(found: list[tuple], key: str) -> int:
    return len([item for item in found if item[0].key == key])


def _scan_go(text: str, source: str | None = None) -> list[tuple]:
    """Go blst wrappers: an uncompressed point needs KeyValidate on that point.

    Secret keys are left alone: blst's Deserialize rejects a non-canonical key
    and the clients check IsZero afterwards, so flagging them would be noise.
    Scalars and batch verification are checked here too: the consensus clients
    are where the historical transcript and scalar bugs live.
    """
    found = []
    for match in GO_POINT_VAR.finditer(text):
        var = match.group(1) or match.group(2)
        use = re.search(rf"\b{re.escape(var)}\s*\.\s*(?:Uncompress|BatchUncompress|"
                        rf"Deserialize)\s*\(", text[match.end():])
        if use is None or _go_guarded(text, var):
            continue
        found.append((registry.ALGORITHMS["bls-unchecked-point"],
                      _line_of(text, match.end() + use.start()),
                      _snippet(text, match.end() + use.start())))
        if len(found) >= MAX_FINDINGS:
            return found
    if not found:
        # the chained form `new(blstPublicKey).Uncompress(x)` carries no declaration
        point = GO_POINT_PARSE.search(text)
        if point is not None:
            assigned = re.search(r"(\w+)\s*(?::=|=)\s*$",
                                 text[max(0, point.start() - 80):point.start()])
            var = assigned.group(1) if assigned else ""
            if not ((var and _go_guarded(text, var)) or
                    (not var and GO_POINT_GUARD.search(text))):
                found.append((registry.ALGORITHMS["bls-unchecked-point"],
                              _line_of(text, point.start()), text[
                                  text.rfind("\n", 0, point.start()) + 1:
                                  text.find("\n", point.start())].strip()[:160]))
    return found + _scalar_and_batch(text, GO_BATCH_CALL) + \
        _bls_infinity_point(text, source) + _bls_empty_aggregate(text, source)


def _scan_rust(text: str, source: str | None = None) -> list[tuple]:
    """Direct `uncompress` on a blst point is unchecked unless that key is validated.

    Lighthouse and the c-kzg Rust bindings only reach it through wrappers that
    call `key_validate`, so this fires on raw blst use and stays quiet there.
    The guard is looked up per variable: validating one key says nothing about
    another one deserialised in the same file.
    """
    found = []
    if not (RUST_BLS_CONTEXT.search(text) or BLS_AGG_CALL.search(text)):
        return []
    for match in RUST_POINT_VAR.finditer(text):
        var = match.group(1)
        if _rust_guarded(text, var):
            continue
        line = text[text.rfind("\n", 0, match.start()) + 1:
                    text.find("\n", match.start())].strip()[:160]
        found.append((registry.ALGORITHMS["bls-unchecked-point"],
                      _line_of(text, match.start()), line))
        if len(found) >= MAX_FINDINGS:
            return found
    if not found:
        match = RUST_UNCOMPRESS.search(text)
        if match is not None and not RUST_GUARD.search(text):
            line = text[text.rfind("\n", 0, match.start()) + 1:
                        text.find("\n", match.start())].strip()[:160]
            found.append((registry.ALGORITHMS["bls-unchecked-point"],
                          _line_of(text, match.start()), line))
    return found + _scalar_and_batch(text, RUST_BATCH_CALL) + \
        _bls_infinity_point(text, source) + _bls_empty_aggregate(text, source)


LANG_OF_EXT = {"go": "go", "rs": "rs", "py": "py", "sol": "sol",
               "js": "js", "jsx": "js", "ts": "js", "tsx": "js", "mjs": "js",
               "java": "java", "kt": "java", "scala": "java", "cs": "cs",
               **{ext: "c" for ext in C_EXTENSIONS}}

SOL_ECRECOVER = re.compile(r"\b(\w+)\s*=\s*ecrecover\s*\(")
# `owners[ecrecover(...)]` feeds the raw result into a mapping index: a failed
# recovery returns address(0), so the zero entry must not be an owned account.
SOL_ECRECOVER_INDEX = re.compile(r"\[\s*ecrecover\s*\(")
# The hash and the modulo are often two statements apart
# (`uint256 h = uint256(keccak256(...)); idx = h % n;`), so the assigned name is
# followed into the next statement instead of requiring `%` on the same line.
SOL_HASH_BLOCK = re.compile(
    r"\b(\w+)\s*=\s*[^;]{0,400}?\b(?:keccak256|sha256)\s*\([^;]{0,400}?"
    r"\b(?:block\s*\.\s*(?:timestamp|number|difficulty|prevrandao|coinbase)|blockhash\s*\()",
    re.I)
SOL_BLOCK_DIRECT = re.compile(
    r"\bblock\s*\.\s*(?:prevrandao|difficulty)\b[^;\n]{0,80}%", re.I)
# EIP-2: a signature with s in the upper half of the curve order is a second valid
# signature for the same message, so the check has to bound s as well.
SOL_LOW_S = re.compile(
    r"0x7fff\w*a0|secp256k1n|SECP256K1N|HALF_CURVE_ORDER|halfOrder|MAX_S\b|LOW_S\b",
    re.I)
SOL_ECDSA_LIB = re.compile(r"\bECDSA\s*\.\s*(?:recover|tryRecover)\b")


def _compared(text: str, name: str) -> bool:
    """The name is compared or reaches a require/assert/if condition."""
    escaped = re.escape(name)
    return bool(re.search(
        rf"\b{escaped}\b\s*(?:==|!=)|(?:==|!=)\s*\b{escaped}\b|"
        rf"\b(?:require|assert|if)\s*\([^;{{}}]*\b{escaped}\b", text))


def _sol_checked(text: str, var: str) -> bool:
    """The recovered address is compared, guarded, or copied into a variable that is."""
    if _compared(text, var):
        return True
    return any(_compared(text, target)
               for target in re.findall(rf"\b(\w+)\s*=\s*{re.escape(var)}\s*;", text))


def _scan_sol(text: str, source: str | None = None) -> list[tuple]:
    """Solidity bug classes: an unchecked ecrecover and a block field ground into a range."""
    found: list[tuple] = []
    for match in SOL_ECRECOVER.finditer(text):
        var = match.group(1)
        if var == "_" or _sol_checked(text, var) or _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["sol-unchecked-ecrecover"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "sol-unchecked-ecrecover") >= MAX_FINDINGS:
            break
    for match in SOL_ECRECOVER_INDEX.finditer(text):
        if _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["sol-unchecked-ecrecover"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "sol-unchecked-ecrecover") >= MAX_FINDINGS:
            break
    if SOL_ECRECOVER.search(text) and not (SOL_LOW_S.search(text) or
                                           SOL_ECDSA_LIB.search(text)):
        first = SOL_ECRECOVER.search(text)
        if not _reviewed(source, text, first.start()):
            found.append((registry.ALGORITHMS["sol-ecrecover-malleable"],
                          _line_of(text, first.start()),
                          _snippet(text, first.start())))
    for match in SOL_HASH_BLOCK.finditer(text):
        if _reviewed(source, text, match.start()):
            continue
        end = text.find(";", match.end())
        end = len(text) if end < 0 else end
        tail = text[end:end + 400]
        var = re.escape(match.group(1))
        same = "%" in text[match.start():end]
        later = re.search(rf"\b{var}\b[^;\n]{{0,80}}%|%[^;\n]{{0,80}}\b{var}\b", tail)
        if not (same or later):
            continue
        found.append((registry.ALGORITHMS["sol-weak-randomness"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "sol-weak-randomness") >= MAX_FINDINGS:
            break
    for match in SOL_BLOCK_DIRECT.finditer(text):
        if _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["sol-weak-randomness"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "sol-weak-randomness") >= MAX_FINDINGS:
            break
    return found


def _context_before(text: str, index: int, lines: int = 5) -> str:
    """The line of the match plus the five above it: a reviewed exception sits either
    on the call itself or above the declaration the call is inside
    (`//nolint:gosec` before a function with an unsafe cfg)."""
    start = text.rfind("\n", 0, index) + 1
    for _ in range(lines):
        if start == 0:
            break
        prev = text.rfind("\n", 0, start - 1)
        start = prev + 1 if prev >= 0 else 0
    end = text.find("\n", index)
    return text[start:end if end >= 0 else len(text)]


def _reviewed(source: str | None, text: str, index: int) -> bool:
    """True when `//nolint:gosec`, `# nosec` or `lgtm[…]` sits on or just above the line."""
    return bool(_SUPPRESSED.search(_context_before(source if source is not None else text,
                                                  index)))


def _scan_bug_classes(text: str, lang: str, source: str | None = None,
                      location: str | None = None, context: str | None = None) -> list[tuple]:
    """The classes a rule-per-primitive matcher cannot see: the peer check switched off,
    RSA left in the padding mode that leaks, fixed IVs, ECB, PBKDF2 with a weak count,
    a MAC compared with `==`. Each fires on the call (or the value the call takes), not
    on a keyword, and `//nolint:gosec` / `# nosec` on the line or just above suppresses it.
    """
    found: list[tuple] = []
    _aead_nonce_findings(text, source, found)
    _ecdsa_nonce_findings(text, source, found)
    _hash_reused_across_contexts(text, source, found)
    _fiat_shamir_transcript_tag(text, source, found)
    if lang in ("py", None):
        _fs_challenge_missing_statement(text, source, found)
    if lang in ("py", "go", None):
        _hkdf_missing_info(text, source, found)
    _jwt_token_rules(text, source, found)
    _secret_logged(text, source, found)
    _secret_in_exception(text, source, found)
    if lang in ("py", None):
        _mac_key_mismatch(text, source, found)
    _sigverify_result_ignored(text, source, found)
    if lang in ("py", None):
        _sigverify_fail_open(text, source, found)
    tls = TLS_OFF.get(lang)
    if tls is not None:
        for match in tls.finditer(text):
            line = _snippet(source if source is not None else text, match.start())
            context = _context_before(source if source is not None else text, match.start())
            if _SUPPRESSED.search(context):
                continue
            # `InsecureSkipVerify` plus a peer callback is the certificate-pinning
            # idiom: the callback replaces the default check instead of skipping it
            if lang == "go" and GO_PEER_CALLBACK.search(
                    text[max(0, match.start() - 200):match.end() + 300]):
                continue
            found.append((registry.ALGORITHMS["tls-verify-disabled"],
                          _line_of(text, match.start()), line))
            if _capped(found, "tls-verify-disabled") >= MAX_FINDINGS:
                break
    encrypt = PKCS1_ENCRYPT.get(lang)
    if encrypt is not None:
        for match in encrypt.finditer(text):
            if OAEP.search(_window(text, match.start(), 3)) \
                    or _reviewed(source, text, match.start()):
                continue
            line = _line_at(text, match.start())
            if lang == "rs":
                # a use-group may wrap, and a value-receiver call may wrap too:
                # `Pkcs1v15Encrypt\n    .decrypt(…)` puts the decrypt on the next line
                lines = text.split("\n")
                ln = _line_of(text, match.start())
                header = lines[max(0, ln - 7):ln - 1]
                following = lines[ln] if ln < len(lines) else ""
                if _RS_NOT_ENCRYPT.search(line + "\n" + following) or (
                        any(_RS_NOT_ENCRYPT.search(h) and "use" in h.split(":")[0]
                            for h in header)):
                    continue
            elif lang == "py":
                # `PKCS1_v1_5.new(key)` is the cipher object: a file that only
                # decrypts with it is the fixed side, not an encryption
                near = _window(text, match.start(), 3)
                if _PY_NOT_ENCRYPT.search(line) or (
                        _PY_DECRYPT_NEAR.search(near)
                        and not _PY_ENCRYPT_NEAR.search(near)):
                    continue
            elif lang in ("java", "cs"):
                # `RSA/ECB/PKCS1Padding` is also how this API signs PKCS#1 v1.5,
                # so the cipher has to be initialised for encryption
                gate = (r"\bCipher\.ENCRYPT_MODE\b" if lang == "java"
                        else r"\.\s*Init\s*\(\s*true\b")
                if not re.search(gate, _window(text, match.start(), 12)):
                    continue
            found.append((registry.ALGORITHMS["rsa-pkcs1-encrypt"],
                          _line_of(text, match.start()), _snippet(text, match.start())))
            if _capped(found, "rsa-pkcs1-encrypt") >= MAX_FINDINGS:
                break
    for key, table in (("weak-random-key", WEAK_RANDOM),
                       ("mac-compare-non-constant", MAC_EQUAL)):
        pattern = table.get(lang)
        if pattern is None:
            continue
        for match in pattern.finditer(text):
            line = _snippet(text, match.start())
            # `rand.Read` exists in math/rand and in crypto/rand: a selector bound
            # to another package is trusted, an unknown one is taken for math/rand
            if lang == "go" and key == "weak-random-key":
                # a chunk starts mid-file and carries no imports; the file header does
                imports = {**_go_imports(context or ""), **_go_imports(text)}
                if not any(
                        _go_math_rand(m.group(1), imports)
                        for m in _GO_RAND_CALL.finditer(line)):
                    continue
            # `typeof tag === 'string'` compares a type, not a tag
            if _TYPE_CHECK_LINE.search(line) or _reviewed(source, text, match.start()):
                continue
            if lang == "js" and _JS_PACKET_TAG.search(match.group(0)):
                continue
            found.append((registry.ALGORITHMS[key],
                          _line_of(text, match.start()), line))
            if _capped(found, key) >= MAX_FINDINGS:
                break
    # `rng.NextBytes(key)` on a Random built earlier: the receiver is the judge
    reuse = WEAK_RANDOM_REUSE.get(lang)
    if reuse is not None:
        for match in reuse.finditer(text):
            if re.search(WEAK_RANDOM_RECEIVER[lang].format(
                    name=re.escape(match.group(1))), text) is None:
                continue
            if _reviewed(source, text, match.start()):
                continue
            found.append((registry.ALGORITHMS["weak-random-key"],
                          _line_of(text, match.start()), _snippet(text, match.start())))
            if _capped(found, "weak-random-key") >= MAX_FINDINGS:
                break
    # `let mut rng = SmallRng::from_entropy(); rng.fill_bytes(&mut key)`
    if lang == "rs":
        for match in _RS_SMALL_FILL.finditer(text):
            if re.search(r"\b" + re.escape(match.group(1))
                         + r"\s*=\s*[^;\n]*\bSmallRng\b", text) is None:
                continue
            if _reviewed(source, text, match.start()):
                continue
            found.append((registry.ALGORITHMS["weak-random-key"],
                          _line_of(text, match.start()), _snippet(text, match.start())))
            if _capped(found, "weak-random-key") >= MAX_FINDINGS:
                break
    # `import . "math/rand"` binds Intn/Read in file scope, with no selector
    if lang == "go" and (_GO_DOT_RAND.search(text) or
                         (context and _GO_DOT_RAND.search(context))):
        patterns = [_GO_BARE_RAND]
        if not (_GO_DOT_READER.search(text) or _GO_DOT_RAND_V2.search(text)):
            patterns.append(_GO_BARE_READ)
        for pattern in patterns:
            for match in pattern.finditer(text):
                if _reviewed(source, text, match.start()):
                    continue
                found.append((registry.ALGORITHMS["weak-random-key"],
                              _line_of(text, match.start()), _snippet(text, match.start())))
                if _capped(found, "weak-random-key") >= MAX_FINDINGS:
                    break
    for match in STATIC_IV.finditer(text):
        if _RANDOM_SOURCE.search(_window(text, match.start(), 3)) \
                or _buffer_filled(text, match) \
                or _field_buffer_alloc(text, match) \
                or _empty_buffer_alloc(text, match) \
                or _justified_iv(source if source is not None else text, match.start()) \
                or _hkdf_salt(text, match) \
                or (lang in ("java", "cs")
                    and _primitive_class(text, location, _WRAP_PRIMITIVE)) \
                or _in_string_literal(text, match.start()) \
                or _reviewed(source, text, match.start()):
            continue
        found.append((registry.ALGORITHMS["static-iv"],
                      _line_of(text, match.start()), _snippet(text, match.start())))
        if _capped(found, "static-iv") >= MAX_FINDINGS:
            break
    for key, pattern in (("ecb-mode", ECB_MODE), ("rsa-no-padding", RSA_NO_PAD)):
        for match in pattern.finditer(text):
            line = _snippet(source if source is not None else text, match.start())
            # outside Java, C# and Python `NoPadding` alone is an encoding
            # alphabet (Go's base32/base64) or a cipher-mode name, not a choice
            if key == "rsa-no-padding" and lang not in ("java", "cs", "py") \
                    and not _RSA_NO_PADDING_CONST.search(line):
                continue
            # a constant name is not a mode: `EVP_aes_128_ecb` in a lookup table, or
            # the fixed side of a scheme (decrypt/sign), is reviewed by the caller
            context = _context_before(source if source is not None else text, match.start())
            if _SUPPRESSED.search(context) or _USE_OR_IMPORT.search(line):
                continue
            # no-padding on the decrypt/sign side is the scheme's fixed half, not a choice
            if key == "rsa-no-padding" and _FIXED_SIDE_CALL.search(line):
                continue
            # Java and C# pass padding to a cipher call, and only an RSA transformation
            # carries a padding choice: `AES/GCM/NoPadding` is not textbook RSA
            if key == "rsa-no-padding" and lang in ("java", "cs") and not (
                    _CIPHER_CALL.search(line) and _RSA_NAME.search(line)):
                continue
            # AES key wrap and CMAC drive ECB a block at a time, and RSA-KEM applies
            # raw RSA: in a class named for one of them the mode is the algorithm
            if lang in ("java", "cs") and (
                    (key == "ecb-mode" and _primitive_class(text, location, _WRAP_PRIMITIVE))
                    or (key == "rsa-no-padding"
                        and _primitive_class(text, location, _KEM_PRIMITIVE))):
                continue
            found.append((registry.ALGORITHMS[key],
                          _line_of(text, match.start()), line))
            if _capped(found, key) >= MAX_FINDINGS:
                break
    for pattern, place in KDF_LOW_ITERS.get(lang, ()):
        for match in pattern.finditer(text):
            args = _split_top(match.group(1))
            if len(args) <= place:
                continue
            count = _iteration_literal(args[place])
            if count is None:
                name = args[place].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                    count = _const_value(text, name)
            if count is None or count >= MIN_KDF_ITERATIONS:
                continue
            if lang == "go" and _KDF_IMPL_PACKAGE.search(text):
                continue
            context = _context_before(source if source is not None else text, match.start())
            if _SUPPRESSED.search(context):
                continue
            found.append((registry.ALGORITHMS["pbkdf2-low-iterations"],
                          _line_of(text, match.start()), _snippet(text, match.start())))
            if _capped(found, "pbkdf2-low-iterations") >= MAX_FINDINGS:
                break
    backlog.scan(text, lang, source, found)
    return found


_TEST_DIRS = {
    "test", "tests", "__tests__", "spec", "specs",
    "testdata", "test-data", "test-vectors", "testvectors", "fuzz", "fuzzers",
}


_TEST_SILENT_KEYS = frozenset({"constant-time-compare", "unchecked-allocation"})


def _in_test_path(location: str) -> bool:
    parts = location.replace("\\", "/").split("/")
    return any(part in _TEST_DIRS or part.endswith(("-test", "_test", "-tests", "_tests"))
               for part in parts[:-1])


def scan_file(location: str, text: str, extension: str,
              context: str = "") -> list[tuple]:
    """Findings for C/C++, Go, Rust, JS/TS, Python, Java/Kotlin and C# sources.

    `context` is the file header (imports, declarations) when `text` is one chunk of a
    large file, so alias resolution sees what the chunk itself cannot carry.
    """
    source = text
    text = lexer.blank_comments(text, extension)
    if context:
        context = lexer.blank_comments(context, extension)
    lang = LANG_OF_EXT.get(extension)
    if lang == "go":
        found = _scan_go(text, source)
    elif lang == "rs":
        found = _scan_rust(text, source)
    elif lang == "c":
        found = _scan_c(text, source)
    elif lang == "sol":
        found = _scan_sol(text, source)
    else:
        found = []
    if lang is not None:
        found += _scan_bug_classes(text, lang, source, location, context=context)
    if _in_test_path(location):
        # A test asserts against known-answer vectors and builds its own pools, so a
        # timing or allocation-hygiene finding there is noise. A scheme-level misuse
        # (ECB, textbook RSA, weak RNG) stays: it is visible in the code either way.
        found = [item for item in found if item[0].key not in _TEST_SILENT_KEYS]
    if lang == "rs" and found:
        blocks = [(_line_of(text, start), _line_of(text, end))
                  for start, end in _rust_test_ranges(text)]
        if blocks:
            found = [item for item in found
                     if not any(first <= item[1] <= last for first, last in blocks)]
    return found


def _scan_c(text: str, source: str | None = None) -> list[tuple]:
    found: list[tuple] = []

    point = _first_unguarded(text, POINT_PARSE, POINT_GUARD)
    if point is not None:
        found.append((registry.ALGORITHMS["bls-unchecked-point"],
                      _line_of(text, point.start()), _snippet(text, point.start())))

    for scalar in _unguarded_scalars(text):
        found.append((registry.ALGORITHMS["bls-unchecked-scalar"],
                      _line_of(text, scalar.start()), _snippet(text, scalar.start())))

    for alloc in ALLOC_CALL.finditer(text):
        if _alloc_guarded(text, alloc):
            continue
        found.append((registry.ALGORITHMS["unchecked-allocation"],
                      _line_of(text, alloc.start()), _snippet(text, alloc.start())))
        if _capped(found, "unchecked-allocation") >= MAX_FINDINGS:
            break

    batch = BATCH_CALL.search(text)
    if batch is not None:
        found.append((registry.ALGORITHMS["batch-verification"],
                      _line_of(text, batch.start()), _snippet(text, batch.start())))

    found += _bls_infinity_point(text, source)
    found += _bls_empty_aggregate(text, source)

    if CONSTANT_TIME.search(text):
        return found
    for call in COMPARE_CALL.finditer(text):
        if not SECRETISH.search(call.group(1)):
            continue
        found.append((registry.ALGORITHMS["constant-time-compare"],
                      _line_of(text, call.start()), _snippet(text, call.start())))
        if _capped(found, "constant-time-compare") >= MAX_FINDINGS:
            break
    return found
