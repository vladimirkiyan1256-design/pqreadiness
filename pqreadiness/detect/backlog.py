"""Detectors for the classes in docs/detector-backlog.md (§3.3).

Each rule is conservative: it fires on an explicit call or assignment and
skips a reviewed exception (`//nolint:gosec`, `# nosec`, `lgtm[...]`) like the
rest of the misuse scanner. Suppression is textual and scoped to the finding
line and up to five lines above it; a non-matching lint name such as
`//nolint:other` or `//nolint:gosecfoo` does not suppress. Per-rule codes are
not mapped: `# nosec B303` (and any `nosec`/`nolint:gosec`/`lgtm[`) suppresses
all backlog rules in that scope. Suppression matching is case-insensitive and
textual; `nosec` is not required to begin at a word boundary. The heuristics
(transcript label, custom crypto, secret branch, key reuse across protocols)
say so in their registry note.
"""
from __future__ import annotations

import re

from .. import registry

MAX_FINDINGS = 3
_SUPPRESSED = re.compile(r"nolint:gosec\b|nosec\b|lgtm\[", re.I)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    return text[start:end if end >= 0 else len(text)].strip()[:160]


def _line_at(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    return text[start:end if end >= 0 else len(text)]


def _context_before(text: str, index: int, lines: int = 5) -> str:
    start = text.rfind("\n", 0, index) + 1
    for _ in range(lines):
        if start == 0:
            break
        prev = text.rfind("\n", 0, start - 1)
        start = prev + 1 if prev >= 0 else 0
    end = text.find("\n", index)
    return text[start:end if end >= 0 else len(text)]


def _window(text: str, index: int, before: int, after: int) -> str:
    start = index
    for _ in range(before):
        prev = text.rfind("\n", 0, max(start - 1, 0))
        if prev < 0:
            start = 0
            break
        start = prev + 1
    end = index
    for _ in range(after):
        nxt = text.find("\n", end)
        if nxt < 0:
            end = len(text)
            break
        end = nxt + 1
    return text[start:end]


def _capped(found: list[tuple], key: str) -> int:
    return len([item for item in found if item[0].key == key])


def _emit(found: list[tuple], key: str, text: str, source: str | None,
          index: int) -> None:
    if _capped(found, key) >= MAX_FINDINGS:
        return
    if _SUPPRESSED.search(_context_before(source if source is not None else text,
                                          index)):
        return
    line = _line_of(text, index)
    if any(item[0].key == key and item[1] == line for item in found):
        return
    found.append((registry.ALGORITHMS[key], line, _snippet(text, index)))


_DECRYPT = re.compile(
    r"\b\w*decrypt\w*\s*\(|\bunpad\s*\(|\bPKCS[57]\w*\s*\("
    r"|\bCipher\.getInstance\s*\([^)\n]*(?:CBC|ECB)",
    re.I,
)
_PAD_ERR = re.compile(
    r"\bbad[_\s-]?padding\b|\binvalid[_\s-]?padding\b|\bpadding\s+(?:error|exception|fail\w*)"
    r"|\bBadPaddingException\b|\bunpad\w*\s+(?:error|fail\w*)",
    re.I,
)
_BRANCH = re.compile(r"\b(?:except|catch|raise|throw|return|if|elif|else)\b")
_AEAD = re.compile(r"\b(?:GCM|ChaCha20|Poly1305|AEAD|OAEP)\b", re.I)


def _padding_oracle(text: str, source: str | None, found: list[tuple]) -> None:
    for match in _PAD_ERR.finditer(text):
        window = _window(text, match.start(), 10, 10)
        if not _DECRYPT.search(window) or _AEAD.search(window):
            continue
        if not _BRANCH.search(_line_at(text, match.start())):
            continue
        _emit(found, "padding-oracle", text, source, match.start())


_CBC = re.compile(
    r"\bmodes\.CBC\s*\(|\bAES\.MODE_CBC\b|\bNewCBC(?:Encrypter|Decrypter)\s*\("
    r"|\bCipher\.getInstance\s*\([^)\n]*AES/CBC|\bAES/CBC/|\bnew\s+CBC\s*\("
)
_MAC = re.compile(
    r"\b(?:hmac|cmac|gmac|poly1305)\s*\.\s*\w+\s*\("
    r"|\b(?:createHmac|createMac)\s*\("
    r"|\b(?:compare_digest|timingSafeEqual|ConstantTimeCompare)\s*\("
    r"|\b(?:NewGCM|AESGCM|GCM)\s*\(|\bAEAD\b|\bencrypt.?then.?mac\b",
    re.I,
)
_SCOPE_DEF = re.compile(
    r"^[ \t]*(?:(?:async\s+)?def|func|function|fn)\s+\w+\b",
    re.M,
)


def _scope_boundaries(text: str, index: int) -> tuple[int, int]:
    start = 0
    end = len(text)
    for match in _SCOPE_DEF.finditer(text):
        if match.start() < index:
            start = match.end()
        elif match.start() > index:
            end = match.start()
            break
    return start, end


def _cbc_without_mac(text: str, source: str | None, found: list[tuple]) -> None:
    for match in _CBC.finditer(text):
        start, end = _scope_boundaries(text, match.start())
        if _MAC.search(text[start:end]):
            continue
        _emit(found, "cbc-without-mac", text, source, match.start())


_RSA_JS = re.compile(
    r"\bRSA\.generate\s*\(\s*(\d{3,4})\b|\b(?:generateKeyPair|generateKeyPairSync)"
    r"\s*\([^)\n]*\bmodulusLength\s*:\s*(\d{3,4})\b"
)
_RSA_BITS = [
    re.compile(r"\bgenerate_private_key\s*\([^)\n]*\bkey_size\s*=\s*(\d{3,4})"),
    re.compile(r"\brsa\.generate\s*\([^)\n]*\b(\d{3,4})\b"),
    re.compile(r"\bnewkeys\s*\(\s*(\d{3,4})\b"),
    re.compile(r"\brsa\.GenerateKey\s*\([^,\n]+,\s*(\d{3,4})\b"),
    re.compile(r"\bRSAKeyGenParameterSpec\s*\(\s*(\d{3,4})\b"),
]
_JAVA_INIT = re.compile(r"\binitialize\s*\(\s*(\d{3,4})\b")


def _rsa_key_too_small(text: str, source: str | None, found: list[tuple]) -> None:
    for pattern in _RSA_BITS + [_RSA_JS]:
        for match in pattern.finditer(text):
            value = next((int(g) for g in match.groups() if g), None)
            if value is not None and value < 2048:
                _emit(found, "rsa-key-too-small", text, source, match.start())
    if re.search(r"\bRSA\b", text):
        for match in _JAVA_INIT.finditer(text):
            if int(match.group(1)) < 2048:
                _emit(found, "rsa-key-too-small", text, source, match.start())


_RSA_EXPONENT = [
    re.compile(r"\bpublic_exponent\s*=\s*(\d+)"),
    re.compile(r"\b(?:RSA\.generate|rsa\.generate|newkeys)\s*\([^)\n]*\be\s*=\s*(\d+)"),
    re.compile(r"\bRSAKeyGenParameterSpec\s*\([^,\n]+,\s*new\s+BigInteger\s*\(\s*[\"'](\d+)[\"']"),
    re.compile(r"\bRSAKeyGenParameterSpec\s*\([^,\n]+,\s*BigInteger\.valueOf\s*\(\s*(\d+)\s*\)"),
]


def _rsa_public_exponent(text: str, source: str | None, found: list[tuple]) -> None:
    for pattern in _RSA_EXPONENT:
        for match in pattern.finditer(text):
            value = int(match.group(1))
            if value < 65537 or value % 2 == 0:
                _emit(found, "rsa-public-exponent", text, source, match.start())


_PRIME_RNG = [
    re.compile(r"\b(?:getPrime|generate_prime|next_prime)\s*\([^)\n]*\brandfunc\s*=\s*[^)\n]*\brandom\b"),
    re.compile(r"\bnewkeys\s*\([^)\n]*\brandfunc\s*=\s*[^)\n]*\brandom\b"),
    re.compile(r"\b(?:getPrime|generate_prime)\s*\([^)\n]*,\s*random\."),
    re.compile(r"\b(?:p|q|prime\w*|factor\w*)\s*=\s*(?:random\.)?(?:getrandbits|randint|randrange)\s*\("),
    re.compile(r"\b(?:p|q)\s*:?=\s*rand\.(?:Int|Prime)\s*\("),
]


def _rsa_keygen_weak_random(text: str, source: str | None, found: list[tuple]) -> None:
    for pattern in _PRIME_RNG:
        for match in pattern.finditer(text):
            _emit(found, "rsa-keygen-weak-random", text, source, match.start())


_CUSTOM_CURVE = re.compile(
    r"\bCurveFp\s*\(|\becdsa\.ellipticcurve\.Curve\s*\(|\belliptic\.CurveParams\s*\{"
    r"|\bdefine_curve\s*\("
)


def _ec_custom_curve(text: str, source: str | None, found: list[tuple]) -> None:
    for match in _CUSTOM_CURVE.finditer(text):
        _emit(found, "ec-custom-curve", text, source, match.start())


_GO_UNMARSHAL = re.compile(r"\belliptic\.(?:Unmarshal|UnmarshalCompressed)\s*\(|\.UnmarshalBinary\s*\(")
_C_OCT2POINT = re.compile(r"\bEC_POINT_oct2point\s*\(")


def _ec_unchecked_point(text: str, source: str | None, found: list[tuple]) -> None:
    for match in _GO_UNMARSHAL.finditer(text):
        window = _window(text, match.start(), 2, 6)
        if ".UnmarshalBinary" in match.group(0) and not re.search(
                r"\belliptic\b|\bcurve\b|PublicKey", window):
            continue
        if re.search(r"\bIsOnCurve\s*\(", window):
            continue
        _emit(found, "ec-unchecked-point", text, source, match.start())
    for match in _C_OCT2POINT.finditer(text):
        if re.search(r"\bEC_POINT_is_on_curve\s*\(", _window(text, match.start(), 3, 6)):
            continue
        _emit(found, "ec-unchecked-point", text, source, match.start())
    if re.search(r"\b(?:import\s+ecdsa|from\s+ecdsa\b)", text):
        for match in re.finditer(r"\becdsa\.Point\s*\(|\bPoint\s*\(", text):
            if re.search(r"\bcontains_point\b|\bfrom_public_point\b", match.group(0)):
                continue
            if re.search(r"\bcontains_point\b", _window(text, match.start(), 1, 5)):
                continue
            _emit(found, "ec-unchecked-point", text, source, match.start())


_DH_POW = re.compile(r"\bpow\s*\(\s*\w+\s*,\s*\w+\s*,\s*\w*(?:p|prime|modulus|group)\w*\s*\)", re.I)
_DH_EXP = re.compile(r"\.Exp\s*\(\s*\w+\s*,\s*\w+\s*,\s*\w*(?:p|prime|modulus)\w*\s*\)", re.I)
_DH_GUARD = re.compile(
    r"<\s*=?\s*[12]\b|>\s*=\s*\w+\s*-\s*1\b|\bgcd\s*\(|subgroup|cofactor|order\s*==|% \s*q\b|is_valid|validate",
    re.I,
)


def _small_subgroup(text: str, source: str | None, found: list[tuple]) -> None:
    for pattern in (_DH_POW, _DH_EXP):
        for match in pattern.finditer(text):
            if _DH_GUARD.search(_window(text, match.start(), 6, 6)):
                continue
            _emit(found, "small-subgroup", text, source, match.start())


_TLS_WEAK = [
    re.compile(
        r"\b(?:minimum_version|min_version)\s*=\s*"
        r"(?:ssl\.(?:TLSVersion\.)?|TLSVersion\.)?"
        r"(?:TLSv1_1\b|TLSv1(?![_\d])|PROTOCOL_TLSv1_1\b|PROTOCOL_TLSv1(?![_\d])"
        r"|SSLv3\b|PROTOCOL_SSLv3\b|TLS_VERSION_TLSv1_1\b|TLS_VERSION_TLSv1(?![_\d]))"
    ),
    re.compile(r"\bMinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b"),
    re.compile(r"\bsetEnabledProtocols\s*\([^)\n]*[\"'](?:SSLv3|TLSv1(?:\.1|_1)?)[\"']"),
    re.compile(r"\bSSLContext\.getInstance\s*\(\s*[\"'](?:SSL|SSLv3|TLSv1(?:\.1)?)[\"']"),
    re.compile(r"\bminVersion\s*:\s*[\"'](?:TLSv1(?:\.1)?|SSLv3)[\"']"),
    re.compile(r"\bsecureProtocol\s*:\s*[\"'](?:TLSv1_method|TLSv1_1_method|SSLv3_method)[\"']"),
    re.compile(r"\bmin_protocol_version\s*\(\s*(?:&?rustls::)?(?:Version::)?(?:TLSv1_0|TLSv1_1|SSLv3)\b"),
]


def _tls_min_version_weak(text: str, source: str | None, found: list[tuple]) -> None:
    for pattern in _TLS_WEAK:
        for match in pattern.finditer(text):
            _emit(found, "tls-min-version-weak", text, source, match.start())


_PY_HASH_CONCAT = re.compile(
    r"hashlib\.(?:sha256|sha512|sha3_256|sha3_512|blake2b)\s*\(([^)\n]+)\)"
)
_GO_HASH_CONCAT = re.compile(r"\bsha(?:256|512)\.Sum256\s*\(([^)\n]+)\)")
_TRANSCRIPT_WORD = re.compile(
    r"transcript|message|msgs?|commit\w*|nonce|ephemeral|handshake|proposal", re.I
)


def _transcript_without_label(text: str, source: str | None, found: list[tuple]) -> None:
    for match in _PY_HASH_CONCAT.finditer(text):
        arg = match.group(1)
        if "+" not in arg or re.search(r"[\"']", arg):
            continue
        if not _TRANSCRIPT_WORD.search(arg):
            continue
        _emit(found, "transcript-without-domain-label", text, source, match.start())
    for match in _GO_HASH_CONCAT.finditer(text):
        arg = match.group(1)
        if re.search(r"[\"']", arg):
            continue
        if not _TRANSCRIPT_WORD.search(arg) or ("+" not in arg and "append" not in arg):
            continue
        _emit(found, "transcript-without-domain-label", text, source, match.start())


_SIGN_CALL = re.compile(
    r"\b(?:sign|sign_message|ecdsa_sign|sign_digest|Sign|SignMessage"
    r"|ecdsa\.Sign|ed25519\.Sign|schnorr\.Sign)\s*\(\s*(?:context\s*,\s*)?([A-Za-z_][\w.]*)"
)
_ENCRYPT_CALL = re.compile(
    r"\b(?:encrypt|encrypt_message|encrypt_data|Encrypt|aesgcm\.Seal|gcm\.Seal"
    r"|aead\.Seal|Seal)\s*\(\s*(?:context\s*,\s*)?([A-Za-z_][\w.]*)"
)
_GENERIC_ARG = {
    "cipher", "aead", "gcm", "ctx", "context", "out", "dst", "nonce", "data",
    "msg", "message", "plaintext", "ciphertext", "buf", "in", "reader", "rand",
    "nil", "null", "none", "self", "this",
}


def _scope_at(defs: list[int], index: int) -> int:
    scope = -1
    for start in defs:
        if start < index:
            scope = start
        else:
            break
    return scope


def _bound_at_module(text: str, key: str, before: int) -> bool:
    return re.search(rf"(?m)^{re.escape(key)}\s*=(?!=)", text[:before]) is not None


def _key_reuse_across_protocols(text: str, source: str | None, found: list[tuple]) -> None:
    defs = [m.start() for m in _SCOPE_DEF.finditer(text)]
    sign_keys: dict[tuple[int, str], int] = {}
    for match in _SIGN_CALL.finditer(text):
        key = match.group(1)
        if key.lower() in _GENERIC_ARG:
            continue
        sign_keys[(_scope_at(defs, match.start()), key)] = match.start()
    if not sign_keys:
        return
    for match in _ENCRYPT_CALL.finditer(text):
        key = match.group(1)
        if key.lower() in _GENERIC_ARG:
            continue
        scope = _scope_at(defs, match.start())
        sign_at = sign_keys.get((scope, key))
        if sign_at is None and _bound_at_module(text, key, match.start()):
            sign_at = next((at for (s, k), at in sign_keys.items()
                            if k == key and _bound_at_module(text, key, at)), None)
        if sign_at is None:
            continue
        between = text[min(sign_at, match.start()):max(sign_at, match.start())]
        if re.search(rf"\b{re.escape(key)}\s*=(?!=)", between):
            continue
        _emit(found, "key-reuse-across-protocols", text, source, match.start())


_CLIENT_AUTH_OPTIONAL = [
    re.compile(r"\.setWantClientAuth\s*\(\s*true\s*\)"),
    re.compile(r"\.setNeedClientAuth\s*\(\s*false\s*\)"),
    re.compile(r"\bClientAuth\s*:\s*tls\.(?:NoClientCert|RequestClientCert|VerifyClientCertIfGiven)\b"),
    re.compile(r"\bverify_mode\s*=\s*(?:ssl\.)?CERT_OPTIONAL\b"),
]


def _tls_client_auth_optional(text: str, source: str | None, found: list[tuple]) -> None:
    for pattern in _CLIENT_AUTH_OPTIONAL:
        for match in pattern.finditer(text):
            _emit(found, "tls-client-auth-optional", text, source, match.start())


_SECRET_WORDS = {
    "key", "keys", "secret", "secrets", "mac", "tag", "digest", "hash", "hmac",
    "sig", "signature", "password", "passwd", "token", "otp", "pin",
}


def _secret_name(expr: str) -> bool:
    for ident in re.findall(r"[A-Za-z_][\w.]*", expr):
        words = re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", ident)
        if any(word.lower() in _SECRET_WORDS for word in words):
            return True
    return False
_INDEXED_COMPARE = re.compile(
    r"\bif\b[^\n]*?\b([A-Za-z_][\w.]*)\s*\[[^\]\n]+\]\s*(?:!==?|===?)\s*"
    r"([A-Za-z_][\w.]*)\s*\[[^\]\n]+\]"
)
_SECRET_BIT = re.compile(r"\bif\s*\(?\s*([A-Za-z_][\w.]*)\s*(?:>>|&)\s*[^)\n]+")
_EXIT = re.compile(r"\b(?:return|break|continue|raise|throw|goto|exit)\b")
_CONST_TIME = re.compile(r"compare_digest|ConstantTimeCompare|timingSafeEqual|subtle\.")


def _secret_dependent_branch(text: str, source: str | None, found: list[tuple]) -> None:
    for match in _INDEXED_COMPARE.finditer(text):
        line = _line_at(text, match.start())
        if _CONST_TIME.search(line):
            continue
        names = match.group(1) + " " + match.group(2)
        if not _secret_name(names):
            continue
        block = text[match.start(): match.start() + 220]
        if not _EXIT.search(block):
            continue
        _emit(found, "secret-dependent-branch", text, source, match.start())
    for match in _SECRET_BIT.finditer(text):
        line = _line_at(text, match.start())
        if _CONST_TIME.search(line) or not _secret_name(match.group(1)):
            continue
        block = text[match.start(): match.start() + 160]
        if not _EXIT.search(block):
            continue
        _emit(found, "secret-dependent-branch", text, source, match.start())


_PY_DEF = re.compile(r"\bdef\s+(\w+)\s*\(([^)\n]*)\)\s*(?:->[^\n:]+)?:")
_JS_DEF = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)\n]*)\)\s*\{"
    r"|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(([^)\n]*)\)\s*=>\s*\{"
)
_CUSTOM_NAME = re.compile(r"^(?:xor_?)?(?:encrypt|decrypt|cipher|keystream|mac|sign|hmac)", re.I)
_HASH_RETURN = re.compile(
    r"return\s+(?:hashlib\.)?(?:sha(?:1|224|256|384|512)|md5|blake2b|new)\s*\(([^)\n]*)\)"
)
_XOR_LINE = re.compile(r"^[^\n]*\^[^\n]*$", re.M)
_LIBRARY_OK = re.compile(r"\bhmac\b|\bgcm\b|\bpoly1305\b|\baead\b|\bsubtle\b|compare_digest", re.I)


def _unsafe_custom_crypto(text: str, source: str | None, found: list[tuple]) -> None:
    for pattern in (_PY_DEF, _JS_DEF):
        for match in pattern.finditer(text):
            name = match.group(1) or (match.group(3) if match.lastindex and match.lastindex >= 3 else "")
            if not name or not _CUSTOM_NAME.match(name):
                continue
            start = match.end()
            body = "\n".join(text[start: start + 700].splitlines()[:14])
            ret = _HASH_RETURN.search(body)
            if ret:
                arg = ret.group(1)
                if (re.search(r"(?i)\bkey\b|\bsecret\b", arg)
                        and ("+" in arg or "," in arg)
                        and "hmac" not in ret.group(0).lower()):
                    _emit(found, "unsafe-custom-crypto", text, source, start + ret.start())
                    continue
            if re.search(r"encrypt|decrypt|cipher|keystream", name, re.I):
                for line in _XOR_LINE.finditer(body):
                    if _LIBRARY_OK.search(line.group(0)):
                        continue
                    _emit(found, "unsafe-custom-crypto", text, source, start + line.start())
                    break


_SEED_FROM_TIME = [
    re.compile(r"\brandom\.seed\s*\(\s*(?:int\s*\(\s*)?time\.time\s*\(\)"),
    re.compile(r"\brandom\.Random\s*\(\s*(?:int\s*\(\s*)?time\.time\s*\(\)"),
    re.compile(r"\bRandom\s*\(\s*int\s*\(\s*time\.time\s*\("),
    re.compile(r"\brand\.Seed\s*\(\s*time\.Now\s*\(\s*\)\.Unix"),
    re.compile(r"\bnew\s+(?:java\.util\.)?Random\s*\(\s*System\.(?:currentTimeMillis|nanoTime)\s*\(\s*\)"),
    re.compile(r"\bnew\s+Random\s*\(\s*DateTime\.(?:Now|UtcNow)\.Ticks\s*\)"),
    re.compile(r"\bsrand\s*\(\s*time\s*\(\s*(?:NULL|nullptr|0|None)\s*\)\s*\)"),
    re.compile(r"\bseedrandom\s*\(\s*Date\.now\s*\("),
    re.compile(r"\bseed\s*\(\s*(?:new\s+)?Date\.now\s*\(\s*\)"),
]


def _random_seeded_from_time(text: str, source: str | None, found: list[tuple]) -> None:
    for pattern in _SEED_FROM_TIME:
        for match in pattern.finditer(text):
            _emit(found, "random-seeded-from-time", text, source, match.start())


_RULES = (
    _padding_oracle,
    _cbc_without_mac,
    _rsa_key_too_small,
    _rsa_public_exponent,
    _rsa_keygen_weak_random,
    _ec_custom_curve,
    _ec_unchecked_point,
    _small_subgroup,
    _tls_min_version_weak,
    _transcript_without_label,
    _key_reuse_across_protocols,
    _tls_client_auth_optional,
    _secret_dependent_branch,
    _unsafe_custom_crypto,
    _random_seeded_from_time,
)


def scan(text: str, lang: str, source: str | None, found: list[tuple]) -> list[tuple]:
    for rule in _RULES:
        rule(text, source, found)
    return found
