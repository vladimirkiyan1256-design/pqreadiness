from __future__ import annotations

import re

from .models import AlgorithmInfo

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _a(
    key: str,
    label: str,
    family: str,
    primitive: str,
    severity: str,
    replacement: str,
    *,
    quantum: bool = False,
    deprecated: bool = False,
    note: str = "",
    redesign: bool = False,
) -> AlgorithmInfo:
    return AlgorithmInfo(
        key=key,
        label=label,
        family=family,
        primitive=primitive,
        quantum_vulnerable=quantum,
        deprecated=deprecated,
        severity=severity,
        replacement=replacement,
        note=note,
        redesign=redesign,
    )


ALGORITHMS: dict[str, AlgorithmInfo] = {
    "md5": _a(
        "md5", "MD5", "hash", "hash", "critical",
        "SHA-256 or SHA-3",
        deprecated=True,
        note="Collision-broken since 2004; unusable for signatures, certificates and integrity.",
    ),
    "md2": _a(
        "md2", "MD2", "hash", "hash", "critical",
        "SHA-256 or SHA-3",
        deprecated=True,
        note="RFC 1319; collision-broken (Rogier–Chauvaud 1995) and never used for new designs.",
    ),
    "md4": _a(
        "md4", "MD4", "hash", "hash", "critical",
        "SHA-256 or SHA-3",
        deprecated=True,
        note="RFC 1320; collisions are trivial, well below MD5's cost.",
    ),
    "sha1": _a(
        "sha1", "SHA-1", "hash", "hash", "high",
        "SHA-256 or SHA-3",
        deprecated=True,
        note="Practical chosen-prefix collisions; forbidden in signatures and certificates.",
    ),
    "sha256": _a("sha256", "SHA-256", "hash", "hash", "info", "no change"),
    "sha384": _a("sha384", "SHA-384", "hash", "hash", "info", "no change"),
    "sha512": _a("sha512", "SHA-512", "hash", "hash", "info", "no change"),
    "sha3": _a("sha3", "SHA-3", "hash", "hash", "info", "no change"),
    "blake2": _a("blake2", "BLAKE2", "hash", "hash", "info", "no change"),
    "rsa": _a(
        "rsa", "RSA", "signature", "signature", "high",
        "Hybrid first: X25519MLKEM768 for key exchange, ML-DSA-65 alongside RSA for signatures",
        quantum=True,
        note="Broken by Shor's algorithm on a cryptographically relevant quantum computer. "
             "Run the replacement hybrid with RSA during the migration and keep the algorithm "
             "swappable: in 2026 structured-lattice schemes themselves came under study.",
    ),
    "dsa": _a(
        "dsa", "DSA", "signature", "signature", "critical",
        "Hybrid ML-DSA-65 + ECDSA during migration, then ML-DSA-65 or SLH-DSA",
        quantum=True,
        deprecated=True,
        note="Removed from modern standards in addition to being quantum-vulnerable.",
    ),
    "ecdsa": _a(
        "ecdsa", "ECDSA", "signature", "signature", "high",
        "Hybrid ML-DSA-65 + ECDSA during migration",
        quantum=True,
        note="Quantum-vulnerable; the discrete logarithm problem falls to Shor's algorithm. "
             "Sign with both ECDSA and ML-DSA until the new scheme is settled, and keep the "
             "signature suite replaceable rather than hard-wired to one algorithm.",
    ),
    "ec-key": _a(
        "ec-key", "EC key", "signature", "key-material", "info",
        "ML-KEM-768 + ML-DSA-65 key material for new code",
        quantum=True,
        note="EC key material: the same curve serves signing and key agreement, so the role "
             "is decided at the call site, not at key generation.",
    ),
    "ec-weak-curve": _a(
        "ec-weak-curve", "EC curve below the 112-bit floor", "parameter", "parameter", "high",
        "P-256 or P-384 (brainpoolP256r1/384r1 where a national profile requires it)",
        deprecated=True,
        note="Classical weakness, not a quantum one: NIST SP 800-57 rates P-192 at about "
             "96 bits and P-224 at about 112 bits, and P-192 is below the floor most "
             "policies still accept. It is reported separately from the quantum "
             "vulnerability every EC curve shares, so the two causes are not mixed in one "
             "status.",
    ),
    "ec": _a(
        "ec", "EC (family, curve and role unspecified)", "signature", "key-material", "medium",
        "P-256 ECDSA for signing or P-256 ECDH for key agreement, both hybrid at migration",
        quantum=True,
        note="`EC` is a key type, not a scheme: the same name covers ECDSA signing and ECDH "
             "key agreement, and the curve decides the strength. Calling it ECDSA invents "
             "both the algorithm and the role.",
    ),
    "eddsa": _a(
        "eddsa", "EdDSA (family: Ed25519 or Ed448)", "signature", "signature", "high",
        "ML-DSA-65 or SLH-DSA (hybrid during migration)",
        quantum=True,
        note="RFC 8032 family: the identifier names the scheme family, not the curve. "
             "Ed25519 and Ed448 differ in security level and in size, so the family is "
             "kept as its own record until the curve is known.",
    ),
    "ed25519": _a(
        "ed25519", "Ed25519", "signature", "signature", "high",
        "ML-DSA-65 or SLH-DSA (hybrid during migration)",
        quantum=True,
        note="Quantum-vulnerable despite being sound classically.",
    ),
    "ed448": _a("ed448", "Ed448", "signature", "signature", "high",
                "ML-DSA-87 or SLH-DSA (hybrid during migration)", quantum=True),
    "hawk": _a(
        "hawk", "HAWK", "signature", "signature", "critical",
        "ML-DSA-65 or SLH-DSA",
        deprecated=True,
        note="Withdrawn from the NIST additional-signatures process in July 2026: an automated "
             "search found a key-recovery shortcut that halved the required lattice block size. "
             "Do not use it, even as a post-quantum choice.",
    ),
    "x25519": _a(
        "x25519", "X25519", "key-agreement", "key-agree", "high",
        "X25519MLKEM768 (hybrid)",
        quantum=True,
        note="Hybrid deployment is a configuration change on modern OpenSSL, not a rewrite.",
    ),
    "x448": _a("x448", "X448", "key-agreement", "key-agree", "high", "ML-KEM-768 (hybrid)", quantum=True),
    "ristretto255": _a(
        "ristretto255", "Ristretto255", "key-agreement", "key-agree", "high",
        "no PQ group yet: rework the protocol on ML-KEM",
        quantum=True,
        note="Prime-order group over Curve25519: sound classically, but the discrete logarithm "
             "falls to Shor's algorithm.",
    ),
    "ecdh": _a(
        "ecdh", "ECDH", "key-agreement", "key-agree", "high",
        "X25519MLKEM768 (hybrid)",
        quantum=True,
        note="Susceptible to harvest-now-decrypt-later against stored traffic.",
    ),
    "dh": _a("dh", "DH", "key-agreement", "key-agree", "high", "ML-KEM-768 (hybrid)", quantum=True),
    "aes": _a("aes", "AES", "symmetric", "block-cipher", "info", "no change"),
    "aes-128": _a("aes-128", "AES-128", "symmetric", "block-cipher", "low", "AES-256"),
    "aes-256": _a("aes-256", "AES-256", "symmetric", "block-cipher", "info", "no change"),
    "chacha20": _a("chacha20", "ChaCha20", "symmetric", "stream-cipher", "info", "no change"),
    "3des": _a(
        "3des", "3DES", "symmetric", "block-cipher", "high",
        "AES-256-GCM",
        deprecated=True,
        note="64-bit block allows SWEET32; removed from TLS 1.3 and from most standards.",
    ),
    "des": _a("des", "DES", "symmetric", "block-cipher", "critical", "AES-256-GCM", deprecated=True),
    "rc2": _a(
        "rc2", "RC2", "symmetric", "block-cipher", "high", "AES-256-GCM",
        deprecated=True,
        note="RFC 2268; 64-bit block, effectively 40–64-bit keys. Not DES, so not reported as DES.",
    ),
    "rc4": _a("rc4", "RC4", "symmetric", "stream-cipher", "critical", "AES-256-GCM", deprecated=True),
    "blowfish": _a(
        "blowfish", "Blowfish", "symmetric", "block-cipher", "high",
        "AES-256-GCM",
        deprecated=True,
        note="64-bit block; superseded by AES everywhere.",
    ),
    "bls12-381": _a(
        "bls12-381", "BLS12-381", "pairing", "pairing", "high",
        "No drop-in PQ replacement: a pairing curve lives inside the scheme, so the scheme "
        "is what changes (hash-based or lattice commitments, PQ signatures for BLS-signature "
        "uses). ML-DSA is a signature scheme and does not replace a pairing curve",
        quantum=True,
        redesign=True,
        note="Pairing-friendly curve: BLS signatures and KZG commitments over it rest on the "
             "discrete logarithm problem, which falls to Shor's algorithm. Sound classically, "
             "so nothing here is broken today, but the whole scheme has to be replaced.",
    ),
    "bn254": _a(
        "bn254", "BN254", "pairing", "pairing", "high",
        "No drop-in PQ replacement: a pairing curve lives inside the proof system, so the "
        "proof system is what changes (hash-based or lattice commitments). ML-DSA is a "
        "signature scheme and does not replace a pairing curve",
        quantum=True,
        redesign=True,
        note="Pairing-friendly curve used by zk-SNARK verifiers (alt_bn128): the same discrete "
             "logarithm assumption that Shor's algorithm breaks.",
    ),
    "bls-unchecked-point": _a(
        "bls-unchecked-point", "BLS12-381 point without subgroup check", "signature",
        "signature", "high",
        "Check subgroup membership (blst_p1_in_g1 / blst_p2_in_g2) after every "
        "deserialisation of an untrusted point",
        note="A point deserialised without a subgroup check can sit in a small-order or "
             "off-curve subgroup: group laws still hold edge to edge, so one clients accepts "
             "a block another rejects (consensus split). This is EKZG-01 from the Sigma Prime "
             "audit of c-kzg (2023, critical, resolved). The check is file-level: confirm the "
             "deserialised point is covered before it is used.",
    ),
    "bls-unchecked-scalar": _a(
        "bls-unchecked-scalar", "BLS12-381 non-canonical scalar", "signature", "signature",
        "high",
        "Reject scalars >= r: blst_scalar_fr_check after blst_scalar_from_bendian",
        note="A 32-byte scalar at or above the group order r has more than one encoding for "
             "the same value (malleability). byte-wise checks replay while the same proof "
             "verifies under two encodings; a strict Fr check closes it.",
    ),
    "bls-infinity-point": _a(
        "bls-infinity-point", "BLS12-381 point at infinity accepted", "signature",
        "signature", "high",
        "Reject the point at infinity after deserialisation (blst_p1_is_inf, IsInf, "
        "is_identity) before the point is used as a key or a signature",
        note="The point at infinity satisfies the pairing equation against an empty "
             "aggregate, so an infinity signature or public key accepts a batch that never "
             "verified anything. The check is file-level: the rule fires only when no "
             "infinity check appears anywhere in the file, and a check on one point is taken "
             "as evidence that the code knows the case.",
    ),
    "bls-empty-aggregate": _a(
        "bls-empty-aggregate", "Aggregate verification without an empty-set guard",
        "signature", "signature", "high",
        "Reject an empty key or message set before the aggregate call "
        "(len(keys) == 0, keys.is_empty())",
        note="BLS aggregate verification answers true for an empty set of keys and messages: "
             "a caller that never checks the count accepts a batch it never verified, and an "
             "attacker who can empty the set (a filtered list, a failed parse) gets a pass. "
             "The guard is looked for in the 600 characters before the call.",
    ),
    "unchecked-allocation": _a(
        "unchecked-allocation", "Allocation without NULL check", "other", "other", "medium",
        "Check malloc/calloc for NULL before writing through the pointer",
        note="A failed allocation returns NULL; writing to it crashes the node. On a peer-to-peer "
             "path a remote peer can drive the process to the out-of-memory edge, so this is a "
             "remotely triggerable denial of service. The check is a three-line window after the "
             "call: an earlier return or a NULL test elsewhere counts.",
    ),
    "batch-verification": _a(
        "batch-verification", "Batch verification: Fiat-Shamir transcript", "signature",
        "signature", "low",
        "Make the challenge hash cover every input: commitments, points and values",
        note="Batch verification derives one random challenge (Fiat-Shamir) that must cover all "
             "input data. When a field is left out of the transcript, crafted proofs cancel each "
             "other and a batch of invalid proofs passes. Compare the arguments fed into the hash "
             "with the specification (ethereum/consensus-specs). This is a review hint, not a "
             "confirmed defect.",
    ),
    "constant-time-compare": _a(
        "constant-time-compare", "Secret compared with memcmp/strcmp", "mac", "signature",
        "medium",
        "CRYPTO_memcmp (OpenSSL), timingsafe_bcmp (libc) or subtle.ConstantTimeCompare (Go)",
        note="memcmp and strcmp return at the first differing byte; the timing difference "
             "leaks how much of a MAC, tag or signature matched and enables byte-by-byte "
             "forgery. Comparison of secret material must be constant-time.",
    ),
    "tls-verify-disabled": _a(
        "tls-verify-disabled", "TLS certificate verification disabled", "tls", "tls", "high",
        "Verify the chain: drop InsecureSkipVerify / rejectUnauthorized:false / verify=False "
        "and pin or trust the CA instead",
        note="With verification off any certificate is accepted, so a network attacker answers "
             "with their own key and reads or rewrites the traffic (CWE-295). It is the usual "
             "shortcut on a self-signed test endpoint that then ships, and bounty programmes "
             "pay for it. Confirm the call sits on a path that reaches a network peer: a client "
             "built for a test harness is not a bug.",
    ),
    "rsa-pkcs1-encrypt": _a(
        "rsa-pkcs1-encrypt", "RSA encryption with PKCS#1 v1.5 padding", "key-agreement",
        "rsa", "high",
        "RSA-OAEP for encryption (or a hybrid KEM); keep PKCS#1 v1.5 for signatures only",
        note="PKCS#1 v1.5 encryption is the Bleichenbacher padding oracle: an attacker who can "
             "tell a padding error from a valid plaintext recovers it byte by byte (ROBOT, "
             "CVE-2017-13099). The padding mode is fine for signatures, so this finding is the "
             "encrypt path only: confirm the call encrypts rather than verifies.",
    ),
    "weak-random-key": _a(
        "weak-random-key", "Key or nonce from a non-cryptographic RNG", "random", "random",
        "high",
        "crypto/rand (Go), os.urandom or secrets (Python), crypto.randomBytes (Node), "
        "getrandom(2) or RAND_bytes (C), OsRng (Rust)",
        note="math/rand, Math.random, random.random and rand() are seeded predictable generators: "
             "their output can be recovered from a few values, so a key, nonce or salt taken "
             "from them is guessable and every signature or ciphertext built on it is forgeable. "
             "Confirm the variable feeds key material: a jitter or a retry delay is not a bug.",
    ),
    "mac-compare-non-constant": _a(
        "mac-compare-non-constant", "MAC or tag compared with == or bytes.Equal", "mac",
        "signature", "medium",
        "hmac.compare_digest (Python), crypto.timingSafeEqual (Node), subtle.ConstantTimeCompare "
        "(Go), CRYPTO_memcmp (C)",
        note="bytes.Equal, == and === stop at the first differing byte, so the time a check "
             "takes leaks how much of a MAC or tag matched; an attacker recovers the rest byte "
             "by byte (CWE-208). The guard is the name: a comparison of a version or a length "
             "is not a finding.",
    ),
    "static-iv": _a(
        "static-iv", "Fixed IV or nonce", "kex", "aes", "high",
        "Random IV per message (os.urandom, crypto/rand) or a counter that never repeats",
        note="A constant IV with CBC/CTR/GCM makes the keystream repeat: two messages XOR away "
             "to the XOR of their plaintexts, and in GCM the authentication key is recoverable "
             "from one nonce reuse (CWE-329). Confirm the value is an IV, not a test vector or "
             "a format constant.",
    ),
    "aead-nonce-reuse": _a(
        "aead-nonce-reuse", "AEAD nonce reuse or a predictable nonce", "cipher",
        "aead", "critical",
        "A random nonce per message (os.urandom(12), crypto/rand) or a strictly "
        "monotonic counter kept in durable state",
        note="With AES-GCM or ChaCha20-Poly1305 a nonce must never repeat under one key: two "
             "messages sharing a nonce leak the XOR of their plaintexts and, in GCM, the "
             "authentication subkey, so forgeries become possible (CWE-323). A nonce from a "
             "clock or a block field is predictable, and a nonce literal at the call site is "
             "the same bytes every call. Confirm the value is the AEAD nonce: a fixed HKDF "
             "salt or an IV for a non-AEAD cipher is a different rule.",
    ),
    "ecdsa-nonce-reuse": _a(
        "ecdsa-nonce-reuse", "ECDSA nonce reused between signatures", "signature",
        "ecdsa", "critical",
        "A fresh nonce from a CSPRNG per signature (os.urandom, crypto/rand) or RFC 6979 "
        "deterministic generation, with no constant or shared k",
        note="One nonce k for two messages gives up the private key from the two signatures "
             "alone (CWE-323). This rule fires only when the same k is visible in the code: a "
             "literal, a module-level constant, or a nonce function that returns one. Reuse "
             "that depends on runtime state — a counter or a field shared between calls — is "
             "reported by the §7.3 data-flow analysis, not here.",
    ),
    "ecdsa-nonce-weak": _a(
        "ecdsa-nonce-weak", "ECDSA nonce from a predictable source", "signature",
        "ecdsa", "critical",
        "A nonce from a CSPRNG per signature (os.urandom, crypto/rand) or RFC 6979 "
        "deterministic generation keyed by the digest",
        note="A nonce from a clock, Math.random, a seeded PRNG or a hash of the private key "
             "alone is predictable, and an attacker who learns k recovers the key from one "
             "signature (CWE-338). RFC 6979 is the deterministic option that stays safe "
             "because the nonce depends on the message digest. A bare `sign()` call is never "
             "a finding by itself.",
    ),
    "sigverify-result-ignored": _a(
        "sigverify-result-ignored", "Signature verification result ignored", "signature",
        "signature", "critical",
        "Parse and check the result: `if not verify(…): reject`, or a library that raises "
        "on a bad signature",
        note="A verification API that returns a boolean is called as a statement: the false "
             "answer is produced and then dropped, and the protected operation runs on data "
             "nobody verified (CWE-347). APIs that raise on a bad signature are not flagged — "
             "a bare call is their correct use. Verifying the wrong message or the wrong key, "
             "and a check that does not gate the operation, need the §7.3 flow.",
    ),
    "sigverify-fail-open": _a(
        "sigverify-fail-open", "Signature verification fails open", "signature",
        "signature", "critical",
        "Handle the failure: re-raise, return before the protected operation, or abort",
        note="A verification exception is caught and swallowed (`except InvalidSignature: "
             "pass`): a forged signature raises, the handler logs or passes, and the operation "
             "after the `try` continues as if the signature had been valid (CWE-347, "
             "CWE-390). The rule fires only when the handler neither raises nor returns.",
    ),
    "hash-domain-separation": _a(
        "hash-domain-separation", "Hash reused across contexts without a domain tag",
        "protocol", "protocol", "medium",
        "Prefix every hash input with its purpose: sha256(b\"sig-challenge\" + …), "
        "hash_to_field(msg, DST), HKDF with an info argument",
        note="Two hash calls in one file, neither carrying a prefix, label or context "
             "argument, share one input space: a challenge from one protocol can be replayed "
             "as a commitment in another. A bare sha256 without a prefix is NOT a "
             "vulnerability by itself — the rule fires only when two untagged hashes coexist "
             "in the same file, and one hash call alone is never reported.",
    ),
    "fiat-shamir-transcript-tag": _a(
        "fiat-shamir-transcript-tag", "Fiat-Shamir challenge without a domain tag",
        "protocol", "protocol", "high",
        "Fold a protocol label into the challenge: sha256(b\"sigma-protocol/v1\" + "
        "transcript), hash_to_field(transcript, DST)",
        note="A challenge hash built from the raw statement and commitment, with no protocol "
             "label inside, lets a proof from one protocol verify in another that hashes the "
             "same way (CWE-354). The rule fires only on calls named challenge, transcript or "
             "proof; a tagged challenge is the fix it looks for. Weak Fiat-Shamir soundness "
             "beyond the missing tag (fields left out of the hash) stays for a transcript "
             "review.",
    ),
    "jwt-unverified-decode": _a(
        "jwt-unverified-decode", "JWT decoded without a verified signature", "token",
        "token", "high",
        "Verify the signature before trusting the claims",
        note="PyJWT with the verify_signature option set to false, the `none` "
             "algorithm, Go `ParseUnverified`, JJWT `parseClaimsJwt` and the other "
             "unsecured parsers accept a token the attacker wrote (CWE-347). The rule "
             "does not flag reading an unverified header when the trust decision is a "
             "later verify call.",
    ),
    "jwt-alg-from-token": _a(
        "jwt-alg-from-token", "JWT algorithm taken from the token header", "token",
        "token", "high",
        "Pin the verification algorithm on the server side",
        note="An `algorithms` list built from `get_unverified_header(...)`, the token "
             "header or `.alg` lets the attacker choose the verification algorithm — "
             "the RS256-to-HS256 confusion (CWE-347). The list must be a server-side "
             "constant.",
    ),
    "jwt-kid-key-lookup": _a(
        "jwt-kid-key-lookup", "JWT kid reaches a file, URL or query", "token",
        "token", "high",
        "Resolve kid against a fixed key map, never a path or query",
        note="A `kid` that becomes a filesystem path, an HTTP fetch, a storage object "
             "or a SQL fragment on the same line lets the attacker choose which key "
             "verifies the token — path traversal or SQL injection into the trust "
             "boundary (CWE-22/CWE-347). A lookup in a fixed key map stays quiet.",
    ),
    "secret-in-exception": _a(
        "secret-in-exception", "Secret value embedded in a raised exception",
        "secret", "secret", "medium",
        "Raise over static text; keep the value out of the message",
        note="An f-string or concatenation that embeds a variable naming key material "
             "(private_key, secret, token, api_key, password, ...) into a raised "
             "exception hands the value to whoever catches it and to every diagnostic "
             "and log that prints the message (CWE-209/CWE-532). A raise over static "
             "text or a bare re-raise stays quiet.",
    ),
    "secret-logged": _a(
        "secret-logged", "Secret or private-key value written to logs", "secret",
        "secret", "high",
        "Log only key identifiers and fingerprints, never key material",
        note="A variable naming key material (private_key, secret, token, api_key, "
             "password, ...) or a PEM/DER blob on a log or print line leaks the "
             "secret to every log consumer (CWE-532). The rule reports only the log "
             "channel: neither Python nor JS can promise memory zeroization, so no "
             "cleanup guarantee is claimed here. A fingerprint or key id is fine to "
             "log.",
    ),
    "mac-verify-key-mismatch": _a(
        "mac-verify-key-mismatch", "MAC verified with a key the signer does not use",
        "mac", "mac", "high",
        "Derive both MAC keys from one shared secret with an explicit context",
        note="The verification function builds its own HMAC with a literal key or a "
             "variable the signing function never receives, so the two sides compute "
             "over different key material: honest tags fail, and a tag over a "
             "different message can validate (CWE-347). The rule judges a verify "
             "function that constructs the MAC itself; comparing tags without a "
             "constant-time guard or ignoring the verify result are the other "
             "authentication rules' business.",
    ),
    "hkdf-missing-info": _a(
        "hkdf-missing-info", "HKDF without an info/context", "kdf", "kdf", "high",
        "Pass a distinct info/context to every HKDF derive",
        note="HKDF without `info` binds every derived key to the same context, so one "
             "expansion sliced into an encryption key and a MAC key hands both purposes "
             "bytes of the same value — a key-separation failure (CWE-330). The rule "
             "fires only when the same function derives HKDF output and names at least "
             "two distinct purposes (encrypt, mac, sign, nonce, ...). A single-purpose "
             "derive without `info` stays quiet, and a fixed HKDF salt is a domain "
             "separator that need not be random.",
    ),
    "fs-challenge-missing-statement": _a(
        "fs-challenge-missing-statement", "Fiat-Shamir challenge omits the statement",
        "protocol", "protocol", "high",
        "Hash the full transcript: statement, public parameters, commitment and the "
        "prover's first message, in the verifier's order",
        note="A challenge computed without the commitment or public parameters is fixed "
             "before the protocol starts, so one precomputed response replays in every "
             "proof and the zero-knowledge property dies (CWE-354). The rule fires only when "
             "the same function holds names for a commitment or parameters and then hashes a "
             "challenge that names none of them. Serialization and encoding mismatches stay "
             "for a transcript review — they need byte-level semantics a regex cannot see.",
    ),
    "ecb-mode": _a(
        "ecb-mode", "AES in ECB mode", "cipher", "aes", "high",        "AES-GCM or ChaCha20-Poly1305 (AEAD), or CBC with a random IV and a MAC",
        note="ECB encrypts each block independently, so equal plaintext blocks give equal "
             "ciphertext blocks and the structure of the data survives encryption (the ECB "
             "penguin, CWE-327). Confirm the mode carries data rather than a single key block.",
    ),
    "rsa-no-padding": _a(
        "rsa-no-padding", "RSA without padding (textbook RSA)", "key-agreement", "rsa", "high",
        "RSA-OAEP with SHA-256 for encryption, or a hybrid KEM",
        note="Unpadded RSA is deterministic and multiplicative: ciphertexts can be combined "
             "without the key and a guessed plaintext is confirmed by one encryption, and raw "
             "RSA signatures are forgeable (CWE-780). Confirm the call is encryption, not the "
             "fixed side of a verified scheme.",
    ),
    "sol-unchecked-ecrecover": _a(
        "sol-unchecked-ecrecover", "ecrecover result used without a check", "signature",
        "signature", "high",
        "OpenZeppelin ECDSA.recover plus a check that the signer is the expected address",
        note="ecrecover returns address(0) for a malformed signature and returns some address "
             "for any signature over any hash, so a result that is never compared with the "
             "expected signer and never checked against address(0) lets anyone pass the check "
             "with garbage (SWC-117). Comparing the recover() result with the expected address "
             "is the fix.",
    ),
    "sol-weak-randomness": _a(
        "sol-weak-randomness", "Randomness from block fields in Solidity", "random", "random",
        "high",
        "Chainlink VRF, or a commit-reveal scheme with a delayed reveal",
        note="block.timestamp, block.number, block.prevrandao, blockhash and block.coinbase are "
             "chosen or observed by the block producer and are public before the transaction "
             "settles, so a number derived from them can be predicted or ground into a "
             "favourable range (SWC-120). The finding is the modulo that turns such a hash "
             "into a range: a token id or an idempotency key from the same fields is not "
             "randomness.",
    ),
    "sol-ecrecover-malleable": _a(
        "sol-ecrecover-malleable", "ecrecover without the EIP-2 low-s bound", "signature",
        "signature", "medium",
        "OpenZeppelin ECDSA.recover, which rejects s in the upper half of the curve order",
        note="secp256k1 gives two valid signatures for one message, (r, s) and (r, n - s). "
             "A contract that accepts both lets the same signed authorisation be replayed "
             "under a different signature hash, which defeats a used-signature mapping or a "
             "permit nonce (SWC-117). The fix checks s <= n/2, or recovers through "
             "OpenZeppelin ECDSA, which does it.",
    ),
    "decrypt-before-verify": _a(
        "decrypt-before-verify", "Decryption before authentication", "cipher", "misuse", "high",
        "Verify the MAC/signature first (encrypt-then-MAC), or use an AEAD mode",
        note="Ciphertext is decrypted and only afterwards authenticated, so a forged message "
             "still reaches the parser and any error, timing or length difference it produces "
             "is an oracle (padding oracle, CVE-2016-2107 class). Only non-AEAD code is "
             "reported: with GCM or ChaCha20-Poly1305 the check happens inside decrypt.",
    ),
    "key-reuse-across-primitives": _a(
        "key-reuse-across-primitives", "One key used for both encryption and a MAC", "cipher",
        "misuse", "medium",
        "Derive a separate key per purpose (HKDF with distinct info) or use an AEAD",
        note="One key driving a cipher and a MAC in the same function couples the two "
             "constructions: Encrypt-and-MAC reveals message equality and a weakness in one "
             "primitive feeds the other (CWE-323). Confirm the names are the same key and not a "
             "hash of the plaintext, or a MAC over ciphertext with its own key.",
    ),
    "verify-error-swallowed": _a(
        "verify-error-swallowed", "Verification error swallowed by an empty except", "mac",
        "misuse", "medium",
        "Return the failure: raise, return False/None, or let the exception propagate",
        note="A verify() or decrypt() call inside try whose except does nothing (pass, "
             "continue, return None) turns a failed authentication into a success path: the "
             "caller goes on with unauthenticated plaintext (CWE-390). Confirm the handler is "
             "not just cleanup that re-raises later.",
    ),
    "shared-cipher-state": _a(
        "shared-cipher-state", "Mutable cipher or context reused across functions and threads",
        "cipher", "misuse", "medium",
        "Create the cipher/context per message (or per session) and keep its mutable state local",
        note="A module-level cipher, SSL context or AEAD state object is shared by every "
             "caller: two threads interleaving update() calls feed each other's data and the "
             "IV/nonce counter advances for both (CWE-362). Static analysis cannot prove a "
             "race — it can only show the shared mutable object and its users, so treat the "
             "finding as a question about concurrency, not a proven defect.",
    ),
    "shared-key-no-rotation": _a(
        "shared-key-no-rotation", "Static key shared across functions without rotation",
        "cipher", "misuse", "medium",
        "Load the key from key management, scope it to one purpose, and rotate or rekey it",
        note="A module-level literal key is used by two or more functions and that concrete "
             "key has no rotate/rekey/refresh assignment or call: every caller shares one "
             "long-lived secret (CWE-320).",
    ),
    "shared-nonce-state": _a(
        "shared-nonce-state", "Module-level nonce or counter shared by encrypting functions",
        "cipher", "misuse", "high",
        "Generate a fresh random nonce per message or keep the counter per key and locked",
        note="Proven static reuse: two or more functions call encryption with the same "
             "module-level nonce/IV/counter constant and the same key (one module key "
             "constant or identical literal), so repeated calls reuse the nonce "
             "(CWE-323, CWE-362).",
    ),
    "shared-nonce-potential": _a(
        "shared-nonce-potential", "Nonce constant reaches encryption in several functions",
        "cipher", "misuse", "low",
        "Confirm whether the encrypting functions share one key; generate a fresh nonce per message",
        note="Candidate, not a proven reuse: the same module-level nonce/IV/counter constant "
             "is used on encryption calls in two or more functions, but no common key was "
             "established. Review the call sites manually.",
    ),
    "session-not-invalidated": _a(
        "session-not-invalidated", "Session created without any invalidation path",
        "mac", "misuse", "medium",
        "Invalidate the session on logout, expire it on a timeout, and rotate its token",
        note="A concrete session variable is created in the file and that variable has no "
             "invalidate/expire/revoke/logout path: a stolen token stays valid for its whole "
             "lifetime (CWE-613).",
    ),
    "pbkdf2-low-iterations": _a(
        "pbkdf2-low-iterations", "PBKDF2 with a low iteration count", "kdf", "kdf", "high",
        "600 000 iterations for PBKDF2-HMAC-SHA256 (OWASP 2023), or Argon2id",
        note="An iteration count of a few thousand lets a GPU try billions of candidate "
             "passwords per second, so a stolen hash database falls at a fraction of the "
             "intended cost (CWE-916). The count is the argument the call itself takes: a "
             "literal, or a value defined in the same file, below 100 000 is the finding.",
    ),
    "ml-kem": _a(
        "ml-kem", "ML-KEM", "key-agreement", "kem", "info",
        "no change (FIPS 203)",
        note="NIST post-quantum standard for key encapsulation. Deploy it hybrid with a classical "
             "exchange and keep the suite replaceable: structured lattices are still being examined.",
    ),
    "ml-dsa": _a(
        "ml-dsa", "ML-DSA", "signature", "signature", "info",
        "no change (FIPS 204)",
        note="NIST post-quantum standard for signatures. Migrate with agility: a scheme that cannot "
             "be swapped out costs a full re-migration if its assumptions weaken.",
    ),
    "slh-dsa": _a(
        "slh-dsa", "SLH-DSA", "signature", "signature", "info",
        "no change (FIPS 205)",
        note="Stateless hash-based signatures, conservative fallback. NSA CNSA 2.0 FAQ does not "
             "allow SLH-DSA (SPHINCS+) to sign software or firmware: that role belongs to "
             "LMS/XMSS (SP 800-208) and to ML-DSA.",
    ),
    "hashml-dsa": _a(
        "hashml-dsa", "HashML-DSA", "signature", "signature", "info",
        "no change (FIPS 204)",
        note="Pre-hash variant of ML-DSA. NSA CNSA 2.0 FAQ treats it separately from plain "
             "ML-DSA: it fits protocols that already carry a digest, not a default choice.",
    ),
    "fn-dsa": _a(
        "fn-dsa", "FN-DSA (Falcon)", "signature", "signature", "info",
        "no change",
        note="NIST selected FN-DSA, but NSA CNSA 2.0 chose ML-DSA instead: a product that needs "
             "CNSA 2.0 conformance cannot rest on FN-DSA alone.",
    ),
    "lms": _a(
        "lms", "LMS", "signature", "signature", "info",
        "no change (SP 800-208)",
        note="Stateful hash-based signature, the CNSA 2.0 choice for signing software and "
             "firmware. State must never be reused across signers; a cloned state is a forgery.",
    ),
    "xmss": _a(
        "xmss", "XMSS", "signature", "signature", "info",
        "no change (SP 800-208)",
        note="Stateful hash-based signature approved by CNSA 2.0 for firmware and software "
             "signing; the private-key state has to be kept in an HSM and never backed up twice.",
    ),
    "hmac-sha1": _a("hmac-sha1", "HMAC-SHA1", "mac", "mac", "medium", "HMAC-SHA256", deprecated=True),
    "hmac-md5": _a("hmac-md5", "HMAC-MD5", "mac", "mac", "medium", "HMAC-SHA256", deprecated=True),
    "hmac-sha256": _a("hmac-sha256", "HMAC-SHA256", "mac", "mac", "info", "no change"),
    "pbkdf2-sha1": _a(
        "pbkdf2-sha1", "PBKDF2-HMAC-SHA1", "kdf", "kdf", "medium",
        "Argon2id or PBKDF2-HMAC-SHA256 with a high iteration count",
        deprecated=True,
    ),
    "padding-oracle": _a(
        "padding-oracle", "Padding error distinguishable after decryption", "cipher",
        "misuse", "high",
        "Authenticate before decrypting (AEAD) or return one error for MAC and padding failure",
        note="A distinct error or branch for a padding failure after decrypting a CBC block gives "
             "a padding oracle: an attacker recovers the plaintext byte by byte (CWE-209, "
             "CWE-696). Confirm the error reaches a remote peer and that the scheme is not AEAD.",
    ),
    "cbc-without-mac": _a(
        "cbc-without-mac", "CBC encryption without a MAC", "cipher", "misuse", "medium",
        "AEAD (AES-GCM / ChaCha20-Poly1305) or Encrypt-then-MAC with a separate key",
        note="CBC alone is malleable: flipping a ciphertext bit flips the same bit in the next "
             "plaintext block, so without an authenticator a network attacker rewrites data "
             "(CWE-327, CWE-353). Confirm no HMAC/GMAC/Poly1305 covers the ciphertext in the "
             "same code path.",
    ),
    "rsa-key-too-small": _a(
        "rsa-key-too-small", "RSA key shorter than 2048 bits", "pke", "misuse", "high",
        "RSA-2048 minimum, RSA-3072 or a post-quantum KEM for new keys",
        note="A 1024-bit RSA modulus is within reach of a well-funded attacker and is refused "
             "by NIST SP 800-57 and PCI DSS (CWE-326). Only the literal key size at generation "
             "is judged; a size passed as a variable is left to the reader.",
    ),
    "rsa-public-exponent": _a(
        "rsa-public-exponent", "Weak RSA public exponent", "pke", "misuse", "medium",
        "Public exponent 65537 (F4)",
        note="Small exponents (below 65537, such as 3) make low-exponent and broadcast attacks "
             "practical when the same message is sent to several keys, and even exponents are "
             "invalid; a non-default odd exponent at or above 65537 is not flagged (CWE-326). "
             "Literals only: a constant read from elsewhere is not guessed.",
    ),
    "rsa-keygen-weak-random": _a(
        "rsa-keygen-weak-random", "RSA primes drawn from a non-cryptographic RNG", "random",
        "misuse", "critical",
        "secrets / os.urandom / crypto/rand for every prime (Crypto.Random for PyCryptodome)",
        note="Primes from random.getrandbits or Mersenne Twister are predictable, so the private "
             "key can be recomputed from the public modulus (CWE-338). Confirm the value is a "
             "prime factor, not a test vector.",
    ),
    "ec-custom-curve": _a(
        "ec-custom-curve", "Elliptic curve defined from raw parameters", "parameter",
        "misuse", "high",
        "A named curve from the allow-list (P-256, P-384, Curve25519)",
        note="A hand-built curve (CurveFp, elliptic.CurveParams) has no reviewed order or cofactor "
             "and usually comes from untrusted input, enabling invalid-curve attacks (CWE-327). "
             "Named curve constructors such as SECP256R1() are quiet.",
    ),
    "ec-unchecked-point": _a(
        "ec-unchecked-point", "Peer EC point accepted without a curve check", "parameter",
        "misuse", "critical",
        "Validate the point on the curve (IsOnCurve / EC_POINT_is_on_curve / contains_point) or "
        "use a decoder that rejects off-curve points",
        note="An off-curve point lets part of the scalar survive in a small-order subgroup and "
             "recovers the private key from a few exchanges (invalid-curve attack, CWE-20). "
             "Confirm no check sits next to the decode call.",
    ),
    "small-subgroup": _a(
        "small-subgroup", "DH shared value computed without a subgroup check", "key-exchange",
        "misuse", "high",
        "Reject peer values outside [2, p-2] and in the prime-order subgroup before exponentiation",
        note="A peer value in a small subgroup forces the shared secret into a tiny set, letting "
             "an attacker recover the private exponent bit by bit (CWE-325). Confirm no range "
             "or order check precedes the exponentiation.",
    ),
    "tls-min-version-weak": _a(
        "tls-min-version-weak", "TLS minimum version below 1.2", "tls", "misuse", "high",
        "TLS 1.2 minimum, TLS 1.3 preferred",
        note="Allowing TLS 1.0/1.1 or SSLv3 lets an active attacker downgrade the handshake to a "
             "deprecated suite (CWE-757). Covers Python, Java, Go, Node and Rust configs where "
             "the version is pinned explicitly.",
    ),
    "transcript-without-domain-label": _a(
        "transcript-without-domain-label", "Transcript hashed without a protocol or context label",
        "hash", "misuse", "medium",
        "Prefix the hash input with a fixed domain-separation label and length-prefix every field",
        note="A signature or MAC over a concatenation of transcript fields with no label can be "
             "replayed in another protocol or role that hashes the same bytes (CWE-115). "
             "Heuristic: a variable that looks like a transcript or handshake is hashed without "
             "a string constant in the call.",
    ),
    "key-reuse-across-protocols": _a(
        "key-reuse-across-protocols", "Same key used for signing and encryption", "key-management",
        "misuse", "high",
        "Derive a separate key per protocol and per purpose (HKDF with distinct info)",
        note="Unconfirmed suspicion: one key used in two protocols or for both signing and "
             "encryption links the constructions, allowing cross-protocol attacks and signature "
             "reuse (CWE-323). This is a static heuristic — the same identifier passed to a "
             "sign call and an encrypt/seal call in one file (or shared at module level), "
             "not proof that the cryptographic key material is identical; confirm before "
             "acting.",
    ),
    "tls-client-auth-optional": _a(
        "tls-client-auth-optional", "TLS client certificate optional or not requested", "tls",
        "misuse", "medium",
        "Require and verify the client certificate (RequireAndVerifyClientCert, setNeedClientAuth(true)) "
        "on mutually authenticated endpoints",
        note="A server that accepts connections without a client certificate, or makes it "
             "optional, authenticates only one side (CWE-295). Confirm the endpoint is meant to "
             "be mutual TLS; a public server is not expected to ask for a certificate.",
    ),
    "secret-dependent-branch": _a(
        "secret-dependent-branch", "Control flow branches on secret data", "mac", "misuse",
        "medium",
        "Constant-time comparison or mask-based selection (hmac.compare_digest, subtle.ConstantTimeCompare)",
        note="An early return or branch on a secret byte leaks it through timing (CWE-208). "
             "Only an indexed compare of secret-named values in an if with an early exit is "
             "reported; verify the value is a key, MAC or password.",
    ),
    "unsafe-custom-crypto": _a(
        "unsafe-custom-crypto", "Home-made cipher or MAC from primitives", "cipher", "misuse",
        "high",
        "A standard AEAD and library MAC, or a reviewed construction with a proof",
        note="XOR with a repeating key or hash(key + message) as a MAC or cipher is broken or "
             "forgeable without a reviewed design (CWE-327, CWE-1240). Heuristic: only a "
             "function named encrypt/decrypt/mac/sign whose body XORs or returns a bare hash is "
             "reported.",
    ),
    "random-seeded-from-time": _a(
        "random-seeded-from-time", "PRNG seeded from the clock", "random", "misuse", "high",
        "secrets / os.urandom / crypto/rand; never seed a PRNG from time()",
        note="A clock seed has only a few thousand possibilities, so the generator state is "
             "trivially recovered and every key or nonce taken from it is predictable "
             "(CWE-338, CWE-330). Fixed literal seeds are not reported here.",
    ),
}

PROTOCOLS: dict[str, AlgorithmInfo] = {
    "sslv3": _a(
        "sslv3", "SSLv3", "protocol", "ae", "critical",
        "TLS 1.3 (1.2 minimum)",
        deprecated=True,
        note="POODLE; disabled in every supported stack.",
    ),
    "tlsv1.0": _a(
        "tlsv1.0", "TLS 1.0", "protocol", "ae", "high",
        "TLS 1.3 (1.2 minimum)",
        deprecated=True,
        note="Deprecated by RFC 8996; fails PCI DSS and modern procurement reviews.",
    ),
    "tlsv1.1": _a(
        "tlsv1.1", "TLS 1.1", "protocol", "ae", "high",
        "TLS 1.3 (1.2 minimum)",
        deprecated=True,
        note="Deprecated by RFC 8996.",
    ),
    "tlsv1.2": _a(
        "tlsv1.2", "TLS 1.2", "protocol", "ae", "low",
        "TLS 1.3",
        note="Still allowed, but the hybrid key exchange requires TLS 1.3 in most stacks.",
    ),
    "tlsv1.3": _a("tlsv1.3", "TLS 1.3", "protocol", "ae", "info", "no change"),
}

_WEAK_HASH_ALIASES = {"md4", "md2", "md5", "sha1", "sha-1", "ripemd160"}


def lookup(key: str) -> AlgorithmInfo | None:
    key = key.strip().lower()
    if key in ALGORITHMS:
        return ALGORITHMS[key]
    if key in PROTOCOLS:
        return PROTOCOLS[key]
    if key in {"bls", "bls12_381", "bls-signature"}:
        return ALGORITHMS["bls12-381"]
    if key in {"alt_bn128", "bn128", "bn-254"}:
        return ALGORITHMS["bn254"]
    if key in _WEAK_HASH_ALIASES:
        return ALGORITHMS["sha1"] if key in {"sha1", "sha-1"} else ALGORITHMS["md5"]
    return None


_PQC_NAMES: tuple[tuple[re.Pattern[str], str], ...] = (
    # HashML-DSA before ML-DSA: the longer name contains the shorter one.
    (re.compile(r"hashml[-_]?dsa"), "hashml-dsa"),
    (re.compile(r"slh[-_]?dsa|sphincs"), "slh-dsa"),
    (re.compile(r"ml[-_]?kem|mlkem|kyber"), "ml-kem"),
    (re.compile(r"ml[-_]?dsa|mldsa|dilithium"), "ml-dsa"),
    # A bare `falcon` is also a web framework, so FN-DSA needs a size marker.
    (re.compile(r"fn[-_]?dsa|falcon(?:-|_)?\d"), "fn-dsa"),
    # LMS and XMSS are short enough to collide with ordinary words (a learning
    # management system, a table name), so only a qualified path counts.
    (re.compile(r"(?:^|[.:/_])lms(?:[.:/_]|$)"), "lms"),
    (re.compile(r"(?:^|[.:/_])xmss(?:[.:/_]|$)"), "xmss"),
)


def pqc_info(raw: str) -> AlgorithmInfo | None:
    """Post-quantum algorithm from a library identifier: `ML-KEM-768`,
    `OQS_SIG_alg_ml_dsa_65`, `pqcrypto.kem.ml_kem_768`, `circl/sign/dilithium`."""
    token = raw.strip().lower()
    for pattern, key in _PQC_NAMES:
        if pattern.search(token):
            return lookup(key)
    return None


def rsa_info(bits: int | None) -> AlgorithmInfo:
    base = ALGORITHMS["rsa"]
    if bits is None:
        return base
    if bits < 2048:
        return AlgorithmInfo(
            **{**base.__dict__, "label": f"RSA-{bits}", "severity": "critical",
               "parameter": str(bits),
               "note": base.note + " Key size is below the 2048-bit floor as well."}
        )
    if bits < 3072:
        return AlgorithmInfo(**{**base.__dict__, "label": f"RSA-{bits}", "parameter": str(bits)})
    return AlgorithmInfo(
        **{**base.__dict__, "label": f"RSA-{bits}", "severity": "high", "parameter": str(bits),
           "note": base.note}
    )


def ec_info(curve: str | None, *, signing: bool = False) -> AlgorithmInfo:
    base = ALGORITHMS["ecdsa" if signing else "ecdh"]
    label = f"ECDSA-{curve}" if signing and curve else f"ECDH-{curve}" if curve else base.label
    return AlgorithmInfo(**{**base.__dict__, "label": label, "parameter": curve})


WEAK_EC_CURVES = {
    "p-192": "P-192", "secp192r1": "P-192", "prime192v1": "P-192",
    "secp192k1": "secp192k1", "brainpoolp160r1": "brainpoolP160r1",
    "brainpoolp192r1": "brainpoolP192r1",
    "p-224": "P-224", "secp224r1": "P-224", "secp224k1": "secp224k1",
    "brainpoolp224r1": "brainpoolP224r1",
}

# Curves whose classical strength is below the 112-bit floor policy assumes. The
# quantum exposure is not here: every EC curve falls to Shor's algorithm, so that
# stays on the algorithm record and the weak parameter is its own finding.


def ec_weak_curve(curve: str | None) -> AlgorithmInfo | None:
    """The classical weakness of a curve, reported apart from its quantum risk."""
    if not curve:
        return None
    label = WEAK_EC_CURVES.get(curve.strip().lower())
    if label is None:
        return None
    base = ALGORITHMS["ec-weak-curve"]
    return AlgorithmInfo(**{**base.__dict__, "label": f"{base.label} ({label})",
                            "parameter": curve})


def ec_key_info(curve: str | None) -> AlgorithmInfo:
    """EC key material whose role is still open: it may sign or agree later.

    `ec.generate_private_key(ec.SECP256R1())` creates a key, not an operation, so
    calling it ECDH invents the role the call site has not chosen yet.
    """
    base = ALGORITHMS["ec-key"]
    return AlgorithmInfo(
        **{**base.__dict__, "severity": "info",
           "label": f"EC key ({curve})" if curve else "EC key", "parameter": curve}
    )


def parameterized(base_key: str, parameter: str | None, label: str | None = None) -> AlgorithmInfo:
    base = ALGORITHMS[base_key]
    return AlgorithmInfo(
        **{**base.__dict__, "label": label or (f"{base.label}-{parameter}" if parameter else base.label),
           "parameter": parameter}
    )


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 0)


# Implementation bugs in the target's own crypto code: unchecked point, non-canonical scalar,
# a Fiat-Shamir transcript with a field missing, a secret compared with memcmp. These are what
# a bug bounty pays for, as opposed to a weak-but-sound choice of algorithm. The bounty profile
# scores them on their own axis; `unchecked-allocation` is a DoS bug, not a crypto one, and stays
# on the risk axis only.
BUG_KEYS = frozenset({
    "bls-unchecked-point",
    "bls-unchecked-scalar",
    "bls-infinity-point",
    "bls-empty-aggregate",
    "batch-verification",
    "constant-time-compare",
    "tls-verify-disabled",
    "rsa-pkcs1-encrypt",
    "weak-random-key",
    "mac-compare-non-constant",
    "static-iv",
    "aead-nonce-reuse",
    "ecdsa-nonce-reuse",
    "ecdsa-nonce-weak",
    "sigverify-result-ignored",
    "sigverify-fail-open",
    "hash-domain-separation",
    "fiat-shamir-transcript-tag",
    "fs-challenge-missing-statement",
    "secret-in-exception",
    "secret-logged",
    "mac-verify-key-mismatch",
    "jwt-unverified-decode",
    "jwt-alg-from-token",
    "jwt-kid-key-lookup",
    "hkdf-missing-info",
    "ecb-mode",
    "rsa-no-padding",
    "pbkdf2-low-iterations",
    "sol-unchecked-ecrecover",
    "sol-weak-randomness",
    "sol-ecrecover-malleable",
    "decrypt-before-verify",
    "key-reuse-across-primitives",
    "verify-error-swallowed",
    "shared-cipher-state",
    "shared-key-no-rotation",
    "shared-nonce-state",
    "shared-nonce-potential",
    "session-not-invalidated",
    "padding-oracle",
    "cbc-without-mac",
    "rsa-key-too-small",
    "rsa-public-exponent",
    "rsa-keygen-weak-random",
    "ec-custom-curve",
    "ec-unchecked-point",
    "small-subgroup",
    "tls-min-version-weak",
    "transcript-without-domain-label",
    "key-reuse-across-protocols",
    "tls-client-auth-optional",
    "secret-dependent-branch",
    "unsafe-custom-crypto",
    "random-seeded-from-time",
})
