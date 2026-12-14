#!/usr/bin/env python3
"""Collect a full-text corpus about cryptography (the scanner's direct profile).

Runs anywhere with outbound internet (this workspace uses a remote instabox
machine because most crypto hosts are not on the local egress allowlist).

    python3 collect_crypto_corpus.py --out /data/home/corpus [--limit N]

Writes corpus.jsonl.gz (one document per line), index.csv and stats.json.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import html as htmllib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser

UA = "pqreadiness-corpus/1.0 (+https://github.com/; crypto readiness scanner)"
TIMEOUT = 40
RETRIES = 2
MIN_TEXT = 400
MAX_TEXT = 120_000
WORKERS = 6

SKIP_TAGS = {"script", "style", "noscript", "svg", "head", "template", "iframe", "nav",
             "footer", "form", "button"}


class TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False
        self._in_main = 0

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self._in_title = True
        if tag in ("main", "article"):
            self._in_main += 1
        if tag in SKIP_TAGS:
            self._skip += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag in ("main", "article") and self._in_main:
            self._in_main -= 1
        if tag in SKIP_TAGS and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip and data.strip():
            self.parts.append(data.strip())

    def text(self) -> str:
        return re.sub(r"\n{3,}", "\n\n", "\n".join(self.parts)).strip()


def fetch(url: str) -> tuple[int, str, bytes]:
    last: Exception | None = None
    for attempt in range(RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": UA, "Accept-Encoding": "gzip",
                "Accept": "text/html,application/xhtml+xml,text/plain,*/*"})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
                body = response.read()
                if response.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
                return response.status, response.headers.get("Content-Type", ""), body
        except urllib.error.HTTPError as exc:
            last = exc
            if exc.code in (403, 404, 410):
                break
        except Exception as exc:  # noqa: BLE001 - network flakiness is expected
            last = exc
        time.sleep(1.5 * (attempt + 1))
    raise last if last else RuntimeError("fetch failed")


def decode(body: bytes) -> str:
    for encoding in ("utf-8", "cp1252", "latin-1"):
        try:
            return body.decode(encoding)
        except UnicodeDecodeError:
            continue
    return body.decode("utf-8", "replace")


def pdf_text(body: bytes) -> str:
    try:
        import pypdf  # optional: PYTHONPATH=/data/home/pylibs on the remote box
    except ImportError:  # noqa: BLE001
        return ""
    import io
    try:
        reader = pypdf.PdfReader(io.BytesIO(body))
        pages = [page.extract_text() or "" for page in reader.pages]
    except Exception:  # noqa: BLE001 - malformed PDF
        return ""
    return re.sub(r"\n{3,}", "\n\n", "\n\n".join(pages)).strip()


def extract_text(content_type: str, body: bytes) -> tuple[str, str]:
    if "pdf" in content_type or body[:4] == b"%PDF":
        return "", pdf_text(body)
    raw = decode(body)
    if "text/plain" in content_type or raw.lstrip().startswith(("<?xml", "<!DOCTYPE rfc")):
        return "", re.sub(r"\n{4,}", "\n\n\n", raw).strip()
    parser = TextExtractor()
    try:
        parser.feed(raw)
    except Exception:  # noqa: BLE001 - malformed markup
        return "", re.sub(r"<[^>]+>", " ", raw)
    return htmllib.unescape(parser.title).strip(), parser.text()


# ---------------------------------------------------------------- discovery

RFC_TITLE_RE = re.compile(
    r"\b(gost|shangmi|sm[234]|tls|ssl|dtls|cipher|crypt|signature|certificate|x\.509|pkix|hash|hmac|aes|sha-?\d|"
    r"rsa|elliptic curve|ecdsa|eddsa|diffie-hellman|post-quantum|ml-kem|ml-dsa|slh-dsa|"
    r"kyber|dilithium|oaep|pkcs|ocsp|openpgp|jose|jwk|cose|hpke|key exchange|dnssec|"
    r"ipsec|s/mime|key deriv|random number|encryption|authenticated)\b", re.IGNORECASE)


def rfc_seeds() -> list[dict]:
    _, _, body = fetch("https://www.rfc-editor.org/rfc-index.txt")
    text = decode(body)
    seeds = []
    for block in re.split(r"\n\s*\n", text):
        lines = [line for line in block.splitlines() if line.strip()]
        if not lines or not re.match(r"\s*\d{4}\s", lines[0]):
            continue
        head = []
        for line in lines:
            if re.match(r"\s*(Status|Format|Obsoletes|Updates|See also|Also|DOI):", line):
                break
            head.append(line)
        title = " ".join(head).strip()
        title = re.sub(r"^\d{4}\s+", "", title)
        if not RFC_TITLE_RE.search(title):
            continue
        number = re.match(r"\s*(\d{4})", lines[0]).group(1)
        seeds.append({"id": f"rfc-{number}", "kind": "rfc", "source": "rfc-editor",
                      "date": "", "title": title.rstrip("."),
                      "url": f"https://www.rfc-editor.org/rfc/rfc{number}.txt"})
    return seeds


NIST_PDF = "https://nvlpubs.nist.gov/nistpubs/"
NIST_FIXED = [
    ("fips-203", "FIPS 203", "Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)", NIST_PDF + "FIPS/NIST.FIPS.203.pdf"),
    ("fips-204", "FIPS 204", "Module-Lattice-Based Digital Signature Standard (ML-DSA)", NIST_PDF + "FIPS/NIST.FIPS.204.pdf"),
    ("fips-205", "FIPS 205", "Stateless Hash-Based Digital Signature Standard (SLH-DSA)", NIST_PDF + "FIPS/NIST.FIPS.205.pdf"),
    ("fips-186-5", "FIPS 186-5", "Digital Signature Standard (DSS)", NIST_PDF + "FIPS/NIST.FIPS.186-5.pdf"),
    ("fips-180-4", "FIPS 180-4", "Secure Hash Standard (SHS)", NIST_PDF + "FIPS/NIST.FIPS.180-4.pdf"),
    ("fips-197", "FIPS 197", "Advanced Encryption Standard (AES)", NIST_PDF + "FIPS/NIST.FIPS.197-upd1.pdf"),
    ("fips-198-1", "FIPS 198-1", "The Keyed-Hash Message Authentication Code (HMAC)", NIST_PDF + "FIPS/NIST.FIPS.198-1.pdf"),
    ("fips-202", "FIPS 202", "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions", NIST_PDF + "FIPS/NIST.FIPS.202.pdf"),
    ("sp-800-131a-r2", "SP 800-131A Rev.2", "Transitioning the Use of Cryptographic Algorithms and Key Lengths", NIST_PDF + "SpecialPublications/NIST.SP.800-131Ar2.pdf"),
    ("sp-800-57-pt1-r5", "SP 800-57 Part 1 Rev.5", "Recommendation for Key Management", NIST_PDF + "SpecialPublications/NIST.SP.800-57pt1r5.pdf"),
    ("sp-800-52-r2", "SP 800-52 Rev.2", "Guidelines for the Selection, Configuration, and Use of TLS Implementations", NIST_PDF + "SpecialPublications/NIST.SP.800-52r2.pdf"),
    ("sp-800-67-r2", "SP 800-67 Rev.2", "Recommendation for the Triple Data Encryption Algorithm (TDEA) Block Cipher", NIST_PDF + "SpecialPublications/NIST.SP.800-67r2.pdf"),
    ("sp-800-38d", "SP 800-38D", "Recommendation for Block Cipher Modes of Operation: GCM and GMAC", NIST_PDF + "Legacy/SP/nistspecialpublication800-38d.pdf"),
    ("sp-800-38g", "SP 800-38G", "Recommendation for Block Cipher Modes of Operation: Format-Preserving Encryption", NIST_PDF + "SpecialPublications/NIST.SP.800-38G.pdf"),
    ("sp-800-90a-r1", "SP 800-90A Rev.1", "Recommendation for Random Number Generation Using Deterministic Random Bit Generators", NIST_PDF + "SpecialPublications/NIST.SP.800-90Ar1.pdf"),
    ("sp-800-90b", "SP 800-90B", "Recommendation for the Entropy Sources Used for Random Bit Generation", NIST_PDF + "SpecialPublications/NIST.SP.800-90B.pdf"),
    ("sp-800-90c", "SP 800-90C", "Recommendation for Random Bit Generator (RBG) Constructions", NIST_PDF + "SpecialPublications/NIST.SP.800-90C.pdf"),
    ("sp-800-108-r1", "SP 800-108 Rev.1", "Recommendation for Key Derivation Using Pseudorandom Functions", NIST_PDF + "SpecialPublications/NIST.SP.800-108r1-upd1.pdf"),
    ("sp-800-133-r2", "SP 800-133 Rev.2", "Recommendation for Cryptographic Key Generation", NIST_PDF + "SpecialPublications/NIST.SP.800-133r2.pdf"),
    ("sp-800-135-r1", "SP 800-135 Rev.1", "Recommendation for Existing Application-Specific Key Derivation Functions", NIST_PDF + "Legacy/SP/nistspecialpublication800-135r1.pdf"),
    ("sp-800-185", "SP 800-185", "SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash", NIST_PDF + "SpecialPublications/NIST.SP.800-185.pdf"),
    ("sp-800-56a-r3", "SP 800-56A Rev.3", "Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography", NIST_PDF + "SpecialPublications/NIST.SP.800-56Ar3.pdf"),
    ("sp-800-56b-r2", "SP 800-56B Rev.2", "Pair-Wise Key-Establishment Using Integer Factorization Cryptography", NIST_PDF + "SpecialPublications/NIST.SP.800-56Br2.pdf"),
    ("sp-800-56c-r2", "SP 800-56C Rev.2", "Key-Derivation Methods in Key-Establishment Schemes", NIST_PDF + "SpecialPublications/NIST.SP.800-56Cr2.pdf"),
    ("ir-8547", "NIST IR 8547", "Transition to Post-Quantum Cryptography Standards", NIST_PDF + "ir/2026/NIST.IR.8547.pdf"),
    ("fips-140-3", "FIPS 140-3", "Security Requirements for Cryptographic Modules", NIST_PDF + "FIPS/NIST.FIPS.140-3.pdf"),
    ("sp-800-227", "SP 800-227", "Recommendations for Key-Encapsulation Mechanisms", NIST_PDF + "SpecialPublications/NIST.SP.800-227.pdf"),
    ("sp-800-208", "SP 800-208", "Recommendation for Stateful Hash-Based Signature Schemes", NIST_PDF + "SpecialPublications/NIST.SP.800-208.pdf"),
    ("sp-800-186", "SP 800-186", "Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters", NIST_PDF + "SpecialPublications/NIST.SP.800-186.pdf"),
    ("sp-800-232", "SP 800-232", "Ascon-Based Lightweight Cryptography Standards for Constrained Devices", NIST_PDF + "SpecialPublications/NIST.SP.800-232.pdf"),
    ("sp-800-38a", "SP 800-38A", "Recommendation for Block Cipher Modes of Operation: Methods and Techniques", NIST_PDF + "Legacy/SP/nistspecialpublication800-38a.pdf"),
    ("sp-800-38b", "SP 800-38B", "Recommendation for Block Cipher Modes of Operation: the CMAC Mode for Authentication", NIST_PDF + "SpecialPublications/NIST.SP.800-38B.pdf"),
    ("sp-800-38c", "SP 800-38C", "Recommendation for Block Cipher Modes of Operation: the CCM Mode for Authentication and Confidentiality", NIST_PDF + "Legacy/SP/nistspecialpublication800-38c.pdf"),
    ("sp-800-38e", "SP 800-38E", "Recommendation for Block Cipher Modes of Operation: the XTS-AES Mode for Confidentiality on Storage Devices", NIST_PDF + "Legacy/SP/nistspecialpublication800-38e.pdf"),
    ("sp-800-38f", "SP 800-38F", "Recommendation for Block Cipher Modes of Operation: Methods for Key Wrapping", NIST_PDF + "SpecialPublications/NIST.SP.800-38F.pdf"),
    ("sp-800-57-pt2-r1", "SP 800-57 Part 2 Rev.1", "Recommendation for Key Management: Best Practices for Key Management Organizations", NIST_PDF + "SpecialPublications/NIST.SP.800-57pt2r1.pdf"),
    ("sp-800-57-pt3-r1", "SP 800-57 Part 3 Rev.1", "Recommendation for Key Management: Application-Specific Key Management Guidance", NIST_PDF + "SpecialPublications/NIST.SP.800-57pt3r1.pdf"),
]


def nist_seeds() -> list[dict]:
    return [{"id": "nist-" + ident, "kind": "standard", "source": "nist", "date": "",
             "title": f"{label}: {title}", "url": url}
            for ident, label, title, url in NIST_FIXED]


ENISA_WORDS = re.compile(
    r"(crypt|post-quantum|quantum|key|certificat|signature|encrypt|hash|pqc)", re.IGNORECASE)


def enisa_seeds() -> list[dict]:
    seeds = []
    seen = set()
    for offset in range(0, 220, 20):
        try:
            _, _, body = fetch(f"https://www.enisa.europa.eu/publications?b_start:int={offset}")
        except Exception:  # noqa: BLE001
            break
        page = decode(body)
        for link in sorted(set(re.findall(r'href="(/publications/[^"#?]+)"', page))):
            link = link.strip()
            slug = link.rsplit("/", 1)[-1]
            if link in seen or not ENISA_WORDS.search(slug):
                continue
            seen.add(link)
            seeds.append({"id": "enisa-" + re.sub(r"[^a-z0-9]+", "-", slug.lower()).strip("-"),
                          "kind": "guidance", "source": "enisa", "date": "", "title": "",
                          "url": "https://www.enisa.europa.eu" + link})
    return seeds


FIXED_GUIDANCE = [
    ("cisa-pqc", "CISA: Post-Quantum Cryptography",
     "https://www.cisa.gov/quantum"),
    ("nist-pqc-project", "NIST Post-Quantum Cryptography project",
     "https://csrc.nist.gov/projects/post-quantum-cryptography"),
    ("nist-pqc-standards", "NIST: Post-Quantum Cryptography Standards",
     "https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization"),
    ("nist-crypto-agility", "NIST: Crypto agility and migration",
     "https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines"),
]


def guidance_seeds() -> list[dict]:
    return [{"id": ident, "kind": "guidance",
             "source": "cisa" if ident.startswith("cisa") else ("bsi" if ident.startswith("bsi") else "nist"),
             "date": "", "title": title, "url": url}
            for ident, title, url in FIXED_GUIDANCE]


#: Regulators, root-store operators, IETF and vendors.  The trim RFC list and
#: the NIST standards say what is allowed; these documents say who requires the
#: migration, by when, and which certificate or algorithm is refused in practice.
POLICY_FIXED = [
    ("bsi-tr-02102-1", "bsi", "standard",
     "BSI TR-02102-1: Cryptographic Mechanisms - Recommendations and Key Lengths",
     "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile"),
    ("bsi-tr-02102-2", "bsi", "standard",
     "BSI TR-02102-2: Cryptographic Mechanisms - Use of Transport Layer Security (TLS)",
     "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile"),
    ("bsi-tr-02102-3", "bsi", "standard",
     "BSI TR-02102-3: Cryptographic Mechanisms - Use of Internet Protocol Security (IPsec)",
     "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-3.pdf?__blob=publicationFile"),
    ("bsi-tr-02102-4", "bsi", "standard",
     "BSI TR-02102-4: Cryptographic Mechanisms - Use of Secure Shell (SSH)",
     "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-4.pdf?__blob=publicationFile"),
    ("enisa-pqc-current-state", "enisa", "guidance",
     "ENISA: Post-Quantum Cryptography - Current state and quantum mitigation",
     "https://www.enisa.europa.eu/sites/default/files/publications/ENISA%20Report%20-%20Post-Quantum%20Cryptography%20Current%20state%20and%20quantum%20mitigation-V2.pdf"),
    ("enisa-pqc-integration", "enisa", "guidance",
     "ENISA: Post-Quantum Cryptography - Integration study",
     "https://www.enisa.europa.eu/sites/default/files/publications/Post%20Quantum%20Cryptography-%20Integration%20Publication.pdf"),
    ("ncsc-pqc-timelines", "ncsc", "guidance",
     "NCSC: Timelines for migration to post-quantum cryptography",
     "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines"),
    ("cabforum-tls-br", "cabforum", "policy",
     "CA/Browser Forum: TLS Baseline Requirements",
     "https://cabforum.org/working-groups/server/baseline-requirements/requirements/"),
    ("mozilla-root-store-policy", "mozilla", "policy",
     "Mozilla Root Store Policy",
     "https://www.mozilla.org/en-US/about/governance/policies/security-group/certs/policy/"),
    ("apple-root-program", "apple", "policy",
     "Apple Root Certificate Program",
     "https://raw.githubusercontent.com/apple/apple-root-program/main/policy.md"),
    ("ietf-pq-composite-sigs", "ietf", "draft",
     "draft-ietf-lamps-pq-composite-sigs: Composite ML-DSA for use in X.509",
     "https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-sigs-19.txt"),
    ("ietf-pq-composite-kem", "ietf", "draft",
     "draft-ietf-lamps-pq-composite-kem: Composite ML-KEM for use in X.509",
     "https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-24.txt"),
    ("ietf-tls-mlkem", "ietf", "draft",
     "draft-ietf-tls-mlkem: ML-KEM for TLS 1.3",
     "https://www.ietf.org/archive/id/draft-ietf-tls-mlkem-11.txt"),
    ("ietf-cnsa2-tls", "ietf", "draft",
     "draft-becker-cnsa2-tls-profile: CNSA 2.0 profile for TLS 1.3",
     "https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-07.txt"),
    ("ietf-cnsa2-ssh", "ietf", "draft",
     "draft-becker-cnsa2-ssh-profile: CNSA 2.0 profile for SSH",
     "https://www.ietf.org/archive/id/draft-becker-cnsa2-ssh-profile-08.txt"),
    ("ietf-cnsa2-smime", "ietf", "draft",
     "draft-becker-cnsa2-smime-profile: CNSA 2.0 profile for S/MIME",
     "https://www.ietf.org/archive/id/draft-becker-cnsa2-smime-profile-06.txt"),
    ("ietf-cnsa2-ipsec", "ietf", "draft",
     "draft-guthrie-cnsa2-ipsec-profile: CNSA 2.0 profile for IPsec",
     "https://www.ietf.org/archive/id/draft-guthrie-cnsa2-ipsec-profile-06.txt"),
    ("ietf-cnsa2-cmc", "ietf", "draft",
     "draft-jenkins-cnsa2-cmc-profile: CNSA 2.0 profile for CMC",
     "https://www.ietf.org/archive/id/draft-jenkins-cnsa2-cmc-profile-04.txt"),
    ("ietf-cnsa2-pkix", "ietf", "draft",
     "draft-jenkins-cnsa2-pkix-profile: CNSA 2.0 certificate and CRL profile",
     "https://www.ietf.org/archive/id/draft-jenkins-cnsa2-pkix-profile-08.txt"),
    ("iana-tls-parameters", "iana", "registry",
     "IANA: Transport Layer Security (TLS) Parameters",
     "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml"),
    ("iana-jose", "iana", "registry",
     "IANA: JSON Object Signing and Encryption (JOSE)",
     "https://www.iana.org/assignments/jose/jose.xhtml"),
    ("openssl-changes", "openssl", "vendor",
     "OpenSSL CHANGES",
     "https://raw.githubusercontent.com/openssl/openssl/master/CHANGES.md"),
    ("openssl-security-policy", "openssl", "vendor",
     "OpenSSL Security Policy",
     "https://www.openssl.org/policies/general/security-policy.html"),
    ("openssl-vulnerabilities", "openssl", "vendor",
     "OpenSSL Vulnerabilities",
     "https://www.openssl.org/news/vulnerabilities.html"),
    ("awslc-fips", "aws-lc", "vendor",
     "AWS-LC: FIPS module",
     "https://raw.githubusercontent.com/aws/aws-lc/main/crypto/fipsmodule/FIPS.md"),
    ("nist-fips-140-3-ig", "nist", "standard",
     "FIPS 140-3 Implementation Guidance",
     "https://csrc.nist.gov/CSRC/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf"),
]


def policy_seeds() -> list[dict]:
    return [{"id": ident, "kind": kind, "source": source, "date": "",
             "title": title, "url": url}
            for ident, source, kind, title, url in POLICY_FIXED]


# ---------------------------------------------------------------- classification

TOPICS = {
    "md5": r"\bmd5\b",
    "sha1": r"\bsha-?1\b",
    "sha2": r"\bsha-?2(?:56|24|84|12)?\b",
    "sha3": r"\bsha-?3\b|\bkeccak\b",
    "des": r"\b3des\b|triple[ -]des|\bdes\b(?=[^.]{0,40}(?:cipher|encrypt|block))",
    "rc4": r"(?<![\w-])rc4\b|\barc4\b",
    "aes": r"\baes\b",
    "camellia": r"\bcamellia\b",
    "rsa": r"\brsa\b",
    "ecc": r"\becc\b|elliptic curve|\becdsa\b|\bed25519\b",
    "ecdsa": r"\becdsa\b",
    "eddsa": r"\beddsa\b|\bed25519\b|\bed448\b",
    "x25519": r"\bx25519\b|\bx448\b",
    "ecdh": r"\becdh\b",
    "dh": r"diffie[- ]hellman",
    "dsa": r"(?<![\w-])dsa\b(?!-)",
    "pqc": r"post-quantum|\bml-kem\b|\bml-dsa\b|\bslh-dsa\b|\bkyber\b|\bdilithium\b|\bspincs\+?\b",
    "pqc-kem": r"\bml-kem\b|\bkyber\b|\bhqc\b|\bfrodo\b|\bntru\b|classic mceliece|\bsike\b|\bbike\b",
    "pqc-sign": r"\bml-dsa\b|\bdilithium\b|\bslh-dsa\b|\bspincs\+?\b|\bfalcon\b|\blms\b|\bxmss\b",
    "fips-pqc": r"fips\s*20[345]\b",
    "lattice": r"lattice[- ]based|\blwe\b|\blwr\b",
    "tls1": r"\btls\s*1\.[01]\b|\bsslv?[23]\b",
    "tls13": r"\btls\s*1\.3\b",
    "ssh": r"\bssh\b|\bopenssh\b",
    "kerberos": r"kerberos",
    "ipsec": r"\bipsec\b|\bikev[12]\b",
    "certificate": r"x\.509|certificate (?:validation|chain|revocation|authority)",
    "pki": r"\bpki\b|public key infrastructure",
    "ocsp": r"\bocsp\b|\bcrl\b",
    "keymgmt": r"key (?:management|derivation|establishment|exchange|generation)",
    "hkdf": r"\bhkdf\b",
    "password-hash": r"\bpbkdf2\b|\bbcrypt\b|\bscrypt\b|\bargon2\b",
    "prng": r"random (?:number|bit) generat|\bdrbg\b|\bcsp?rng\b",
    "signature": r"digital signature|signature scheme",
    "code-signing": r"code[- ]signing",
    "aead": r"\baead\b|\bgcm\b|\bccm\b|\bchacha20\b|\bpoly1305\b",
    "hmac": r"\bhmac\b|\bcmac\b|\bgmac\b",
    "gost": r"\bgost\b|\bgost\s*r\b",
    "sm": r"\bsm[2349]\b",
    "cnsa": r"\bcnsa\b",
    "fips140": r"fips\s*140",
    "crypto-agility": r"crypto(?:graphic)?[- ]agilit|\bagilit(?:y|ies)\b",
    "side-channel": r"side[- ]channel|timing attack|constant[- ]time",
    "quantum-threat": r"quantum comput|\bcrqc\b|harvest now|store now",
    "hybrid": r"hybrid (?:key|scheme|mode|approach|exchange)",
    "hsm": r"\bhsm\b|hardware security module",
    "pairing": r"\bbn254\b|\bbls12|\bbls\b|\bbn256\b",
    "zk": r"zero[- ]knowledge|\bzk-?snarks?\b|\bzk-?starks?\b",
}
TOPIC_RES = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in TOPICS.items()}


def topics_of(text: str) -> list[str]:
    return sorted(name for name, rx in TOPIC_RES.items() if rx.search(text))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="/data/home/corpus")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--pages-out", default="",
                        help="also write pages.json.gz for pqreadiness --import-pages")
    args = parser.parse_args()

    import os
    os.makedirs(args.out, exist_ok=True)

    seeds: list[dict] = []
    for builder in (rfc_seeds, nist_seeds, enisa_seeds, guidance_seeds, policy_seeds):
        try:
            found = builder()
        except Exception as exc:  # noqa: BLE001
            print(f"discovery {builder.__name__} failed: {exc}", file=sys.stderr)
            found = []
        print(f"{builder.__name__}: {len(found)} seeds", file=sys.stderr)
        seeds.extend(found)
    unique: dict[str, dict] = {}
    for seed in seeds:
        unique.setdefault(seed["url"], seed)
    seeds = list(unique.values())
    if args.limit:
        seeds = seeds[:args.limit]
    print(f"fetching {len(seeds)} documents", file=sys.stderr)

    def work(seed: dict) -> dict | None:
        try:
            status, content_type, body = fetch(seed["url"])
        except Exception as exc:  # noqa: BLE001
            return {"id": seed["id"], "url": seed["url"], "status": f"error: {exc}"}
        if status != 200:
            return {"id": seed["id"], "url": seed["url"], "status": f"http {status}"}
        title, text = extract_text(content_type, body)
        if len(text) < MIN_TEXT:
            return {"id": seed["id"], "url": seed["url"], "status": f"short {len(text)}"}
        doc = dict(seed)
        doc["title"] = (doc.get("title") or title or seed["id"]).strip()
        doc["text"] = text[:MAX_TEXT]
        doc["topics"] = topics_of(doc["title"] + "\n" + doc["text"])
        doc["chars"] = len(doc["text"])
        doc["sha256"] = hashlib.sha256(doc["text"].encode("utf-8")).hexdigest()
        doc["status"] = "ok"
        return doc

    docs: list[dict] = []
    failed: list[dict] = []
    started = time.time()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for number, result in enumerate(pool.map(work, seeds), 1):
            if result and result.get("status") == "ok":
                docs.append(result)
            else:
                failed.append(result or {})
            if number % 50 == 0:
                print(f"{number}/{len(seeds)} ok={len(docs)} failed={len(failed)}", file=sys.stderr)

    docs.sort(key=lambda item: (item["kind"], item["id"]))
    with gzip.open(f"{args.out}/corpus.jsonl.gz", "wt", encoding="utf-8") as handle:
        for doc in docs:
            handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
    with open(f"{args.out}/index.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "kind", "source", "title", "url", "chars", "topics"])
        for doc in docs:
            writer.writerow([doc["id"], doc["kind"], doc["source"], doc["title"], doc["url"],
                             doc["chars"], ",".join(doc["topics"])])
    if args.pages_out:
        with gzip.open(args.pages_out, "wt", encoding="utf-8") as handle:
            json.dump([{"url": doc["url"], "title": doc["title"], "text": doc["text"]}
                       for doc in docs], handle, ensure_ascii=False)
    stats = {
        "documents": len(docs),
        "failed": len(failed),
        "chars": sum(doc["chars"] for doc in docs),
        "by_kind": {},
        "by_source": {},
        "topics": {},
        "seconds": round(time.time() - started, 1),
        "failures": failed[:200],
    }
    for doc in docs:
        stats["by_kind"][doc["kind"]] = stats["by_kind"].get(doc["kind"], 0) + 1
        stats["by_source"][doc["source"]] = stats["by_source"].get(doc["source"], 0) + 1
        for topic in doc["topics"]:
            stats["topics"][topic] = stats["topics"].get(topic, 0) + 1
    with open(f"{args.out}/stats.json", "w", encoding="utf-8") as handle:
        json.dump(stats, handle, indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in stats.items() if k != "failures"}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
