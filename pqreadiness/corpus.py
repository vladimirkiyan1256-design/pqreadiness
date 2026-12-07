"""Цитаты из первоисточников для объяснений находок.

Корпус (`data/crypto-corpus/corpus-v2.jsonl.gz`) — это полные тексты RFC,
FIPS и рекомендаций NIST/CISA, разобранные по разделам. Здесь только чтение:
`citations_for()` находит раздел, который говорит про конкретный алгоритм, и
возвращает дословную фразу, заголовок раздела и ссылку — то, что попадает в
`explanations.md` рядом с самой находкой.

Поиск идёт не по корпусу целиком, а по индексу `citations-v2.json.gz`
(`scripts/build_corpus_citations.py`): в нём лежат только фразы про
алгоритмы, поэтому загрузка занимает доли секунды. Если индекса нет (пакет
установлен без `data/`), модуль молча выключается и цитат просто не будет.
"""

from __future__ import annotations

import gzip
import json
import math
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INDEX = ROOT / "data" / "crypto-corpus" / "citations-v2.json.gz"

TOKEN = re.compile(r"[a-zа-я0-9][a-zа-я0-9.+\-_]{1,}", re.IGNORECASE)
NORMATIVE = re.compile(
    r"\b(must not|shall not|no longer|not approved|deprecat|disallow|"
    r"transition|mitigat|replaced? by)\b",
    re.IGNORECASE,
)
# Строки структур и ASN.1 из спецификаций: формально текст, для цитаты — мусор.
_NOISE = re.compile(r"(\bstruct\b|\benum\b|[{}]|;\s*\w+;|<[a-z_]+>)")
# Заголовок раздела, вклеенный в текст при извлечении: «[4] Cryptographic negotiation:: …».
_HEADING_RESIDUE = re.compile(r"\[\d+\]\s+\w[\w \-]{0,40}::")
# Оговорки в скобках: упомянутый там алгоритм — не тема фразы. Счётчик глубины,
# а не регулярка: у предложения, обрезанного по лимиту, скобка остаётся открытой.
def _outside_parens(text: str) -> str:
    out: list[str] = []
    depth = 0
    for char in text:
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        else:
            out.append(char if not depth else " ")
    return "".join(out)
# Фраза годится в цитату, только если говорит о статусе алгоритма.
RISK = re.compile(
    r"\b(must not|shall not|no longer|not approved|deprecat|disallow|transition|mitigat|"
    r"replaced? by|insecure|weak|broken|attack|attacks|collision|infeasible|insufficient|"
    r"vulnerab|obsolete|inappropriate|break(s|ing|able)?)\b",
    re.IGNORECASE,
)
# Фраза о самой слабости алгоритма, а не об ограничении на его применение:
# «MAY be used with X» и «MUST NOT be used with Y» — про совместимость.
WEAKNESS = re.compile(
    r"(\bno longer\b|\bdeprecat|\binsecure\b|\bbroken\b|\binfeasible\b|"
    r"\binsufficient\b|\bvulnerab|\bobsolete\b|\binappropriate\b|"
    r"\bcan be broken\b|\bbreak (many|the|it)\b|\bbreak\w* (of )?the public key\b)",
    re.IGNORECASE,
)
# Похвала алгоритму («advantages…», «resilient to attacks») — не довод о риске.
ADVANTAGE = re.compile(r"\b(advantages?|benefits?|resilient|resistant)\b", re.IGNORECASE)
QUANTUM = re.compile(r"\b(quantum|CRQC|CRQCs|post-quantum)\b", re.IGNORECASE)
RESTRICTION = re.compile(
    r"\b(must not|shall not)\b[^.]{0,60}\b(used|sent|created|accepted|sent)\b",
    re.IGNORECASE,
)
# Синонимы семейства: корпус называет Ed25519 через EdDSA, поэтому поиск
# по одному имени пропускает фразы о квантовой угрозе.
ALIASES: dict[str, tuple[str, ...]] = {
    "ed25519": ("eddsa",),
    "ed448": ("eddsa",),
}

# (шаблон алгоритма, дополнительные слова запроса, канонические документы).
# Канонические документы — те, что говорят про алгоритм по существу;
# без этого поиск по «RSA» выдаёт RFC про всё подряд.
RULES: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("md5", ("collision", "broken"), ("rfc-6151", "nist-sp-800-131a-r2")),
    ("sha-?1\\b", ("collision",), ("rfc-6194", "nist-ir-8547")),
    ("sha-?2|sha-?(224|256|384|512)", (), ("nist-fips-180-4",)),
    ("sha-?3|keccak", (), ("nist-fips-202",)),
    ("\\b3-?des|triple-?des|tdea", ("two-key", "three-key"), ("nist-sp-800-67-r2", "nist-ir-8547")),
    ("\\bdes\\b", ("block cipher", "56-bit"), ("nist-sp-800-67-r2", "rfc-4772")),
    ("\\brc4\\b|arc4", ("stream cipher",), ("rfc-7465",)),
    ("\\brc2\\b", ("block cipher",), ("rfc-2268",)),
    ("\\baes\\b", (), ("nist-fips-197",)),
    ("\\becb\\b", ("electronic codebook", "block cipher mode"), ("nist-sp-800-131a-r2",)),
    ("\\bcbc\\b|\\bgcm\\b|\\bccm\\b|mode of operation", ("mode of operation",), ("nist-sp-800-38d",)),
    ("tls|ssl", ("deprecated", "version"), ("rfc-8996", "nist-sp-800-52-r2")),
    ("\\brsa\\b", ("modulus", "factori", "key size"), ("nist-sp-800-131a-r2", "nist-sp-800-56b-r2", "nist-ir-8547")),
    ("\\bdsa\\b", ("digital signature",), ("nist-fips-186-5",)),
    ("ecdsa|\\becc\\b|ecdh|elliptic|\\bp-?(256|384|521)\\b", ("elliptic curve",), ("nist-fips-186-5", "nist-sp-800-56a-r3")),
    ("diffie|\\bdh\\b|\\bdhe\\b", ("key establishment",), ("nist-sp-800-56a-r3",)),
    ("\\bhmac\\b", ("keyed-hash",), ("nist-fips-198-1", "rfc-2104")),
    ("pbkdf|kdf|key deriv", ("key derivation",), ("nist-sp-800-108-r1",)),
    ("\\bdrbg\\b|\\bcsp?rng\\b|random", ("random bit",), ("nist-sp-800-90a-r1",)),
    ("ml-?kem|kyber", ("encapsulation",), ("nist-fips-203",)),
    ("ml-?dsa|dilithium", ("digital signature",), ("nist-fips-204",)),
    ("slh-?dsa|sphincs", ("hash-based",), ("nist-fips-205",)),
)

QUERY_STOPWORDS = frozenset(
    {"the", "and", "for", "with", "weak", "use", "used", "using", "key", "size", "bit", "bits"}
)


@dataclass(frozen=True)
class Citation:
    doc_id: str
    title: str
    section: str
    url: str
    quote: str
    score: float = 0.0

    def label(self) -> str:
        head = doc_label(self.doc_id)
        if self.section:
            return f"{head}, § {self.section}"
        return head


@dataclass(frozen=True)
class _Section:
    doc_id: str
    heading: str
    sentences: tuple[str, ...]

    def text(self) -> str:
        return " ".join(self.sentences)


def normalize(term: str) -> str:
    return term.lower().replace("-", "")


def tokens(text: str) -> list[str]:
    return [normalize(match) for match in TOKEN.findall(text)]


@lru_cache(maxsize=4096)
def _word_re(term: str) -> re.Pattern[str]:
    return re.compile(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])")


def _norm_text(text: str) -> str:
    return text.lower().replace("-", "")


def doc_label(doc_id: str) -> str:
    """«RFC 6151», «FIPS 203», «SP 800-56B Rev.2» — по идентификатору, а не по
    заголовку: у части документов заголовок в корпусе разобран неверно."""
    if doc_id.startswith("rfc-"):
        return "RFC " + doc_id[4:]
    if doc_id.startswith("nist-fips-"):
        return "FIPS " + doc_id[10:]
    if doc_id.startswith("nist-sp-"):
        return "SP " + doc_id[8:].replace("-r", " Rev.")
    if doc_id.startswith("nist-ir-"):
        return "NIST IR " + doc_id[8:]
    if doc_id.startswith("nist-pqc-"):
        return "NIST PQC " + doc_id[9:].capitalize()
    if doc_id.startswith("nist-"):
        return "NIST " + doc_id[5:].replace("-", " ").capitalize()
    if doc_id.startswith("cisa-"):
        return "CISA " + doc_id[5:].upper()
    return doc_id.upper()


def _resolve(path: Path | None) -> Path | None:
    if path is not None:
        return path if path.exists() else None
    if DEFAULT_INDEX.exists():
        return DEFAULT_INDEX
    return None


class _Index:
    def __init__(self, payload: dict) -> None:
        self.docs: dict[str, dict] = payload.get("docs", {})
        self.sections: list[_Section] = [
            _Section(doc_id=row[0], heading=row[1], sentences=tuple(row[3]))
            for row in payload.get("index", [])
        ]
        self.postings: dict[str, set[int]] = {}
        for number, section in enumerate(self.sections):
            for term in set(tokens(section.heading + " " + section.text())):
                self.postings.setdefault(term, set()).add(number)
        total = max(len(self.sections), 1)
        self.idf = {
            term: math.log(1 + total / len(numbered)) for term, numbered in self.postings.items()
        }

    def search(
        self, terms: list[str], required: list[str], numbers: list[str],
        exact: list[str], canon: tuple[str, ...], limit: int,
    ) -> list[Citation]:
        wanted = [normalize(term) for term in terms if normalize(term) not in QUERY_STOPWORDS]
        candidates: set[int] = set()
        for term in wanted:
            candidates |= self.postings.get(term, set())
        if not candidates:
            for doc in canon:
                candidates |= {i for i, s in enumerate(self.sections) if s.doc_id == doc}
        scored: list[tuple[float, int, str]] = []
        for number in candidates:
            section = self.sections[number]
            score, quote = self._score(section, wanted, required, numbers, exact, canon)
            if score > 0:
                scored.append((score, number, quote))
        scored.sort(reverse=True)
        # У публичных алгоритмов главный довод — квантовая угроза. Если он
        # есть в корпусе, он и цитируется, даже когда раздел с ним набрал
        # меньше баллов из-за повторов имени алгоритма в другом разделе.
        quantum = [
            item
            for item in scored
            if WEAKNESS.search(item[2])
            and QUANTUM.search(item[2])
            and (
                not numbers
                or any(_word_re(str(number)).search(_norm_text(item[2])) for number in numbers)
            )
        ]
        if quantum:
            scored = quantum
        result: list[Citation] = []
        seen_docs: set[str] = set()
        for score, number, quote in scored:
            section = self.sections[number]
            if section.doc_id in seen_docs:
                continue
            doc = self.docs.get(section.doc_id, {})
            result.append(
                Citation(
                    doc_id=section.doc_id,
                    title=doc.get("title") or section.doc_id,
                    section=section.heading,
                    url=doc.get("url") or "",
                    quote=quote,
                    score=round(score, 3),
                )
            )
            seen_docs.add(section.doc_id)
            if len(result) >= limit:
                break
        return result

    def _score(
        self,
        section: _Section,
        terms: list[str],
        required: list[str],
        numbers: list[str],
        exact: list[str],
        canon: tuple[str, ...],
    ) -> tuple[float, str]:
        text = _norm_text(section.text())
        heading = _norm_text(section.heading)
        score = 0.0
        matched: list[str] = []
        for term in terms:
            count = len(_word_re(term).findall(text))
            if not count:
                continue
            matched.append(term)
            score += self.idf.get(term, 1.0) * (1 + math.log(count))
            if _word_re(term).search(heading):
                score += 1.5        # Раздел обязан говорить про сам алгоритм, а не только про «encapsulation».
        if not any(term in matched for term in required):
            return 0.0, ""
        if section.doc_id in canon:
            score += sum(self.idf.get(term, 1.0) for term in terms) * 0.8
        best_quote, best = "", -1.0
        for sentence in section.sentences:
            # Хвост с вклеенным заголовком — «… TLS 1.3. [4] Negotiation:: …» — отрезаем.
            residue = _HEADING_RESIDUE.search(sentence)
            if residue:
                sentence = sentence[: residue.start()].rstrip(" ;:")
                if len(sentence) < 40:
                    continue
            lowered = _norm_text(sentence)
            if _NOISE.search(sentence):
                continue
            # Цитата обязана называть сам алгоритм: иначе рядом с находкой
            # «3DES» окажется фраза про AES из того же раздела.
            if not any(_word_re(term).search(lowered) for term in required):
                continue
            value = float(sum(len(_word_re(term).findall(lowered)) for term in matched))
            if not value:
                continue
            # Цитата обязана говорить о статусе алгоритма, а не о его определении:
            # «RSA: видит модуль n» рядом с находкой бесполезно.
            if not RISK.search(sentence):
                continue
            # Фраза о слабости алгоритма полезнее запрета на совместное
            # использование: «MUST NOT be used with ECDSA» ничего не говорит
            # о стойкости самого Ed25519.
            if ADVANTAGE.search(sentence) and not WEAKNESS.search(sentence):
                continue
            if WEAKNESS.search(sentence):
                value += 3.0
            if QUANTUM.search(sentence):
                value += 2.0
            elif RESTRICTION.search(sentence):
                value -= 1.0
            if NORMATIVE.search(sentence):
                value += 1.0
            # Фраза про сам алгоритм, а не про его более слабого соседа.
            inside_parentheses = " ".join(re.findall(r"\(([^)]{1,30})\)", lowered))
            exact_hit = any(_word_re(term).search(_outside_parens(lowered)) for term in exact) or any(
                _word_re(term).search(inside_parentheses) for term in exact
            )
            if any(_word_re(term).search(lowered) for term in exact):
                value += 1.5
                # Алгоритм назван только в оговорке в скобках — фраза не о нём.
                if not exact_hit and not any(_word_re(term).search(heading) for term in exact):
                    continue
            # «RSA-1024» должен цитировать фразу про 1024, а не про модуль вообще.
            if any(_word_re(number).search(lowered) for number in numbers):
                value += 1.5
            # Короткая фраза читается рядом с находкой; длинная — только если точнее.
            if len(sentence) > 250:
                value -= 0.5
            if value > best:
                best_quote, best = sentence, value
        if not best_quote:
            return 0.0, ""
        return score + best, best_quote


@lru_cache(maxsize=2)
def _load(path: str) -> _Index | None:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    return _Index(payload)


def index(path: Path | None = None) -> _Index | None:
    resolved = _resolve(path)
    if resolved is None:
        return None
    try:
        return _load(str(resolved))
    except (OSError, ValueError, KeyError):
        return None


def available(path: Path | None = None) -> bool:
    return index(path) is not None


def _terms_for(algorithm: str) -> tuple[list[str], list[str], tuple[str, ...]]:
    algorithm = (algorithm or "").strip()
    full = tokens(algorithm)
    if not full:
        return [], [], [], [], ()
    parts: list[str] = []
    for token in full:
        parts.extend(part for part in re.findall(r"[a-zа-я]+|\d+", token) if len(part) >= 2)
    # Обязательны только «буквенные» части: по «768» без «kyber» цитировать нечего.
    # Короткая часть («sha» из «sha-256», «des» из «3des») называет семейство, а не
    # алгоритм: с ней цитата про SHA-1 годится для находки SHA-256.
    identifying = [part for part in parts if len(part) >= 4]
    aliases: list[str] = []
    for term in full:
        aliases.extend(ALIASES.get(term, ()))
    required = [
        term for term in full + identifying + aliases if re.search(r"[a-zа-я]", term)
    ]
    canon: list[str] = []
    extra: list[str] = []
    for pattern, words, docs in RULES:
        if re.search(pattern, algorithm, re.IGNORECASE):
            extra.extend(words)
            canon.extend(docs)
    if not canon:
        canon.extend(("nist-ir-8547", "cisa-pqc"))
    terms = list(dict.fromkeys(full + parts + extra + aliases))
    # Размер — это отделённое число (RSA-1024, SHA-256), а не цифры внутри
    # имени семейства: «Ed25519» не требует упоминания 25519 в цитате.
    numbers = [
        token for token in re.findall(r"(?:^|[-_ ])(\d+(?:\.\d+)*)\b", algorithm)
    ]
    numbers.extend(term for term in full if term.isdigit())
    return (
        terms,
        list(dict.fromkeys(required)),
        numbers,
        list(dict.fromkeys(full)),
        tuple(dict.fromkeys(canon)),
    )


def citations_for_algorithm(algorithm: str, limit: int = 2, *, path: Path | None = None) -> tuple[Citation, ...]:
    """Дословные фразы первоисточников про алгоритм."""
    loaded = index(path)
    if loaded is None:
        return ()
    terms, required, numbers, exact, canon = _terms_for(algorithm)
    if not terms:
        return ()
    try:
        return tuple(loaded.search(terms, required, numbers, exact, canon, limit))
    except Exception:  # noqa: BLE001 - цитаты не должны ломать отчёт
        return ()


def citations_for(finding, limit: int = 2, *, path: Path | None = None) -> tuple[Citation, ...]:
    algorithm = getattr(finding, "algorithm", "") or ""
    return citations_for_algorithm(algorithm, limit, path=path)


@lru_cache(maxsize=512)
def citation_for(algorithm: str) -> Citation | None:
    """Одна фраза первоисточника на алгоритм для отчёта; без корпуса — None."""
    found = citations_for_algorithm(algorithm, limit=1)
    return found[0] if found else None


def format_citation(citation: Citation) -> str:
    head = citation.label()
    if citation.url:
        return f"{head} — {citation.url}"
    return head
