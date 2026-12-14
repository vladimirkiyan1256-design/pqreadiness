#!/usr/bin/env python3
"""Build the structured (machine-readable) crypto corpus.

Takes the document list of data/crypto-corpus/index.csv and re-extracts every
document with structure preserved:

  RFCs            RFCXML (.xml) when the RFC has one, else the HTML rendering
                  (.html), else the .txt; sections, lists, artwork and tables
                  are kept as blocks.
  NIST/CISA PDFs  Docling (layout model + TableFormer + formula enrichment),
                  which yields headings, tables as rows and formulas as LaTeX.

    python3 build_crypto_corpus_v2.py --out data/crypto-corpus [--only rfc|pdf]

Writes corpus-v2.jsonl.gz. Every document keeps a flat "text" field as well, so
search and the old page-cache path keep working.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

UA = "pqreadiness-corpus/2.0 (+https://github.com/; crypto readiness scanner)"
TIMEOUT = 60
RETRIES = 2
MAX_TEXT = 1_500_000
WORKERS = 4

# Куда складывать скачанные исходники: повторный пересбор не должен ходить в сеть.
SOURCE_CACHE: Path | None = None

sys.path.insert(0, str(Path(__file__).resolve().parent))
TOPICS_AVAILABLE = True
try:  # the same topic lexicon as the v1 collector
    from collect_crypto_corpus import topics_of
except Exception:  # noqa: BLE001 - keep v2 usable on its own
    TOPICS_AVAILABLE = False

    def topics_of(text: str) -> list[str]:
        return []


def assign_topics(doc: dict, previous: dict | None = None) -> None:
    """Темы документа по той же лексике, что у v1.

    Если общий сборщик рядом не лежит (так было на удалённой машине при
    пересборке), `topics_of` — заглушка на пустой список.  Тогда не затираем
    темы прошлой сборки: пустой список не значит «тем нет».
    """
    if not TOPICS_AVAILABLE:
        if previous is not None and previous.get("topics"):
            doc["topics"] = list(previous["topics"])
            return
        doc.setdefault("topics", [])
        return
    doc["topics"] = topics_of(doc.get("title", "") + "\n" + doc.get("text", ""))

# ------------------------------------------------------------------ fetching


def fetch(url: str) -> tuple[str, bytes]:
    last: Exception | None = None
    for attempt in range(RETRIES + 1):
        try:
            request = urllib.request.Request(url, headers={
                "User-Agent": UA, "Accept-Encoding": "identity", "Accept": "*/*"})
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                return response.headers.get("Content-Type", ""), response.read()
        except urllib.error.HTTPError as exc:
            last = exc
            if exc.code in (403, 404, 410):
                break
        except Exception as exc:  # noqa: BLE001 - network flakiness
            last = exc
        time.sleep(1.5 * (attempt + 1))
    raise last if last else RuntimeError("fetch failed")


def cache_name(url: str) -> str:
    """Имя исходника в `--source-cache`: последние 180 символов ссылки."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", url)[-180:]


def cached_fetch(url: str) -> tuple[str, bytes]:
    """Скачать один раз: исходник остаётся на диске, повторный пересбор его берёт оттуда."""
    if SOURCE_CACHE is None:
        return fetch(url)
    path = SOURCE_CACHE / cache_name(url)
    if path.exists():
        return "", path.read_bytes()
    _, body = fetch(url)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    return "", body


# ------------------------------------------------------------ RFC XML -> JSON


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _inline_text(element: ET.Element) -> str:
    parts: list[str] = []

    def walk(node: ET.Element) -> None:
        name = _local(node.tag)
        if name in {"xref", "eref"}:
            # RFCXML often keeps the rendered text in derivedContent, with no child text
            text = "".join(node.itertext()).strip() or (node.get("derivedContent") or "").strip()
            parts.append(text or f"[{node.get('target', '')}]")
            return
        if name in {"contact", "author", "person"} and not "".join(node.itertext()).strip():
            # <contact fullname="..."/> carries the name only as an attribute
            fullname = (node.get("fullname") or "").strip()
            if fullname:
                parts.append(fullname)
            return
        if name == "br":
            parts.append("\n")
        if node.text:
            parts.append(node.text)
        for child in node:
            walk(child)
            if child.tail:
                parts.append(child.tail)

    walk(element)
    return re.sub(r"[ \t]+", " ", "".join(parts)).strip()


def _reference_text(ref: ET.Element) -> str:
    """A bibliography entry: text plus the data RFCXML keeps in attributes."""
    parts = [_inline_text(ref)]
    if ref.get("target"):  # the txt rendering prints the reference URL itself
        parts.append(ref.get("target", ""))
    for node in ref.iter():
        name = _local(node.tag)
        if name == "author":
            # RFCXML keeps the name either in fullname or in initials + surname
            fullname = node.get("fullname") or " ".join(
                filter(None, [node.get("initials", ""), node.get("surname", "")]))
            if fullname.strip():
                parts.append(fullname)
        elif name == "seriesInfo":
            parts.append(" ".join(filter(None, [node.get("name", ""), node.get("value", "")])))
        elif name == "date" and (node.get("year") or node.get("month")):
            # the txt renders "Month Year": both live in attributes
            parts.append(" ".join(filter(None, [node.get("month", ""), node.get("year", "")])))
        elif name == "format" and node.get("target"):
            parts.append(node.get("target", ""))
    return " ".join(part for part in parts if part.strip())


def _address_text(node: ET.Element) -> str:
    """Authors' addresses: name, affiliation and contact lines, which only live in the XML."""
    labels = {"street": "", "city": "", "region": "", "code": "", "country": "",
              "postalline": "", "phone": "Phone: ", "email": "Email: ", "uri": "URI: "}
    parts: list[str] = []
    name = node.get("fullname") or " ".join(
        filter(None, [node.get("initials", ""), node.get("surname", "")]))
    if name.strip():
        parts.append(name)
    for part in node.iter():
        if _local(part.tag) == "organization":
            text = " ".join("".join(part.itertext()).split())
            if text:
                parts.append(text)
    for part in node.iter():
        name = _local(part.tag).lower()
        if name in labels:
            text = " ".join("".join(part.itertext()).split())
            if text:
                parts.append(labels[name] + text)
        elif name in {"postal", "address"} and (part.text or "").strip():
            # the tag may carry the address itself, without child lines
            parts.append(" ".join((part.text or "").split()))
    return ", ".join(parts)


def _author_blocks(front: ET.Element) -> list[dict]:
    blocks: list[dict] = []
    for author in front:
        if _local(author.tag) != "author":
            continue
        name = author.get("fullname") or " ".join(
            filter(None, [author.get("initials", ""), author.get("surname", "")]))
        parts = [name.strip()]
        for node in author.iter():
            if _local(node.tag) == "organization":
                text = " ".join("".join(node.itertext()).split())
                if text:
                    parts.append(text)
        address = next((child for child in author if _local(child.tag) == "address"), None)
        if address is not None:
            text = _address_text(address)
            if text:
                parts.append(text)
        text = ", ".join(part for part in parts if part)
        if text:
            blocks.append({"type": "para", "text": text})
    return blocks


def _references_blocks(node: ET.Element) -> list[dict]:
    """Reference groups nest (Normative/Informative, referencegroup), so recurse."""
    blocks: list[dict] = []
    entries = [_reference_text(child) for child in node if _local(child.tag) == "reference"]
    entries = [entry for entry in entries if entry]
    if entries:
        blocks.append({"type": "list", "ordered": False, "items": entries})
    for child in node:
        if _local(child.tag) not in {"references", "referencegroup"}:
            continue
        title = ""
        for sub in child:
            if _local(sub.tag) == "name":
                title = _inline_text(sub)
        if title:
            blocks.append({"type": "para", "text": title})
        blocks.extend(_references_blocks(child))
    return blocks


def _rfc_blocks(container: ET.Element, out: list[dict]) -> None:
    for child in container:
        name = _local(child.tag)
        if name == "t":
            text = _inline_text(child)
            if text:
                out.append({"type": "para", "text": text})
        elif name in {"ul", "ol"}:
            items = []
            for li in child:
                if _local(li.tag) != "li":
                    continue
                item = _inline_text(li)
                if item:
                    items.append(item)
            if items:
                out.append({"type": "list", "ordered": name == "ol", "items": items})
        elif name == "dl":
            items = []
            for entry in child:
                kind = _local(entry.tag)
                if kind == "dt":
                    items.append({"term": _inline_text(entry), "definition": ""})
                elif kind == "dd" and items:
                    items[-1]["definition"] = _inline_text(entry)
            if items:
                out.append({"type": "deflist", "items": items})
        elif name == "artwork":
            text = "".join(child.itertext()).strip("\n")
            if text.strip():
                out.append({"type": "artwork", "name": child.get("name") or "", "text": text})
        elif name in {"figure", "sourcecode", "artset"}:
            caption = ""
            bodies: list[str] = []
            for part in child:
                kind = _local(part.tag)
                if kind == "name":
                    caption = _inline_text(part)
                elif kind in {"artwork", "sourcecode", "artset"}:
                    text = "".join(part.itertext()).strip("\n")
                    if text.strip():
                        bodies.append(text)
                elif kind == "preamble" and _inline_text(part):
                    out.append({"type": "para", "text": _inline_text(part)})
                elif kind == "postamble" and _inline_text(part):
                    out.append({"type": "para", "text": _inline_text(part)})
            body = "\n\n".join(bodies)
            if not body.strip():  # a bare <sourcecode> carries its own text
                body = "".join(child.itertext()).strip("\n")
            if body.strip():
                out.append({"type": "artwork", "name": caption, "text": body})
        elif name == "blockquote":
            inner: list[dict] = []
            _rfc_blocks(child, inner)
            if not inner:  # the quote itself carries the text, without a <t> wrapper
                text = _inline_text(child)
                if text:
                    inner = [{"type": "para", "text": text}]
            out.extend(inner)
        elif name == "aside":
            caption = ""
            for part in child:
                if _local(part.tag) == "name":
                    caption = _inline_text(part)
            if caption:
                out.append({"type": "para", "text": caption})
            _rfc_blocks(child, out)
        elif name in {"address", "contact", "postal"}:
            text = _address_text(child)
            if text:
                out.append({"type": "para", "text": text})
        elif name == "list":  # RFCXML v2 lists carry <t> items, v3 uses <li>
            items = []
            for entry in child:
                if _local(entry.tag) in {"t", "li"}:
                    item = _inline_text(entry)
                    if item:
                        items.append(item)
            if items:
                ordered = (child.get("style") or "") in {"numbers", "letters"}
                out.append({"type": "list", "ordered": ordered, "items": items})
        elif name == "texttable":  # RFCXML v2 tables: <ttcol> headers, <c> cells
            columns = [_inline_text(col) for col in child if _local(col.tag) == "ttcol"]
            cells = [_inline_text(cell) for cell in child if _local(cell.tag) == "c"]
            for part in child:
                if _local(part.tag) == "preamble" and _inline_text(part):
                    out.append({"type": "para", "text": _inline_text(part)})
            rows = [columns] if any(column.strip() for column in columns) else []
            width = max(len(columns), 1)
            rows.extend(cells[start:start + width] for start in range(0, len(cells), width))
            rows = [row for row in rows if any(cell.strip() for cell in row)]
            if rows:
                out.append({"type": "table", "name": child.get("title") or "", "rows": rows})
            for part in child:
                if _local(part.tag) == "postamble" and _inline_text(part):
                    out.append({"type": "para", "text": _inline_text(part)})
        elif name == "references":  # a reference group inside a body section
            heading = ""
            for part in child:
                if _local(part.tag) == "name":
                    heading = _inline_text(part)
            if heading:
                out.append({"type": "para", "text": heading})
            out.extend(_references_blocks(child))
        elif name == "table":
            rows = []
            caption = ""
            for part in child.iter():
                if _local(part.tag) == "name":
                    caption = _inline_text(part)
            for row in child.iter():
                if _local(row.tag) != "tr":
                    continue
                cells = []
                for cell in row:
                    if _local(cell.tag) in {"td", "th"}:
                        cells.append(_inline_text(cell))
                if cells:
                    rows.append(cells)
            if rows:
                out.append({"type": "table", "name": caption, "rows": rows})


def rfc_structure(body: bytes) -> dict | None:
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    if _local(root.tag) != "rfc":
        return None
    sections: list[dict] = []

    def walk(container: ET.Element, level: int) -> None:
        for section in container:
            if _local(section.tag) != "section":
                continue
            heading = ""
            for part in section:
                if _local(part.tag) == "name":
                    heading = _inline_text(part)
            blocks: list[dict] = []
            _rfc_blocks(section, blocks)
            sections.append({"level": level, "heading": heading, "blocks": blocks})
            walk(section, level + 1)

    front = next((c for c in root if _local(c.tag) == "front"), None)
    title = ""
    if front is not None:
        for part in front:
            if _local(part.tag) == "title":
                title = _inline_text(part)
    if front is not None:
        for part in front:
            if _local(part.tag) == "abstract":
                blocks: list[dict] = []
                _rfc_blocks(part, blocks)
                if blocks:
                    sections.append({"level": 1, "heading": "Abstract", "blocks": blocks})
        authors = _author_blocks(front)
        if authors:  # the txt rendering repeats authors at the end of every RFC
            sections.append({"level": 1, "heading": "Authors' Addresses",
                             "blocks": authors})
    for tag in ("middle", "back"):
        node = next((c for c in root if _local(c.tag) == tag), None)
        if node is None:
            continue
        for part in node:
            name = _local(part.tag)
            if name == "references":
                heading = ""
                for sub in part:
                    if _local(sub.tag) == "name":
                        heading = _inline_text(sub)
                blocks = _references_blocks(part)
                if blocks:
                    sections.append({"level": 1, "heading": heading or "References",
                                     "blocks": blocks})
        walk(node, 1)
    return {"title": title, "sections": sections}


def flatten(sections: list[dict]) -> str:
    parts: list[str] = []
    for section in sections:
        if section.get("heading"):
            parts.append(("#" * min(section["level"], 6)) + " " + section["heading"])
        for block in section["blocks"]:
            kind = block["type"]
            if kind == "para":
                parts.append(block["text"])
            elif kind == "list":
                parts.extend(("* " if not block["ordered"] else "1. ") + item
                             for item in block["items"])
            elif kind == "deflist":
                parts.extend(f"{item['term']}: {item['definition']}" for item in block["items"])
            elif kind == "artwork":
                parts.append((block.get("name") + "\n" if block.get("name") else "") + block["text"])
            elif kind == "table":
                parts.append((block.get("name") + "\n" if block.get("name") else "")
                             + "\n".join(" | ".join(row) for row in block["rows"]))
            elif kind == "formula":
                parts.append(block.get("latex") or block.get("text", ""))
    return "\n\n".join(part for part in parts if part.strip())


# ------------------------------------------------------------ HTML fallback


def html_structure(body: bytes) -> dict | None:
    from html.parser import HTMLParser

    class Parser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.sections: list[dict] = []
            self.stack: list[str] = []
            self.skip = 0
            self.title = ""
            self.in_title = False

        def handle_starttag(self, tag, attrs):
            if tag in {"script", "style"}:
                self.skip += 1
            if tag == "title":
                self.in_title = True
            if re.fullmatch(r"h[1-6]", tag):
                self.stack.append(tag)

        def handle_endtag(self, tag):
            if tag in {"script", "style"} and self.skip:
                self.skip -= 1
            if tag == "title":
                self.in_title = False
            if re.fullmatch(r"h[1-6]", tag) and self.stack:
                self.stack.pop()

        def handle_data(self, data):
            if self.skip:
                return
            text = data.strip()
            if not text:
                return
            if self.in_title:
                self.title = self.title or text
                return
            if self.stack:
                self.sections.append({"level": int(self.stack[-1][1]), "heading": text,
                                      "blocks": []})
            elif self.sections:
                self.sections[-1]["blocks"].append({"type": "para", "text": text})
            else:  # text above the first heading still belongs to the page
                self.sections.append({"level": 0, "heading": "", "blocks":
                                      [{"type": "para", "text": text}]})

    parser = Parser()
    try:
        parser.feed(body.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return None
    if not parser.sections:
        return None
    return {"title": parser.title, "sections": parser.sections}


# ------------------------------------------------------- plain-text fallback

RFC_HEADING = re.compile(r"^(\d+(?:\.\d+)*)\.?\s+(\S.*)$")
RFC_APPENDIX = re.compile(r"^(Appendix\s+[A-Z][\w.]*)\.?\s{2,}(\S.*)$")
# Annotated hex dumps of certificates (dumpasn1 `0000 30 82 02 b7  695: SEQUENCE`
# and `openssl asn1parse` `1000 04   62: ...`) start in column 0, so without
# these two patterns every one of their lines parses as a numbered heading.
ASN1_DUMP = re.compile(r"^[0-9A-Fa-f]{4,8}\s+[0-9A-Fa-f]{2}(?:\s|:|$)")
ASN1_DUMP_CONT = re.compile(r"^\s+(?::|[0-9A-Fa-f]{2}(?:\s|$))")
RFC_NOISE = (
    re.compile(r"^RFC \d+\s+\S.*\d{4}$"),
    re.compile(r"^\s*\[Page \d+\]\s*$"),
    re.compile(r"^\s*\S.*\s\[Page \d+\]\s*$"),
    re.compile(r"^\S.*\s{2,}(January|February|March|April|May|June|July|August|September|"
               r"October|November|December) \d{4}\s*$"),
    re.compile(r"^Internet Engineering Task Force \(IETF\)\s*$"),
    re.compile(r"^Request for Comments: \d+"),
    re.compile(r"^Internet-Draft\s"),
    re.compile(r"^(Category|ISSN|STD|BCP|Obsoletes|Updates|Authors?):", re.IGNORECASE),
)
LIST_ITEM = re.compile(r"^\s{0,3}(?:[o*+-]|\d+[.)])\s+(?=\S)")
ARTWORK_CHARS = re.compile(r"[|+\\]|--{2,}|\.{4,}")


def _looks_like_noise(line: str, title: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if any(pattern.match(line) for pattern in RFC_NOISE):
        return True
    if title and stripped == title:
        return True
    return False


def _block_kind(lines: list[str]) -> str:
    """Tell RFC prose (indented 3 spaces) from ASCII artwork and lists."""
    stripped = [line.strip() for line in lines if line.strip()]
    if not stripped:
        return "para"
    if any(LIST_ITEM.match(line) for line in lines) and len(stripped) <= 40:
        return "list"
    aligned = sum(1 for line in stripped if re.search(r"\S {3,}\S", line))
    if ARTWORK_CHARS.search("\n".join(stripped)) or aligned >= max(2, (len(stripped) * 2) // 3):
        return "artwork"
    return "para"


def txt_structure(body: bytes) -> dict | None:
    raw = body.decode("utf-8", "replace").replace("\r\n", "\n").replace("\f", "\n\n")
    lines = raw.split("\n")
    title = ""
    for line in lines[:40]:
        stripped = line.strip()
        if stripped and not _looks_like_noise(line, "") and not stripped.startswith(
                ("Network Working Group", "Internet", "Request")):
            title = stripped
            break

    sections: list[dict] = [{"level": 1, "heading": "", "blocks": []}]
    buffer: list[str] = []
    dump: list[str] = []
    in_dump = False

    def flush_dump() -> None:
        nonlocal in_dump
        in_dump = False
        block = "\n".join(line.rstrip() for line in dump).strip("\n")
        dump.clear()
        if block.strip():
            sections[-1]["blocks"].append({"type": "artwork", "name": "", "text": block})

    def flush() -> None:
        flush_dump()
        if not buffer:
            return
        kind = _block_kind(buffer)
        if kind == "list":
            items: list[str] = []
            lead: list[str] = []
            for line in buffer:
                if not line.strip():
                    continue
                if LIST_ITEM.match(line):
                    items.append(LIST_ITEM.sub("", line.strip(), count=1))
                elif items:
                    items[-1] = f"{items[-1]} {line.strip()}"
                else:
                    lead.append(line.strip())
            if lead:
                text = re.sub(r"\s+", " ", " ".join(lead)).strip()
                if text:
                    sections[-1]["blocks"].append({"type": "para", "text": text})
            sections[-1]["blocks"].append({"type": "list", "ordered": False, "items": items})
        elif kind == "artwork":
            block = "\n".join(line.rstrip() for line in buffer).strip("\n")
            if block.strip():
                sections[-1]["blocks"].append({"type": "artwork", "name": "", "text": block})
        else:
            text = re.sub(r"\s+", " ", " ".join(line.strip() for line in buffer)).strip()
            if text:
                sections[-1]["blocks"].append({"type": "para", "text": text})
        buffer.clear()

    for line in lines:
        if _looks_like_noise(line, title):
            continue
        if in_dump:
            if ASN1_DUMP.match(line) or ASN1_DUMP_CONT.match(line):
                dump.append(line)
                continue
            flush_dump()
        if ASN1_DUMP.match(line):
            flush()
            dump.append(line)
            in_dump = True
            continue
        match = RFC_HEADING.match(line) or RFC_APPENDIX.match(line)
        if match and not line.startswith((" ", "\t")):
            flush()
            number, heading = match.group(1), match.group(2).strip().rstrip(".")
            level = 2 + number.count(".") if number[0].isdigit() else 2
            sections.append({"level": level, "heading": f"{number} {heading}".strip(),
                             "blocks": []})
            continue
        if not line.strip():
            flush()
            continue
        buffer.append(line)
    flush()
    sections = [s for s in sections if s["blocks"] or s["heading"]]
    if not sections:
        return None
    return {"title": title, "sections": sections}


# --------------------------------------------------------- formula cleanup


_NESTED_SCRIPT = re.compile(r"([_^])\s*\{\s*\1\s*\{([^{}]*)\}\s*\}")
_ESCAPED_BRACE = re.compile(r"\\[{}]")


def normalize_latex(latex: str) -> str:
    """Чинит артефакты Docling, не меняя смысла формулы.

    Docling иногда вставляет надстрочный/подстрочный индекс прямо внутри
    другого индекса (``s_{0,c}^{^{\\prime}}``, ``S_{_{A}}``) — это
    невалидный LaTeX. Второй артефакт — незакрытый ``\\left``: формула
    обрывается на ``\\end{matrix}`` без ``\\right.``.
    """
    text = latex or ""
    while True:
        fixed = _NESTED_SCRIPT.sub(lambda m: f"{m.group(1)}{{{m.group(2)}}}", text)
        if fixed == text:
            break
        text = fixed
    left = len(re.findall(r"\\left\b", text))
    right = len(re.findall(r"\\right\b", text))
    if left > right and balanced_braces(_ESCAPED_BRACE.sub("", text)):
        text = text.rstrip() + " \\right." * (left - right)
    return text


def balanced_braces(text: str) -> bool:
    depth = 0
    for char in text:
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def apply_formula_fixes(docs: list[dict], fixes_path: Path) -> int:
    """Правки отдельных формул, сверенные с исходным PDF (formula-fixes.json)."""
    if not fixes_path.exists():
        return 0
    fixes = json.loads(fixes_path.read_text(encoding="utf-8"))
    changed = 0
    for doc in docs:
        for section in walk_sections(doc.get("sections") or []):
            kept = []
            for block in section.get("blocks") or []:
                fix = None
                latex = ""
                if block.get("type") == "formula":
                    latex = (block.get("latex") or "").strip()
                    for candidate in fixes:
                        if candidate["doc"] == doc.get("id") and latex.startswith(candidate["old"]):
                            fix = candidate
                            break
                if fix is None:
                    kept.append(block)
                    continue
                changed += 1
                replacement = ""
                if fix["action"] == "artwork":
                    block.clear()
                    block.update({"type": "artwork", "name": "", "text": fix["text"]})
                    replacement = fix["text"]
                elif fix["action"] != "drop":
                    block["latex"] = fix["new"]
                    replacement = fix["new"]
                if doc.get("text"):
                    doc["text"] = doc["text"].replace(latex, replacement)
                if fix["action"] != "drop":
                    kept.append(block)
            section["blocks"] = kept
    return changed


def block_text(block: dict) -> str:
    """Текст блока в том виде, в каком он попадает в doc["text"]."""
    if block.get("type") == "table":
        return "\n".join(" | ".join(row) for row in block.get("rows") or [])
    return block.get("text") or block.get("latex") or ""


def _replace_broken(doc: dict, fix: dict) -> int:
    """Точная замена одного разобранного блок-текста на текст с PDF."""
    broken, fixed = fix["broken"], fix["text"]
    text = doc.get("text") or ""
    if broken not in text:
        if fixed in text:
            return 0
        raise RuntimeError(
            f"text-fixes: {doc.get('id')}: не найден испорченный блок «{broken[:60]}» — "
            "разбор изменился, правку нужно заново сверить с PDF")
    for section in walk_sections(doc.get("sections") or []):
        blocks = section.get("blocks") or []
        for index, block in enumerate(blocks):
            if block_text(block) == broken:
                blocks[index] = {"type": "para", "text": fixed}
    doc["text"] = text.replace(broken, fixed, 1)
    return 1


def _apply_run_fix(doc: dict, fix: dict) -> int:
    """Замена серии блоков за абзацем-якорем (таблицы FIPS 180-4)."""
    replacement_texts = [block_text(b) for b in fix["blocks"]]
    blocks = [b for section in walk_sections(doc.get("sections") or [])
              for b in section.get("blocks") or []]
    if all(any(block_text(b) == text for b in blocks) for text in replacement_texts):
        return 0
    for section in walk_sections(doc.get("sections") or []):
        section_blocks = section.get("blocks") or []
        for index, block in enumerate(section_blocks):
            if not block_text(block).startswith(fix["after"]):
                continue
            run = section_blocks[index + 1:index + 1 + fix["count"]]
            if len(run) != fix["count"]:
                continue
            if fix.get("expect_sha1") and \
                    hashlib.sha1("\n".join(block_text(b) for b in run).encode(),
                                 usedforsecurity=False) \
                    .hexdigest() != fix["expect_sha1"]:
                continue
            if not block_text(run[-1]).startswith(fix.get("expect_last") or ""):
                continue
            section["blocks"] = (section_blocks[:index + 1]
                                 + [dict(b) for b in fix["blocks"]]
                                 + section_blocks[index + 1 + fix["count"]:])
            text = doc.get("text") or ""
            head = text.find(block_text(block))
            tail = text.find(fix["until"], head + 1) if head >= 0 else -1
            if head >= 0 and tail > head:
                doc["text"] = (text[:head + len(block_text(block))] + "\n\n"
                               + "\n\n".join(replacement_texts) + "\n\n" + text[tail:])
            return 1
    raise RuntimeError(
        f"text-fixes: {doc.get('id')}: не найден участок «{fix['after'][:60]}» — "
        "разбор изменился, правку нужно заново сверить с PDF")


def _replace_tokens(doc: dict, fix: dict) -> int:
    """Точечные замены внутри блоков: склеенные слова и надстрочные сноски.

    Docling гасит дефис переноса («standardscompliant», «state-that»,
    «SHA- 512») и оставляет надстрочный номер сноски отдельным словом после
    того, к чему он относится («NSPM) 121» — это NSPM 12 и сноска 1). Правки
    задаются парой «испорчено» → «в PDF» и применяются к тексту блоков и к
    doc["text"], поэтому идемпотентны.
    """
    text = doc.get("text") or ""
    pairs = [tuple(pair) for pair in fix["replace"] if pair[0] != pair[1]]
    todo = [pair for pair in pairs if pair[0] in text]
    if not todo:
        return 0
    for pair in todo:
        broken, fixed = pair
        for section in walk_sections(doc.get("sections") or []):
            for block in section.get("blocks") or []:
                if block.get("type") == "table":
                    block["rows"] = [[cell.replace(broken, fixed) for cell in row]
                                     for row in block.get("rows") or []]
                elif block.get("text"):
                    block["text"] = block["text"].replace(broken, fixed)
        doc["text"] = (doc.get("text") or "").replace(broken, fixed)
    return 1


def apply_text_fixes(docs: list[dict], fixes_path: Path) -> int:
    """Правки текста, сверенные с исходным PDF (text-fixes.json).

    Docling разбирает таблицы начальных значений и псевдокод FIPS 180-4 в
    мусор (") 0 ( 4 H = c3d2e1f0", значения SHA-224 внутри формулы SHA-512,
    перевёрнутые строки с уравнениями). Два вида правок:

    * серия блоков за абзацем ``after`` заменяется на ``blocks``, а в
      doc["text"] — тот же участок до маркера ``until`` (таблицы);
    * ``broken`` — точный испорченный текст блока, ``text`` — верный
      (псевдокод §6.1.2, §6.1.3, §6.2.2).

    Идемпотентна: уже применённая правка пропускается, а изменившийся разбор
    падает с ошибкой, а не проходит молча.
    """
    if not fixes_path.exists():
        return 0
    fixes = json.loads(fixes_path.read_text(encoding="utf-8"))
    changed = 0
    for doc in docs:
        for fix in (f for f in fixes if f["doc"] == doc.get("id")):
            if "broken" in fix:
                changed += _replace_broken(doc, fix)
            elif "replace" in fix:
                changed += _replace_tokens(doc, fix)
            else:
                changed += _apply_run_fix(doc, fix)
    return changed


def repair_formulas(corpus_path: Path) -> int:
    """Приводит формулы уже собранного корпуса к нормализованному виду."""
    docs: list[dict] = []
    with gzip.open(corpus_path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            docs.append(json.loads(line))
    changed = apply_formula_fixes(docs, corpus_path.with_name("formula-fixes.json"))
    changed += apply_text_fixes(docs, corpus_path.with_name("text-fixes.json"))
    for doc in docs:
        for section in walk_sections(doc.get("sections") or []):
            blocks = section.get("blocks") or []
            kept: list[dict] = []
            for block in blocks:
                if block.get("type") != "formula":
                    kept.append(block)
                    continue
                old = block.get("latex") or ""
                new = normalize_latex(old)
                if not new.strip():
                    # Docling emits empty formulas for blank rules; they carry
                    # no text, so dropping the block loses nothing.
                    changed += 1
                    continue
                if new != old:
                    block["latex"] = new
                    if doc.get("text"):
                        doc["text"] = doc["text"].replace(old, new)
                    changed += 1
                kept.append(block)
            if len(kept) != len(blocks):
                section["blocks"] = kept
    dirty = changed > 0
    for doc in docs:
        text = doc.get("text") or ""
        # Repairs rewrite the text, so every field derived from it moves too.
        expected = {
            "chars": len(text),
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "formulas": sum(1 for s in walk_sections(doc.get("sections") or [])
                            for b in (s.get("blocks") or []) if b.get("type") == "formula"),
            "tables": sum(1 for s in walk_sections(doc.get("sections") or [])
                          for b in (s.get("blocks") or []) if b.get("type") == "table"),
        }
        for field, value in expected.items():
            if doc.get(field) != value:
                doc[field] = value
                dirty = True
    if dirty:
        tmp = corpus_path.with_suffix(corpus_path.suffix + ".tmp")
        with gzip.open(tmp, "wt", encoding="utf-8") as handle:
            for doc in docs:
                handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
        tmp.replace(corpus_path)
        write_stats(corpus_path.with_name("stats-v2.json"), docs)
    return changed


def write_stats(path: Path, docs: list[dict]) -> None:
    """Сводка по корпусу — те же поля, что в stats-v2.json."""
    stats: dict = {"documents": len(docs), "chars": 0, "formulas": 0, "tables": 0,
                   "by_kind": {}, "by_source": {}, "by_format": {}, "topics": {}}
    for doc in docs:
        stats["chars"] += doc.get("chars") or 0
        blocks = [b for s in walk_sections(doc.get("sections") or [])
                  for b in s.get("blocks") or []]
        stats["formulas"] += sum(1 for b in blocks if b.get("type") == "formula")
        stats["tables"] += sum(1 for b in blocks if b.get("type") == "table")
        for field in ("kind", "source", "format"):
            key = doc.get(field)
            if key:
                bucket = stats[f"by_{field}"]
                bucket[key] = bucket.get(key, 0) + 1
        for topic in doc.get("topics") or []:
            stats["topics"][topic] = stats["topics"].get(topic, 0) + 1
    stats["topics"] = dict(sorted(stats["topics"].items(), key=lambda kv: -kv[1]))
    path.write_text(json.dumps(stats, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def walk_sections(sections: list[dict]):
    for section in sections:
        yield section
        yield from walk_sections(section.get("sections") or [])


# ------------------------------------------------------------ PDF via Docling


_CONVERTER = None


def _converter():
    """One Docling pipeline per process: models cost ~3 GB and a slow cold start."""
    global _CONVERTER
    if _CONVERTER is None:
        from docling.datamodel.base_models import InputFormat
        from docling.datamodel.pipeline_options import PdfPipelineOptions
        from docling.document_converter import DocumentConverter, PdfFormatOption
        options = PdfPipelineOptions()
        options.do_ocr = False  # these PDFs carry a text layer
        # Heavy legacy publications (SP 800-57 pt2/pt3, 800-38A/C/E) run the
        # layout model on 40-page tables and push a 7 GB machine into the OOM
        # killer; the switches keep the text and drop only the table grid.
        options.do_table_structure = os.environ.get("PQR_DOCLING_TABLES", "1") != "0"
        options.do_formula_enrichment = os.environ.get("PQR_DOCLING_FORMULAS", "1") != "0"
        _CONVERTER = DocumentConverter(format_options={
            InputFormat.PDF: PdfFormatOption(pipeline_options=options)})
    return _CONVERTER


def pdf_structure(path: Path) -> dict | None:
    try:
        import docling  # noqa: F401 - optional dependency
    except ImportError:  # noqa: BLE001
        return None
    result = _converter().convert(str(path))
    document = result.document
    sections: list[dict] = [{"level": 1, "heading": "", "blocks": []}]
    for item, level in document.iterate_items():
        label = getattr(item, "label", "")
        label = getattr(label, "value", str(label))
        if label == "section_header":
            sections.append({"level": max(int(level or 1), 2), "heading": item.text,
                             "blocks": []})
        elif label == "table":
            rows = []
            try:
                for row in item.data.grid:
                    rows.append([cell.text for cell in row])
            except Exception:  # noqa: BLE001
                continue
            if rows:
                sections[-1]["blocks"].append({"type": "table", "name": "", "rows": rows})
        elif label == "formula":
            # Docling labels blank rules and page furniture as formulas too; an
            # empty LaTeX string is not a formula and only breaks the audit.
            latex = normalize_latex(item.text)
            if latex.strip():
                sections[-1]["blocks"].append({"type": "formula", "latex": latex})
        elif label == "list_item":
            sections[-1]["blocks"].append({"type": "list", "ordered": False,
                                           "items": [item.text]})
        elif label in {"code", "text", "caption", "footnote"} and (item.text or "").strip():
            sections[-1]["blocks"].append({"type": "para", "text": item.text.strip()})
    _attach_table_captions(sections)
    return {"title": "", "sections": sections}


TABLE_CAPTION = re.compile(r"^(?:Table|Figure)\s*(?:[IVXLC]+|\d+)?\s*[:.]", re.I)


def _attach_table_captions(sections: list[dict]) -> None:
    """Подпись идёт после своей таблицы — ставим её перед ней и в имя таблицы.

    Docling отдаёт «Table IV: CNSA 2.0 algorithms» отдельным абзацем сразу
    после таблицы, к которой он относится. В тексте корпуса подпись тогда
    стояла над следующей таблицей, и таблица CNSA 1.0 называлась «Table IV:
    CNSA 2.0».
    """
    for section in sections:
        blocks = section["blocks"]
        index = 1
        while index < len(blocks):
            block, previous = blocks[index], blocks[index - 1]
            if (block.get("type") == "para" and previous.get("type") == "table"
                    and not previous.get("name")):
                text = (block.get("text") or "").strip()
                if TABLE_CAPTION.match(text):
                    previous["name"] = text
                    blocks.pop(index)
                    blocks.insert(index - 1, {"type": "para", "text": text})
                    index += 1
            index += 1
        for block in blocks:
            if block.get("type") == "table":
                block["rows"] = _collapse_label_rows(block.get("rows") or [])


def _collapse_label_rows(rows: list[list[str]]) -> list[list[str]]:
    """Строка-метка, слитая по всем столбцам, хранится одной ячейкой.

    «General Purpose Algorithms» повторялась в каждом из четырёх столбцов,
    потому что в PDF это объединённая ячейка на всю ширину таблицы.
    """
    kept: list[list[str]] = []
    for row in rows:
        cells = [str(cell) for cell in row]
        first = cells[0].strip() if cells else ""
        if len(cells) > 1 and first and all(cell.strip() == first for cell in cells):
            kept.append([cells[0]])
        else:
            kept.append(cells)
    return kept


# ------------------------------------------------------------------ driver


def merge_into_corpus(ok_docs: list[dict], corpus_path: Path, part_path: Path) -> tuple[list[dict], int]:
    """Пересобранные документы заменяют старые в корпусе, остальные остаются как были."""
    merged: dict[str, dict] = {}
    if corpus_path.exists():
        with gzip.open(corpus_path, "rt", encoding="utf-8") as handle:
            for line in handle:
                doc = json.loads(line)
                merged[doc["id"]] = doc
    replaced = len(merged)
    for doc in ok_docs:
        assign_topics(doc, merged.get(doc["id"]))
        merged[doc["id"]] = doc
    part_path.unlink(missing_ok=True)  # чекпоинт больше не нужен
    return sorted(merged.values(), key=lambda item: (item["kind"], item["id"])), replaced


def rfc_sources(rfc_id: str) -> list[tuple[str, str]]:
    number = rfc_id.split("-", 1)[1]
    base = f"https://www.rfc-editor.org/rfc/rfc{number}"
    # XML is structured, TXT is the canonical rendering; the HTML view is a last resort
    return [(base + ".xml", "rfcxml"), (base + ".txt", "rfcplain"), (base + ".html", "rfchtml")]


MARKDOWN_HEADING = re.compile(r"^#{1,6} \S", re.M)
SETEXT_HEADING = re.compile(r"^[^\n]+\n(?==+|--+$)", re.M)
MD_LINK = re.compile(r'<a href="([^"]+)">(.*?)</a>', re.S)


def markdown_html(body: bytes) -> bytes | None:
    """Markdown-исходники (CHANGES.md, FIPS.md, policy.md) переводятся в HTML.

    Текстовый разбор принимает `### Changes between 3.5 and 3.6` за абзац: у
    openssl-changes оставался один раздел вместо 441. Ссылка остаётся текстом
    вместе с адресом: корпус ищет и по URL (сертификаты NIST, CVE). Без
    markdown-it (он приходит с extra `corpus`) разбора нет и страница
    остаётся текстом, как раньше.
    """
    try:
        from markdown_it import MarkdownIt
    except ImportError:  # noqa: BLE001 - extra `corpus` не установлен
        return None
    text = body.decode("utf-8", "replace").lstrip("\ufeff \t\r\n")
    if not (MARKDOWN_HEADING.search(text[:4000]) or SETEXT_HEADING.search(text[:4000])):
        return None
    html = MarkdownIt("commonmark", {"html": False}).enable("table").render(text)
    html = MD_LINK.sub(lambda m: m.group(1) if m.group(1) == m.group(2)
                       else f"{m.group(2)} ({m.group(1)})", html)
    return html.encode("utf-8")


def body_structure(body: bytes, doc_id: str) -> tuple[dict | None, str]:
    """Выбрать разбор по самим байтам: PDF, HTML, Markdown или обычный текст."""
    if body.startswith(b"%PDF"):
        cache = Path(os.environ.get("CRYPTO_PDF_CACHE", "/data/home/pdf-cache"))
        cache.mkdir(parents=True, exist_ok=True)
        path = cache / f"{doc_id}.pdf"
        path.write_bytes(body)
        return pdf_structure(path), "docling"
    if b"<html" in body[:4000].lower() or b"<!doctype" in body[:4000].lower():
        return html_structure(body), "html"
    markdown = markdown_html(body)
    if markdown is not None:
        return html_structure(markdown), "markdown"
    return txt_structure(body), "txt"  # IETF drafts are served as the raw text


def finish(doc: dict) -> dict:
    """Общий хвост: полный текст, темы, хеш, статус."""
    text = flatten(doc["sections"])[:MAX_TEXT]
    if len(text) < 200:
        raise RuntimeError(f"extracted only {len(text)} chars")
    doc["text"] = text
    doc["chars"] = len(text)
    doc["formulas"] = sum(1 for s in doc["sections"] for b in s["blocks"]
                          if b["type"] == "formula")
    doc["tables"] = sum(1 for s in doc["sections"] for b in s["blocks"]
                        if b["type"] == "table")
    assign_topics(doc)
    doc["sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    doc["status"] = "ok"
    return doc


def document(row: dict, body: bytes, origin: str = "") -> dict:
    """Собрать документ корпуса из уже скачанного исходника.

    Тот же путь, что у `extract`, но без сети: им пользуются слои, которые
    качают страницы через машину instabox и приносят байты сюда.
    """
    structure, fmt = body_structure(body, row["id"])
    if not structure or not structure.get("sections"):
        raise RuntimeError("extraction produced nothing")
    doc = {"id": row["id"], "kind": row["kind"], "source": row["source"],
           "title": structure.get("title") or row["title"], "url": row["url"],
           "format": fmt, "fetched_from": origin or row["url"],
           "sections": structure["sections"]}
    if row.get("authors"):
        doc["authors"] = row["authors"]
    if row.get("keywords"):
        doc["keywords"] = row["keywords"]
    return finish(doc)


def extract(row: dict) -> dict:
    started = time.time()
    doc = {"id": row["id"], "kind": row["kind"], "source": row["source"],
           "title": row["title"], "url": row["url"]}
    try:
        if row["kind"] == "rfc":
            structure, origin, fmt = None, "", ""
            for url, fmt_name in rfc_sources(row["id"]):
                try:
                    _, body = cached_fetch(url)
                except Exception:  # noqa: BLE001
                    continue
                if fmt_name == "rfcxml":
                    structure = rfc_structure(body)
                elif fmt_name == "rfchtml":
                    structure = html_structure(body)
                else:
                    structure = txt_structure(body)
                if structure and structure.get("sections"):
                    origin, fmt = url, fmt_name
                    break
                structure = None
            if not structure:
                raise RuntimeError("no machine-readable rendering")
            doc["format"] = fmt
            doc["fetched_from"] = origin
            if structure.get("title"):
                doc["title"] = structure["title"]
            doc["sections"] = structure["sections"]
            doc = finish(doc)
        else:
            _, body = cached_fetch(row["url"])
            doc = document(row, body, row["url"])
    except Exception as exc:  # noqa: BLE001
        doc["status"] = f"error: {exc}"
    doc["seconds"] = round(time.time() - started, 1)
    return doc


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", default="data/crypto-corpus/index.csv")
    parser.add_argument("--out", default="data/crypto-corpus")
    parser.add_argument("--only", choices=["rfc", "pdf"], default="")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--ids", nargs="*", default=[],
                        help="rebuild only these document ids and merge them into the corpus")
    parser.add_argument("--workers", type=int, default=WORKERS)
    parser.add_argument("--source-cache", default="",
                        help="keep downloaded sources here (default: $CRYPTO_SOURCE_CACHE)")
    parser.add_argument("--pages-out", default="",
                        help="write pages.json.gz ({url,title,text}) for --import-pages")
    parser.add_argument("--merge", nargs="*", default=[],
                        help="merge already built corpus-v2 parts into corpus-v2.jsonl.gz")
    parser.add_argument("--repair-formulas", action="store_true",
                        help="normalize Docling LaTeX artifacts in the corpus in place")
    args = parser.parse_args()
    if not TOPICS_AVAILABLE:
        print("внимание: collect_crypto_corpus.py рядом нет — темы берутся из прошлой сборки, "
              "новые документы останутся без тем", file=sys.stderr)
    if args.ids and args.only:
        parser.error("--ids и --only вместе не используются")

    global SOURCE_CACHE
    cache_dir = args.source_cache or os.environ.get("CRYPTO_SOURCE_CACHE", "")
    if cache_dir:
        SOURCE_CACHE = Path(cache_dir)
        SOURCE_CACHE.mkdir(parents=True, exist_ok=True)

    if args.repair_formulas:
        corpus = Path(args.out) / "corpus-v2.jsonl.gz"
        changed = repair_formulas(corpus)
        print(f"{corpus}: нормализовано формул — {changed}", file=sys.stderr)
        return 0

    if args.merge:
        docs: dict[str, dict] = {}
        for part in args.merge:
            with gzip.open(part, "rt", encoding="utf-8") as handle:
                for line in handle:
                    doc = json.loads(line)
                    assign_topics(doc, docs.get(doc["id"]))
                    docs[doc["id"]] = doc
        ordered = sorted(docs.values(), key=lambda item: (item["kind"], item["id"]))
        target = Path(args.out) / "corpus-v2.jsonl.gz"
        target.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(target, "wt", encoding="utf-8") as handle:
            for doc in ordered:
                handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
        if args.pages_out:
            payload = [{"url": doc["url"], "title": doc["title"], "text": doc.get("text", "")}
                       for doc in ordered]
            with gzip.open(args.pages_out, "wt", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False)
        print(json.dumps({"file": str(target), "documents": len(ordered),
                          "formulas": sum(d.get("formulas", 0) for d in ordered),
                          "tables": sum(d.get("tables", 0) for d in ordered),
                          "chars": sum(d.get("chars", 0) for d in ordered)},
                         ensure_ascii=False))
        return 0

    rows = list(csv.DictReader(open(args.index, encoding="utf-8")))
    if args.only == "rfc":
        rows = [r for r in rows if r["kind"] == "rfc"]
    elif args.only == "pdf":
        rows = [r for r in rows if r["kind"] != "rfc"]
    if args.limit:
        rows = rows[:args.limit]
    if args.ids:
        rows = [row for row in rows if row["id"] in set(args.ids)]
    print(f"{len(rows)} documents", file=sys.stderr)

    target = Path(args.out) / (f"corpus-v2.{args.only}.jsonl.gz" if args.only
                               else "corpus-v2.ids.jsonl.gz" if args.ids
                               else "corpus-v2.jsonl.gz")
    target.parent.mkdir(parents=True, exist_ok=True)

    done: dict[str, dict] = {}
    if (args.only or args.ids) and target.exists():  # resume a long run
        with gzip.open(target, "rt", encoding="utf-8") as handle:
            for line in handle:
                doc = json.loads(line)
                done[doc["id"]] = doc
        rows = [row for row in rows if row["id"] not in done]
        print(f"resuming, {len(rows)} left", file=sys.stderr)

    results: list[dict] = list(done.values())
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for number, doc in enumerate(pool.map(extract, rows), 1):
            results.append(doc)
            if (args.only or args.ids) and doc["status"] == "ok":  # checkpoint every document
                with gzip.open(target, "at", encoding="utf-8") as handle:
                    handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
            if number % 5 == 0:
                ok = sum(1 for d in results if d["status"] == "ok")
                print(f"{number}/{len(rows)} ok={ok}", file=sys.stderr, flush=True)

    ok_docs = sorted((d for d in results if d["status"] == "ok"),
                     key=lambda item: (item["kind"], item["id"]))
    failed = [d for d in results if d["status"] != "ok"]
    if args.ids:  # пересбор нескольких документов не должен затирать корпус
        corpus_path = Path(args.out) / "corpus-v2.jsonl.gz"
        ok_docs, replaced = merge_into_corpus(ok_docs, corpus_path, target)
        target = corpus_path
        print(f"merged: было {replaced}, пересобрано {len(results)}, стало {len(ok_docs)}",
              file=sys.stderr)
    target.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(target, "wt", encoding="utf-8") as handle:
        for doc in ok_docs:
            handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
    summary = {"file": str(target), "documents": len(ok_docs), "failed": len(failed),
               "formulas": sum(d.get("formulas", 0) for d in ok_docs),
               "tables": sum(d.get("tables", 0) for d in ok_docs),
               "chars": sum(d.get("chars", 0) for d in ok_docs),
               "by_format": {}, "failures": [{"id": d["id"], "status": d["status"]}
                                             for d in failed[:50]]}
    for doc in ok_docs:
        summary["by_format"][doc["format"]] = summary["by_format"].get(doc["format"], 0) + 1
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
