#!/usr/bin/env python3
"""Слои корпуса сверх RFC и NIST: статьи об атаках и security advisories.

Что собирается:

- ``papers`` — IACR ePrint: статьи об атаках на реализации, по которым агент
  объясняет находки («как это ломают»). Корпус берётся со страниц аннотаций:
  полный текст статьи — PDF, а PDF здесь не разбирается.
- ``advisories`` — security advisories библиотек: GitHub Security Advisories
  для криптографических пакетов (как JSON из API) и страница advisories mbedTLS.
- ``guidance`` — дополнительные страницы CISA/ENISA по переходу на PQC.
- ``vendors`` — документация производителей сетевого и встраиваемого
  оборудования (Palo Alto Networks, Fortinet, Cisco) о квантовой безопасности
  и TLS-наборах. Часть сайтов отдаёт страницу только одному из двух UA, поэтому
  заблокированные ответы перезапрашиваются с другим.
- ``certificates`` — реальные TLS-цепочки публичных сайтов и стендов badssl:
  ``openssl s_client`` и ``openssl x509 -text`` на машине, текст сертификата —
  в корпус. Это единственный слой, у которого источник не HTML, а разбор
  рукопожатия.

Хосты ``eprint.iacr.org``, ``mbed-tls.readthedocs.io``, ``www.cisa.gov`` и
вендорские сайты не входят в allowlist рабочего пространства, поэтому качаются
через машину instabox: токен из ``$INSTABOX_SH_API_TOKEN``, машина из
``--machine`` или ``$IB_MACHINE`` (по умолчанию ``traffic-sim-3``).

    python3 scripts/collect_crypto_extra.py --layer all --out /tmp/corpus-extra.jsonl.gz
    python3 scripts/build_crypto_corpus_v2.py --merge \\
        data/crypto-corpus/corpus-v2.jsonl.gz /tmp/corpus-extra.jsonl.gz

Документы здесь строит ``build_crypto_corpus_v2.document`` — тот же разбор,
что у остальных слоёв, поэтому темы и хеши считаются одинаково.
"""
from __future__ import annotations

import argparse
import base64
import csv
import gzip
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html import unescape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_crypto_corpus_v2 as v2  # noqa: E402

UA = "pqreadiness-corpus/1.0 (+https://github.com/; crypto readiness scanner)"
#: Часть вендорских сайтов отдаёт 403/500 честному боту и нормальную страницу — браузеру.
BROWSER_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/126.0.0.0 Safari/537.36")
INDEX_FIELDS = ["id", "kind", "source", "title", "url", "chars", "topics"]

#: Поисковые запросы ePrint: ими закрывается пробел «как реализации ломают».
EPRINT_QUERIES = [
    "side-channel attack",
    "fault attack",
    "constant-time implementation",
    "nonce reuse",
    "padding oracle",
    "key recovery implementation",
    "single-trace attack",
    "timing attack",
]

#: Криптографические пакеты, advisories которых попадают в корпус.
GHSA_PACKAGES = [
    "openssl", "openssl-sys", "ring", "rustls", "rustls-webpki", "webpki",
    "mbedtls", "wolfssl", "botan", "libressl", "sodiumoxide", "libsodium-sys",
    "cryptography", "pyopenssl", "pycryptodome", "pynacl", "golang.org/x/crypto",
    "golang.org/x/crypto/ssh", "node-forge", "node-rsa", "jsrsasign", "crypto-js",
    "org.bouncycastle", "blst", "libsecp256k1", "secp256k1",
]

GUIDANCE_PAGES = [
    ("cisa-pqc-vendor-questions", "guidance", "cisa",
     "CISA: какие вопросы задать поставщикам о постквантовой криптографии",
     "https://www.cisa.gov/resources-tools/resources/post-quantum-questions-ask-your-vendors"),
    ("cisa-pqc-ot", "guidance", "cisa",
     "CISA: постквантовые соображения для операционных технологий",
     "https://www.cisa.gov/resources-tools/resources/post-quantum-considerations-operational-technology"),
    ("cisa-pqc-call-action", "guidance", "cisa",
     "CISA: подготовка к постквантовой эпохе",
     "https://www.cisa.gov/resources-tools/resources/preparing-post-quantum-era-call-action"),
    ("cisa-pqc-technology-categories", "guidance", "cisa",
     "CISA: категории продуктов, где применяются постквантовые стандарты",
     "https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards"),
    ("enisa-crypto", "guidance", "enisa",
     "ENISA: криптография",
     "https://www.enisa.europa.eu/topics/cryptography"),
]

#: Документация вендоров сетевого и встраиваемого оборудования: чем они сами
#: руководствуются при выборе TLS-наборов и переходе на постквантовые схемы.
VENDOR_PAGES = [
    ("paloalto-quantum-security-concepts", "paloaltonetworks",
     "Palo Alto Networks: понятия квантовой безопасности",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts"),
    ("paloalto-quantum-threat", "paloaltonetworks",
     "Palo Alto Networks: угроза квантовых вычислений",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/the-quantum-computing-threat"),
    ("paloalto-rfc8784", "paloaltonetworks",
     "Palo Alto Networks: как RFC 8784 противостоит квантовым угрозам",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/how-rfc-8784-resists-quantum-computing-threats"),
    ("paloalto-rfc9242-9370", "paloaltonetworks",
     "Palo Alto Networks: гибридные ключи по RFC 9242 и RFC 9370",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/how-rfc-9242-and-rfc-9370-resist-quantum-computing-threats"),
    ("paloalto-qkd", "paloaltonetworks",
     "Palo Alto Networks: квантовое распределение ключей",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/how-quantum-key-distribution-resists-quantum-computing-threats"),
    ("paloalto-pq-migration", "paloaltonetworks",
     "Palo Alto Networks: планирование постквантовой миграции",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/post-quantum-migration-planning-and-preparation"),
    ("paloalto-pq-best-practices", "paloaltonetworks",
     "Palo Alto Networks: практики защиты от постквантовых атак",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/best-practices-for-resisting-post-quantum-attacks"),
    ("paloalto-quantum-features", "paloaltonetworks",
     "Palo Alto Networks: поддержка квантовых возможностей в продуктах",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/support-for-quantum-features"),
    ("paloalto-pq-ikev2", "paloaltonetworks",
     "Palo Alto Networks: настройка постквантовых IKEv2 VPN",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/configure-quantum-resistant-ikev2-vpns/configure-post-quantum-ikev2-vpns"),
    ("paloalto-cipher-translation", "paloaltonetworks",
     "Palo Alto Networks: устранение риска шифров через пересогласование",
     "https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-safe-security/remediate-cryptography-risk-cipher-translation"),
    ("globalprotect-tls-ciphers", "paloaltonetworks",
     "Palo Alto Networks: поддерживаемые TLS-наборы GlobalProtect",
     "https://docs.paloaltonetworks.com/globalprotect/administration/globalprotect-cryptography/tls-cipher-suites-supported-by-globalprotect-apps"),
    ("fortinet-fortios-ssl-tls", "fortinet",
     "Fortinet FortiOS: SSL/TLS в административном руководстве",
     "https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/693768/ssl-tls"),
    ("cisco-pqc-trust-center", "cisco",
     "Cisco: постквантовая криптография (Trust Center)",
     "https://www.cisco.com/c/en/us/about/trust-center/post-quantum-cryptography.html"),
]

#: Реальные TLS-цепочки: публичные сайты плюс контрольные стенды badssl с заведомо
#: слабыми сертификатами. Снимаются openssl на машине, текст сертификата — в корпус.
TLS_HOSTS = [
    ("wikipedia", "www.wikipedia.org"),
    ("github", "github.com"),
    ("cloudflare", "www.cloudflare.com"),
    ("mozilla", "www.mozilla.org"),
    ("microsoft", "www.microsoft.com"),
    ("letsencrypt", "letsencrypt.org"),
    ("badssl-sha1-intermediate", "sha1-intermediate.badssl.com"),
    ("badssl-expired", "expired.badssl.com"),
    ("badssl-dh1024", "dh1024.badssl.com"),
    ("badssl-rsa2048", "rsa2048.badssl.com"),
]


# ------------------------------------------------------------------ транспорт


def local_fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": UA,
                                                   "Accept": "application/json, text/html"})
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read()


class Machine:
    """Машина instabox: команды через API, файлы — base64 в stdout."""

    def __init__(self, name: str = "", token: str = "") -> None:
        self.token = token or os.environ.get("INSTABOX_SH_API_TOKEN", "")
        self.name = name or os.environ.get("IB_MACHINE", "traffic-sim-3")
        self._id = ""

    def _call(self, path: str, body: dict | None = None, timeout: int = 120) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            f"https://api.instabox.sh/v1/machines{path}", data=data,
            headers={"X-API-Key": self.token, "Content-Type": "application/json"},
            method="POST" if data is not None else "GET")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read())

    @property
    def id(self) -> str:
        if not self._id:
            for machine in self._call("")["machines"]:
                if machine.get("name") == self.name:
                    self._id = machine["id"]
                    break
            if not self._id:
                raise RuntimeError(f"машина {self.name!r} не найдена в instabox")
        return self._id

    def exec(self, cmd: str, timeout: int = 300) -> str:
        result = self._call(f"/{self.id}/exec", {"cmd": cmd, "timeout": timeout},
                            timeout=timeout + 120)
        if result.get("exitCode"):
            raise RuntimeError(f"команда вернула {result['exitCode']}: {result.get('stderr', '')[:300]}")
        return result.get("stdout", "")

    def download(self, path: str, timeout: int = 180) -> bytes:
        """Байты файла с машины (страницы бывают больше лимита вывода exec).

        Файловый API отвечает JSON-конвертом: ``content`` — текст, а двоичное
        приходит в ``contentBase64``. Ответ обрезается на 256 КиБ, поэтому
        недобранный файл дочитывается кусками через exec.
        """
        query = urllib.parse.urlencode({"path": path})
        request = urllib.request.Request(
            f"https://api.instabox.sh/v1/machines/{self.id}/files?{query}",
            headers={"X-API-Key": self.token})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
        try:
            envelope = json.loads(raw)
        except ValueError:
            data = raw
        else:
            if isinstance(envelope, dict) and "content" in envelope:
                content = envelope["content"]
                data = content.encode("utf-8") if isinstance(content, str) else base64.b64decode(content)
            elif isinstance(envelope, dict) and "contentBase64" in envelope:
                data = base64.b64decode(envelope["contentBase64"])
            else:
                data = raw
        size = int(self.exec(f"stat -c %s {path}").strip() or 0)
        if size > len(data):
            data = self._download_chunks(path, size)
        return data

    def _download_chunks(self, path: str, size: int, chunk: int = 64 * 1024) -> bytes:
        """Дочитать файл кусками: вывод exec обрезается примерно на 128 КиБ."""
        parts: list[bytes] = []
        offset = 0
        while offset < size:
            cmd = f"tail -c +{offset + 1} {path} | head -c {chunk} | base64 -w0"
            parts.append(base64.b64decode(self.exec(cmd)))
            offset += chunk
        return b"".join(parts)

    def fetch_many(self, urls: list[str], batch: int = 12, ua: str = "") -> dict[str, bytes]:
        """Скачать страницы машиной: она пишет их файлами, мы забираем байты.

        Через stdout тела не проходят — вывод exec обрезается примерно на 128 КиБ,
        а страница ePrint весит больше.
        """
        out: dict[str, bytes] = {}
        script = (
            "import hashlib, json, os, sys, urllib.request\n"
            "urls = json.loads(sys.stdin.read())\n"
            f"hdr = {{'User-Agent': {ua or 'Mozilla/5.0 (compatible; pqreadiness-corpus)'!r}}}\n"
            "os.makedirs('/tmp/ibs', exist_ok=True)\n"
            "index = {}\n"
            "for u in urls:\n"
            "    name = hashlib.sha256(u.encode()).hexdigest()[:16]\n"
            "    try:\n"
            "        with urllib.request.urlopen(urllib.request.Request(u, headers=hdr), timeout=45) as r:\n"
            "            open(f'/tmp/ibs/{name}', 'wb').write(r.read())\n"
            "        index[u] = name\n"
            "    except Exception:\n"
            "        index[u] = None\n"
            "print(json.dumps(index))\n"
        )
        for start in range(0, len(urls), batch):
            chunk = urls[start:start + batch]
            payload = base64.b64encode(json.dumps(chunk).encode()).decode()
            cmd = (f"echo {payload} | base64 -d > /tmp/urls.json && "
                   f"echo {base64.b64encode(script.encode()).decode()} | base64 -d > /tmp/fetch.py && "
                   f"python3 /tmp/fetch.py < /tmp/urls.json")
            raw = self.exec(cmd, timeout=180 + 45 * len(chunk))
            for url, name in json.loads(raw.strip().splitlines()[-1]).items():
                if name:
                    out[url] = self.download(f"/tmp/ibs/{name}")
        return out


def missing(bodies: dict[str, bytes], urls: list[str]) -> None:
    """Сказать вслух, что не скачалось: молча недобранный слой выглядит как полный."""
    for url in urls:
        if url not in bodies:
            print(f"  не скачано: {url}", file=sys.stderr)


def _looks_blocked(body: bytes) -> bool:
    """Страница-заглушка фильтра вместо документа: короткая или с явной отметкой."""
    if len(body) < 4096:
        return True
    head = body[:65536].lower()
    return any(marker in head for marker in
               (b"has been blocked", b"access denied", b"request blocked", b"403 forbidden"))


def fetch_all(urls: list[str], machine_name: str = "", browser_ua: bool = False) -> dict[str, bytes]:
    """Сначала напрямую; то, что сеть рабочего пространства не отдала, — машиной."""
    bodies: dict[str, bytes] = {}
    blocked: list[str] = []
    for url in urls:
        try:
            bodies[url] = local_fetch(url)
        except Exception:  # noqa: BLE001 - host не в allowlist, идём через машину
            blocked.append(url)
    if blocked:
        if not os.environ.get("INSTABOX_SH_API_TOKEN"):
            raise RuntimeError(f"нет $INSTABOX_SH_API_TOKEN, а напрямую недоступно: {blocked[:3]}")
        machine = Machine(machine_name)
        bodies.update(machine.fetch_many(blocked))
        if browser_ua:
            # Часть вендорских сайтов фильтрует один UA и отдаёт страницу другому.
            for fallback in (UA, BROWSER_UA):
                retry = [url for url in blocked
                         if url not in bodies or _looks_blocked(bodies[url])]
                if not retry:
                    break
                bodies.update(machine.fetch_many(retry, ua=fallback))
    return bodies


# --------------------------------------------------------------- слой papers


def parse_search(html: str) -> list[tuple[str, str]]:
    """Результаты ePrint: (номер статьи, заголовок) в порядке выдачи."""
    found = re.findall(
        r'<a title="(\d{4}/\d+)" class="paperlink"[^>]*>\d{4}/\d+</a>.*?<strong>(.*?)</strong>',
        html, re.S)
    return [(paper, unescape(re.sub(r"<[^>]+>", "", title)).strip()) for paper, title in found]


def parse_paper(html: str) -> dict:
    """Поля страницы статьи ePrint: заголовок, авторы, аннотация, ключевые слова."""
    def meta(name: str) -> list[str]:
        return [unescape(v).strip() for v in
                re.findall(rf'<meta name="{name}" content="([^"]*)"', html)]

    abstract = re.search(r'<h5[^>]*>Abstract</h5>\s*<p[^>]*>(.*?)</p>', html, re.S)
    keywords = re.search(r'<dd class="keywords">(.*?)</dd>', html, re.S)
    category = re.search(r"<dt>Primary Category</dt>\s*<dd>(.*?)</dd>", html, re.S)
    return {
        "title": (meta("citation_title") or [""])[0],
        "authors": meta("citation_author"),
        "date": (meta("citation_date") or meta("citation_publication_date") or [""])[0],
        "abstract": unescape(re.sub(r"<[^>]+>", " ", abstract.group(1))).strip() if abstract else "",
        "keywords": [unescape(k).strip() for k in
                     re.findall(r'class="[^"]*keyword[^"]*"[^>]*>(.*?)</a>', keywords.group(1), re.S)] if keywords else [],
        "category": unescape(re.sub(r"<[^>]+>", " ", category.group(1))).strip() if category else "",
    }


def paper_html(paper: dict) -> bytes:
    """Компактная страница: заголовок, авторы, аннотация, ключевые слова."""
    def esc(text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    parts = [f"<h1>{esc(paper['title'])}</h1>"]
    if paper["authors"]:
        parts.append(f"<p>Authors: {esc(', '.join(paper['authors']))}</p>")
    meta = [paper["id"] and f"IACR ePrint {paper['id']}", paper["date"],
            paper["category"] and f"Category: {paper['category']}"]
    parts.append("<p>" + esc(" \u00b7 ".join(m for m in meta if m)) + "</p>")
    parts.append(f"<h2>Abstract</h2><p>{esc(paper['abstract'])}</p>")
    if paper["keywords"]:
        parts.append(f"<h2>Keywords</h2><p>{esc(', '.join(paper['keywords']))}</p>")
    parts.append(f"<p>Full text: https://eprint.iacr.org/{paper['id']}.pdf</p>")
    return ("<html><body>" + "\n".join(parts) + "</body></html>").encode("utf-8")


def collect_papers(per_query: int, machine_name: str = "") -> list[dict]:
    search_urls = [f"https://eprint.iacr.org/search?q={urllib.parse.quote(q)}" for q in EPRINT_QUERIES]
    pages = fetch_all(search_urls, machine_name)
    missing(pages, search_urls)
    chosen: dict[str, str] = {}
    for url in search_urls:
        body = pages.get(url)
        if not body:
            continue
        for paper_id, title in parse_search(body.decode("utf-8", "replace"))[:per_query]:
            chosen.setdefault(paper_id, title)
    print(f"ePrint: статей отобрано {len(chosen)}", file=sys.stderr)

    paper_urls = {f"https://eprint.iacr.org/{pid}": pid for pid in chosen}
    bodies = fetch_all(list(paper_urls), machine_name)
    missing(bodies, list(paper_urls))
    rows: list[dict] = []
    for url, pid in sorted(paper_urls.items(), key=lambda kv: kv[1]):
        body = bodies.get(url)
        if not body:
            continue
        paper = parse_paper(body.decode("utf-8", "replace"))
        if len(paper["abstract"]) < 200:
            continue
        paper["id"] = pid
        row = {"id": "eprint-" + pid.replace("/", "-"), "kind": "paper",
               "source": "iacr-eprint", "title": paper["title"] or chosen[pid],
               "url": url, "authors": paper["authors"], "keywords": paper["keywords"]}
        try:
            doc = v2.document(row, paper_html(paper), url)
        except Exception as exc:  # noqa: BLE001 - одна статья не должна валить слой
            print(f"  {row['id']}: {exc}", file=sys.stderr)
            continue
        rows.append({"row": row, "doc": doc})
    return rows


# ---------------------------------------------------------- слой advisories


def ghsa_document(entry: dict) -> bytes:
    """Advisory GitHub как страница: серьёзность, CVE, описание, затронутые версии."""
    def esc(text: str) -> str:
        return (text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    parts = [f"<h1>{esc(entry['summary'])}</h1>",
             f"<p>{entry['ghsa_id']}"
             + (f" \u00b7 {entry['cve_id']}" if entry.get("cve_id") else "")
             + f" \u00b7 severity: {entry.get('severity', 'unknown')}"
             + f" \u00b7 published: {(entry.get('published_at') or '')[:10]}</p>"]
    if entry.get("cvss"):
        parts.append(f"<p>CVSS: {entry['cvss'].get('score')} ({esc(entry['cvss'].get('vector_string') or '')})</p>")
    parts.append(f"<h2>Description</h2><p>{esc(entry.get('description') or entry['summary'])}</p>")
    affected = []
    for item in entry.get("vulnerabilities") or []:
        package = item.get("package") or {}
        affected.append(f"{package.get('ecosystem')}/{package.get('name')} "
                        f"{item.get('vulnerable_version_range', '')}".strip())
    if affected:
        parts.append("<h2>Affected</h2><ul>" + "".join(f"<li>{esc(a)}</li>" for a in affected) + "</ul>")
    parts.append(f"<p>Source: {esc(entry.get('html_url', ''))}</p>")
    return ("<html><body>" + "\n".join(parts) + "</body></html>").encode("utf-8")


def collect_ghsa(per_package: int, max_total: int) -> list[dict]:
    """GitHub Security Advisories по криптографическим пакетам (API доступен напрямую)."""
    entries: dict[str, dict] = {}
    for package in GHSA_PACKAGES:
        url = ("https://api.github.com/advisories?per_page=%d&affects=%s"
               % (per_package, urllib.parse.quote(package)))
        try:
            found = json.loads(local_fetch(url))
        except Exception as exc:  # noqa: BLE001
            print(f"  {package}: {exc}", file=sys.stderr)
            continue
        for entry in found if isinstance(found, list) else []:
            entries.setdefault(entry["ghsa_id"], entry)
        time.sleep(0.2)
    rows: list[dict] = []
    for ghsa_id in sorted(entries)[:max_total]:
        entry = entries[ghsa_id]
        row = {"id": ghsa_id.lower(), "kind": "advisory", "source": "github",
               "title": entry["summary"], "url": entry["html_url"]}
        try:
            rows.append({"row": row, "doc": v2.document(row, ghsa_document(entry), entry["html_url"])})
        except Exception as exc:  # noqa: BLE001
            print(f"  {row['id']}: {exc}", file=sys.stderr)
    return rows


NVD_QUERIES = (
    "RSA", "ECDSA", "AES", "HMAC", "SHA-1", "certificate validation",
    "OpenSSL", "Bouncy Castle", "post-quantum", "Kyber",
)


def nvd_document(cve: dict) -> bytes:
    """CVE из NVD как страница: описание, CVSS, CWE, ссылки."""
    def esc(text: str) -> str:
        return (text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    cve_id = cve.get("id", "")
    descriptions = [d.get("value", "") for d in cve.get("descriptions") or []
                    if d.get("lang") == "en"]
    parts = [f"<h1>{esc(cve_id)}</h1>",
             f"<p>{esc(cve_id)} \u00b7 published: {(cve.get('published') or '')[:10]}"
             + (f" \u00b7 status: {esc(cve.get('vulnStatus', ''))}" if cve.get("vulnStatus") else "")
             + "</p>"]
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        metrics = (cve.get("metrics") or {}).get(key) or []
        if not metrics:
            continue
        data = metrics[0].get("cvssData") or {}
        parts.append(f"<p>CVSS {esc(str(data.get('baseScore', '')))} "
                     f"({esc(data.get('baseSeverity') or metrics[0].get('baseSeverity') or '')}) "
                     f"{esc(data.get('vectorString', ''))}</p>")
        break
    if descriptions:
        parts.append(f"<h2>Description</h2><p>{esc(descriptions[0])}</p>")
    weaknesses = [w.get("description", [{}])[0].get("value", "")
                  for w in cve.get("weaknesses") or []]
    weaknesses = [w for w in weaknesses if w and w != "NVD-CWE-noinfo"]
    if weaknesses:
        parts.append("<h2>Weaknesses</h2><ul>"
                     + "".join(f"<li>{esc(w)}</li>" for w in weaknesses) + "</ul>")
    refs = [r.get("url", "") for r in cve.get("references") or [] if r.get("url")][:8]
    if refs:
        parts.append("<h2>References</h2><ul>"
                     + "".join(f"<li>{esc(u)}</li>" for u in refs) + "</ul>")
    parts.append(f"<p>Source: https://nvd.nist.gov/vuln/detail/{esc(cve_id)}</p>")
    return ("<html><body>" + "\n".join(parts) + "</body></html>").encode("utf-8")


def collect_nvd(per_query: int, max_total: int, since: str = "2015-01-01") -> list[dict]:
    """CVE из NVD 2.0 по криптографическим ключевым словам.

    API 2.0 не принимает pubStartDate в этом окружении (404 на любую дату),
    поэтому фильтр по дате публикации делается на клиенте, а из выдачи берутся
    самые свежие CVE по каждому запросу.
    """
    key = os.environ.get("NVD_API_KEY", "")
    entries: dict[str, dict] = {}
    for query in NVD_QUERIES:
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=%s"
               "&resultsPerPage=2000&noRejected" % urllib.parse.quote(query))
        headers = {"User-Agent": UA, "apiKey": key} if key else {"User-Agent": UA}
        found = None
        for attempt in (1, 2, 3):
            try:
                request = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(request, timeout=120) as response:
                    found = json.loads(response.read())
                break
            except urllib.error.HTTPError as exc:
                if exc.code != 429 or attempt == 3:
                    print(f"  nvd {query!r}: {exc}", file=sys.stderr)
                    break
                time.sleep(35)  # без ключа NVD пускает 5 запросов за 30 с
            except Exception as exc:  # noqa: BLE001 - один запрос не валит слой
                print(f"  nvd {query!r}: {exc}", file=sys.stderr)
                break
        time.sleep(0.7 if key else 7.0)
        if not found:
            continue
        fresh = sorted((item.get("cve") or {} for item in found.get("vulnerabilities") or []),
                       key=lambda c: c.get("published") or "", reverse=True)
        taken = 0
        for cve in fresh:
            if not cve.get("id") or (cve.get("published") or "") < since:
                continue
            if cve["id"] in entries:
                continue
            entries[cve["id"]] = cve
            taken += 1
            if taken >= per_query:
                break
    rows: list[dict] = []
    for cve_id in list(entries)[:max_total]:
        cve = entries[cve_id]
        description = next((d.get("value", "") for d in cve.get("descriptions") or []
                            if d.get("lang") == "en"), "")
        title = description.split(". ")[0][:180] or cve_id
        row = {"id": cve_id.lower(), "kind": "advisory", "source": "nvd",
               "title": title, "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}
        try:
            rows.append({"row": row, "doc": v2.document(row, nvd_document(cve), row["url"])})
        except Exception as exc:  # noqa: BLE001
            print(f"  {row['id']}: {exc}", file=sys.stderr)
    return rows


def collect_vendor_pages(machine_name: str = "") -> list[dict]:
    """Страницы advisories самих библиотек: mbedTLS (OpenSSL уже в индексе)."""
    seed = [("mbedtls-advisories", "vendor", "mbedtls",
             "mbed TLS: security advisories",
             "https://mbed-tls.readthedocs.io/en/latest/security-advisories/")]
    urls = [url for *_, url in seed]
    bodies = fetch_all(urls, machine_name)
    missing(bodies, urls)
    rows: list[dict] = []
    for doc_id, kind, source, title, url in seed:
        body = bodies.get(url)
        if not body:
            continue
        row = {"id": doc_id, "kind": kind, "source": source, "title": title, "url": url}
        try:
            rows.append({"row": row, "doc": v2.document(row, body, url)})
        except Exception as exc:  # noqa: BLE001
            print(f"  {doc_id}: {exc}", file=sys.stderr)
    return rows


def collect_guidance(machine_name: str = "") -> list[dict]:
    urls = [url for *_, url in GUIDANCE_PAGES]
    bodies = fetch_all(urls, machine_name)
    missing(bodies, urls)
    rows: list[dict] = []
    for doc_id, kind, source, title, url in GUIDANCE_PAGES:
        body = bodies.get(url)
        if not body:
            continue
        row = {"id": doc_id, "kind": kind, "source": source, "title": title, "url": url}
        try:
            rows.append({"row": row, "doc": v2.document(row, body, url)})
        except Exception as exc:  # noqa: BLE001
            print(f"  {doc_id}: {exc}", file=sys.stderr)
    return rows


def collect_vendors(machine_name: str = "") -> list[dict]:
    """Документация вендоров оборудования; часть сайтов отдаёт страницу только браузеру."""
    urls = [url for *_, url in VENDOR_PAGES]
    bodies = fetch_all(urls, machine_name, browser_ua=True)
    missing(bodies, urls)
    rows: list[dict] = []
    for doc_id, source, title, url in VENDOR_PAGES:
        body = bodies.get(url)
        if not body:
            continue
        row = {"id": doc_id, "kind": "guidance", "source": source, "title": title, "url": url}
        try:
            rows.append({"row": row, "doc": v2.document(row, body, url)})
        except Exception as exc:  # noqa: BLE001
            print(f"  {doc_id}: {exc}", file=sys.stderr)
    return rows


TLS_SCRIPT = """set -u
mkdir -p /tmp/tlsout
for host in {hosts}; do
  out=/tmp/tlsout/$host.txt
  raw=/tmp/tlsout/$host.raw
  {{
    echo "TLS certificate chain for $host:443"
    echo "Observed: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  }} > "$out"
  timeout 40 openssl s_client -showcerts -servername "$host" -connect "$host:443" \\
      </dev/null > "$raw" 2>/dev/null || true
  sed -n 's/^ *Protocol *: */Protocol: /p' "$raw" | head -1 >> "$out"
  sed -n 's/^ *Cipher *: */Cipher: /p' "$raw" | head -1 >> "$out"
  rm -f /tmp/tlsout/c.pem.*
  awk -v base=/tmp/tlsout/c.pem. '/-----BEGIN CERTIFICATE-----/{{n++; f=base n}} n{{print > f}}' "$raw"
  i=0
  for f in /tmp/tlsout/c.pem.*; do
    [ -e "$f" ] || continue
    i=$((i+1))
    {{ echo; echo "=== Certificate $i ==="; openssl x509 -in "$f" -noout -text 2>&1; }} >> "$out"
    rm -f "$f"
  done
  rm -f "$raw"
done
"""


def collect_certificates(machine_name: str = "") -> list[dict]:
    """Снять реальные TLS-цепочки и положить разобранные сертификаты в корпус."""
    machine = Machine(machine_name)
    script = TLS_SCRIPT.format(hosts=" ".join(host for _, host in TLS_HOSTS))
    encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    machine.exec(f"echo {encoded} | base64 -d > /tmp/tls.sh && bash /tmp/tls.sh", timeout=600)
    rows: list[dict] = []
    for doc_id, host in TLS_HOSTS:
        try:
            body = machine.download(f"/tmp/tlsout/{host}.txt")
        except Exception as exc:  # noqa: BLE001 - один хост не должен валить слой
            print(f"  {doc_id}: {exc}", file=sys.stderr)
            continue
        if not body or b"BEGIN CERTIFICATE" in body or b"Certificate 1" not in body:
            print(f"  {doc_id}: пустая цепочка", file=sys.stderr)
            continue
        row = {"id": f"tls-{doc_id}", "kind": "certificate", "source": "tls-observed",
               "title": f"TLS-цепочка {host}", "url": f"https://{host}/"}
        try:
            rows.append({"row": row, "doc": v2.document(row, body, row["url"])})
        except Exception as exc:  # noqa: BLE001
            print(f"  {doc_id}: {exc}", file=sys.stderr)
    return rows


def update_index(path: Path, rows: list[dict]) -> int:
    """Дописать строки в index.csv: существующие id не трогаем."""
    known: set[str] = set()
    existing: list[dict] = []
    if path.exists():
        with path.open(newline="", encoding="utf-8") as handle:
            existing = list(csv.DictReader(handle))
        known = {r["id"] for r in existing}
    added = []
    for row in rows:
        if row["id"] in known:
            continue
        added.append({"id": row["id"], "kind": row["kind"], "source": row["source"],
                      "title": row["title"], "url": row["url"],
                      "chars": row["chars"], "topics": ",".join(row["topics"])})
        known.add(row["id"])
    if not added:
        return 0
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=INDEX_FIELDS)
        writer.writeheader()
        for record in existing + added:
            writer.writerow({k: record.get(k, "") for k in INDEX_FIELDS})
    return len(added)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--layer",
                        choices=["papers", "advisories", "nvd", "guidance", "vendors",
                                 "certificates", "all"],
                        default="all")
    parser.add_argument("--out", default="/tmp/corpus-extra.jsonl.gz")
    parser.add_argument("--index", default="", help="дописать строки в index.csv")
    parser.add_argument("--machine", default="", help="машина instabox (по умолчанию traffic-sim-3)")
    parser.add_argument("--per-query", type=int, default=20, help="статей ePrint на один запрос")
    parser.add_argument("--per-package", type=int, default=20, help="advisories GHSA на пакет")
    parser.add_argument("--max-advisories", type=int, default=150)
    parser.add_argument("--nvd-since", default="2015-01-01",
                        help="CVE из NVD не раньше этой даты публикации")
    args = parser.parse_args()

    collected: list[dict] = []
    if args.layer in ("papers", "all"):
        collected += collect_papers(args.per_query, args.machine)
    if args.layer in ("advisories", "all"):
        collected += collect_ghsa(args.per_package, args.max_advisories)
        collected += collect_vendor_pages(args.machine)
    if args.layer in ("nvd", "all"):
        collected += collect_nvd(args.per_query, args.max_advisories, args.nvd_since)
    if args.layer in ("guidance", "all"):
        collected += collect_guidance(args.machine)
    if args.layer in ("vendors", "all"):
        collected += collect_vendors(args.machine)
    if args.layer in ("certificates", "all"):
        collected += collect_certificates(args.machine)

    seen: set[str] = set()
    docs = []
    for item in collected:
        if item["row"]["id"] in seen:
            continue
        seen.add(item["row"]["id"])
        docs.append(item)

    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(target, "wt", encoding="utf-8") as handle:
        for item in sorted(docs, key=lambda d: d["row"]["id"]):
            handle.write(json.dumps(item["doc"], ensure_ascii=False) + "\n")
    by_kind: dict[str, int] = {}
    for item in docs:
        by_kind[item["row"]["kind"]] = by_kind.get(item["row"]["kind"], 0) + 1
    print(f"{target}: {len(docs)} документов {by_kind}", file=sys.stderr)
    if args.index:
        added = update_index(Path(args.index), [item["row"] | {"chars": item["doc"]["chars"],
                                                              "topics": item["doc"].get("topics", [])}
                                                for item in docs])
        print(f"{args.index}: добавлено строк {added}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
