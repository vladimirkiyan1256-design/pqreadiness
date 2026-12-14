from __future__ import annotations

import gzip
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

from .bankdata import _cache_dir

USER_AGENT = "pqreadiness/1.0 (crypto readiness scanner; +https://github.com/)"
TIMEOUT = 15
MAX_BYTES = 3_000_000
MAX_TEXT = 200_000
DEFAULT_TTL_DAYS = 30

SKIP_TAGS = {"script", "style", "noscript", "svg", "head", "template", "iframe"}
BLOCK_MARKERS = ("just a moment", "attention required", "access denied",
                 "enable javascript and cookies", "captcha")
HTML_TYPES = ("text/html", "application/xhtml", "text/plain", "text/xml")
MIN_TEXT = 200


@dataclass
class Page:
    url: str
    status: str          # ok | blocked | unsupported | error
    http: int
    title: str
    text: str
    fetched_at: str
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def as_dict(self) -> dict:
        return asdict(self)


class _Text(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in SKIP_TAGS:
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag in {"p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "section",
                     "article", "td", "th"}:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in SKIP_TAGS and self._skip:
            self._skip -= 1
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            self.parts.append(data)

    def text(self, limit: int = MAX_TEXT) -> str:
        raw = " ".join("".join(self.parts).split())
        return raw[:limit]


def extract(html_text: str) -> tuple[str, str]:
    parser = _Text()
    parser.feed(html_text)
    parser.close()
    return " ".join(parser.title.split()), parser.text()


def _decode(body: bytes, content_type: str) -> str:
    charset = "utf-8"
    if "charset=" in content_type:
        charset = content_type.split("charset=")[-1].split(";")[0].strip("\"' ")
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def fetch(url: str, *, timeout: float = TIMEOUT) -> Page:
    """Fetch one URL and reduce it to plain text. Never executes page content."""
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    request = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Language": "en;q=0.8,ru;q=0.6",
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            http = response.status
            content_type = (response.headers.get("Content-Type") or "").lower()
            mitigated = response.headers.get("cf-mitigated") or ""
            body = response.read(MAX_BYTES)
    except urllib.error.HTTPError as exc:
        detail = exc.headers.get("cf-mitigated") if exc.headers else None
        status = "blocked" if (exc.code in {401, 403, 429, 503} or detail) else "error"
        return Page(url, status, exc.code, "", "", stamp, f"HTTP {exc.code}")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return Page(url, "error", 0, "", "", stamp, str(reason)[:200])

    if content_type and not any(kind in content_type for kind in HTML_TYPES):
        return Page(url, "unsupported", http, "", "", stamp, content_type.split(";")[0])

    title, text = extract(_decode(body, content_type))
    lowered = (title + " " + text[:400]).lower()
    if mitigated or any(marker in lowered for marker in BLOCK_MARKERS):
        return Page(url, "blocked", http, title, "", stamp, "challenge page")
    if http >= 400:
        return Page(url, "error", http, title, "", stamp, f"HTTP {http}")
    if len(text.strip()) < MIN_TEXT:
        # a JS shell renders to nothing: the page is not usable as text
        return Page(url, "blocked", http, title, "", stamp, "no server-rendered text")
    return Page(url, "ok", http, title, text, stamp)


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
NVD_PAUSE = 7.0
RETRYABLE = frozenset({"error", "ratelimited"})


def fetch_nvd(cve_id: str, *, timeout: float = TIMEOUT, attempts: int = 3) -> Page:
    """CVE record through the NVD 2.0 API: the web page itself is a JS shell."""
    page = fetch_nvd_once(cve_id, timeout=timeout)
    for attempt in range(1, attempts):
        if page.status != "ratelimited":
            break
        time.sleep(NVD_PAUSE * attempt)
        page = fetch_nvd_once(cve_id, timeout=timeout)
    return page


def fetch_nvd_once(cve_id: str, *, timeout: float = TIMEOUT) -> Page:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    page_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    query = urllib.parse.urlencode({"cveId": cve_id})
    request = urllib.request.Request(f"{NVD_API}?{query}", headers={
        "User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read(MAX_BYTES).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code in {429, 503}:
            return Page(page_url, "ratelimited", exc.code, "", "", stamp,
                        f"HTTP {exc.code}; retry later or set PQREADINESS_NVD_KEY")
        status = "blocked" if exc.code in {401, 403} else "error"
        return Page(page_url, status, exc.code, "", "", stamp, f"HTTP {exc.code}")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return Page(page_url, "error", 0, "", "", stamp, str(reason)[:200])
    records = payload.get("vulnerabilities") or []
    if not records:
        return Page(page_url, "error", 200, "", "", stamp, "not in the NVD API")
    cve = records[0].get("cve") or {}
    description = " ".join(item.get("value", "") for item in cve.get("descriptions") or []
                           if item.get("lang", "en") == "en")
    cwes = sorted({value.get("value", "") for weakness in cve.get("weaknesses") or []
                   for value in weakness.get("description") or []
                   if str(value.get("value", "")).upper().startswith("CWE-")})
    metrics = cve.get("metrics") or {}
    score = ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            score = str((entries[0].get("cvssData") or {}).get("baseScore", ""))
            break
    text = " ".join(part for part in (
        f"{cve.get('id', cve_id)}: {description}",
        f"Weaknesses: {' '.join(cwes)}." if cwes else "",
        f"Base score: {score}." if score else "",
    ) if part)
    if not text.strip():
        return Page(page_url, "unsupported", 200, "", "", stamp, "empty CVE record")
    return Page(page_url, "ok", 200, cve.get("id", cve_id), text, stamp)


def page_dir() -> Path:
    return _cache_dir() / "pages"


class PageCache:
    """Plain-text copies of linked pages, keyed by URL, with a TTL."""

    def __init__(self, root: Path | None = None, ttl_days: int = DEFAULT_TTL_DAYS) -> None:
        self.root = root or page_dir()
        self.ttl_days = ttl_days

    def _path(self, url: str) -> Path:
        return self.root / (hashlib.sha1(url.encode(), usedforsecurity=False).hexdigest() + ".json")

    def _index(self) -> Path:
        return self.root / "index.json"

    def get(self, url: str) -> Page | None:
        path = self._path(url)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            page = Page(**payload)
        except (OSError, ValueError, TypeError):
            return None
        if page.status in RETRYABLE or (page.status == "blocked" and not page.text.strip()):
            # a rate limit, a JS shell or a transport error is not worth keeping
            return None
        if self.ttl_days and page.fetched_at:
            age = time.time() - datetime.strptime(
                page.fetched_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
            if age > self.ttl_days * 86400:
                return None
        return page

    def put(self, page: Page) -> None:
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            self._path(page.url).write_text(
                json.dumps(page.as_dict(), ensure_ascii=False), encoding="utf-8")
            self._index().write_text(
                json.dumps({"count": self.count()}), encoding="utf-8")
        except OSError:
            pass

    def count(self) -> int:
        try:
            return sum(1 for _ in self.root.glob("*.json")) - (
                1 if self._index().exists() else 0)
        except OSError:
            return 0

    def version(self) -> str:
        try:
            stat = self._index().stat()
            return f"{stat.st_size}:{stat.st_mtime_ns}"
        except OSError:
            return "0"

    def text(self, url: str) -> str:
        page = self.get(url)
        return page.text if page and page.ok else ""


def import_pages(path: Path, cache: PageCache) -> int:
    """Store already-retrieved page texts (JSON list of {url,title,text}) in the page cache."""
    path = Path(path)
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            payload = json.load(handle)
    else:
        payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, dict):
        payload = payload.get("pages", [payload])
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stored = 0
    for item in payload:
        url = (item.get("url") or "").strip()
        if not url:
            continue
        cache.put(Page(url, "ok", 200, item.get("title") or "",
                       item.get("text") or "", stamp, item.get("detail") or "imported"))
        stored += 1
    return stored


def fetch_one(url: str, cache: PageCache) -> Page:
    page = cache.get(url) or fetch_one_url(url)
    cache.put(page)
    return page


def fetch_one_url(url: str) -> Page:
    """NVD detail pages are JS shells; the API returns the record as text."""
    host = urllib.parse.urlparse(url).netloc.lower()
    if host.endswith("nvd.nist.gov") and "/vuln/detail/" in url:
        match = CVE_ID_RE.search(url)
        if match:
            return fetch_nvd(match.group(0).upper())
    return fetch(url)


def harvest(urls: list[str], cache: PageCache, *, delay: float = 0.5,
            refresh: bool = False, limit: int | None = None,
            report=None) -> dict[str, int]:
    """Fetch pages for the given URLs, reusing the cache. Returns per-status counts."""
    counts = {"ok": 0, "cached": 0, "blocked": 0, "unsupported": 0, "error": 0,
              "ratelimited": 0}
    unique = list(dict.fromkeys(url for url in urls if url))
    if limit is not None:
        unique = unique[:limit]
    for position, url in enumerate(unique, 1):
        if not refresh:
            page = cache.get(url)
            if page is not None:
                counts["cached" if page.ok else page.status if page.status in counts
                       else "error"] += 1
                if report:
                    report(position, len(unique), url, page.status)
                continue
        page = fetch_one_url(unescape(url))
        if page.status not in {"error", "ratelimited"}:
            cache.put(page)
        counts[page.status if page.status in counts else "error"] += 1
        if report:
            report(position, len(unique), url, page.status)
        if delay and page.status != "cached":
            time.sleep(delay)
    counts["total"] = len(unique)
    return counts
