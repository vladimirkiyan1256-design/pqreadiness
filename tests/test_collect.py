import csv
import json
from datetime import datetime, timedelta, timezone

import pytest

from pqreadiness.bankdata import BankDataset, PageLookup
from pqreadiness.collect import Page, PageCache, extract, fetch, harvest, import_pages

HTML = """<html><head><title>Advisory 42</title>
<style>.x{color:red}</style><script>alert(1)</script></head>
<body><h1>Advisory</h1><p>Server accepts &amp; allows SSL 3.0.</p>
<nav>menu</nav></body></html>"""


def page(url, text="ok text", status="ok"):
    return Page(url, status, 200, "t", text, "2026-12-04T00:00:00Z")


def test_extract_drops_scripts_and_styles():
    title, text = extract(HTML)
    assert title == "Advisory 42"
    assert "allows SSL 3.0" in text
    assert "alert(1)" not in text and "color:red" not in text


def test_extract_unescapes_entities():
    _, text = extract("<p>RSA &lt; 2048</p>")
    assert "RSA < 2048" in text


def test_page_cache_roundtrip(tmp_path):
    cache = PageCache(tmp_path)
    cache.put(page("https://example.org/a"))
    assert cache.get("https://example.org/a").text == "ok text"
    assert cache.count() == 1
    assert cache.get("https://example.org/missing") is None


def test_page_cache_ttl_expires(tmp_path):
    cache = PageCache(tmp_path, ttl_days=1)
    old = Page("https://example.org/old", "ok", 200, "t", "x",
               (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    cache.put(old)
    assert cache.get("https://example.org/old") is None


def test_challenge_page_is_reported_as_blocked(monkeypatch):
    class Response:
        status = 200
        headers = {"Content-Type": "text/html"}

        def read(self, _limit):
            return "<html><title>Just a moment...</title></html>".encode()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: Response())
    assert fetch("https://example.org/x").status == "blocked"


def test_harvest_reuses_cache(tmp_path, monkeypatch):
    cache = PageCache(tmp_path)
    cache.put(page("https://example.org/one"))
    monkeypatch.setattr("pqreadiness.collect.fetch", lambda url: pytest.fail("fetched twice"))
    counts = harvest(["https://example.org/one"], cache, delay=0)
    assert counts["cached"] == 1 and counts["total"] == 1


def write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


REGULATOR_HEADER = ["id", "date", "year", "category", "sector_reach", "title", "vendor",
                    "product", "score", "severity", "description", "url", "in_prev_report"]


def test_imported_page_text_feeds_matching(tmp_path, monkeypatch):
    monkeypatch.setenv("PQREADINESS_CACHE", str(tmp_path / "cache"))
    data = tmp_path / "extracted" / "data"
    data.mkdir(parents=True)
    write_csv(data / "bankfin-regulators-2024-2026.csv", REGULATOR_HEADER, [
        ["NYDFS-2024-1", "2024-05-01", "2024", "enforcement", "direct",
         "Consent order on weak protections", "acme", "bank", "0", "high",
         "Insufficient protections for customer data",
         "https://www.dfs.ny.gov/orders/1", "0"],
    ])
    plain = BankDataset.open(tmp_path / "extracted")
    assert not plain._matches("tls1"), "record must not match before the page is cached"

    pages = tmp_path / "pages.json"
    pages.write_text(json.dumps([{"url": "https://www.dfs.ny.gov/orders/1",
                                  "title": "Consent order",
                                  "text": "The bank left TLS 1.0 enabled on its gateway."}]),
                     encoding="utf-8")
    cache = PageCache()
    assert import_pages(pages, cache) == 1

    enriched = BankDataset.open(tmp_path / "extracted", pages=PageLookup(cache))
    matched = enriched._matches("tls1")
    assert [ref.id for ref in matched] == ["NYDFS-2024-1"]


def test_js_shell_page_is_not_ok(monkeypatch):
    class Response:
        status = 200
        headers = {"Content-Type": "text/html"}

        def read(self, _limit):
            return b"<html><head><title>NVD - Home</title></head><body><app-root></app-root></body></html>"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: Response())
    page = fetch("https://nvd.nist.gov/vuln/detail/CVE-2024-0001")
    assert page.status == "blocked"
    assert "no server-rendered text" in page.detail


def test_nvd_api_record_becomes_text(monkeypatch):
    payload = {"vulnerabilities": [{"cve": {
        "id": "CVE-2024-0001",
        "descriptions": [{"lang": "en", "value": "Gateway verifies signatures with SHA-1."}],
        "weaknesses": [{"description": [{"value": "CWE-327"}]}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]},
    }}]}

    class Response:
        status = 200
        headers = {"Content-Type": "application/json"}

        def read(self, _limit):
            return json.dumps(payload).encode()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    seen = {}

    def fake_urlopen(request, timeout=0):
        seen["url"] = request.full_url
        return Response()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    from pqreadiness.collect import fetch_one_url

    page = fetch_one_url("https://nvd.nist.gov/vuln/detail/CVE-2024-0001")
    assert "cveId=CVE-2024-0001" in seen["url"]
    assert page.status == "ok"
    assert "SHA-1" in page.text and "CWE-327" in page.text and "7.5" in page.text


def test_nvd_api_empty_record_is_not_ok(monkeypatch):
    class Response:
        status = 200
        headers = {"Content-Type": "application/json"}

        def read(self, _limit):
            return json.dumps({"vulnerabilities": []}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: Response())
    from pqreadiness.collect import fetch_one_url

    assert fetch_one_url("https://nvd.nist.gov/vuln/detail/CVE-2024-9999").status == "error"


def test_import_pages_reads_gzip(tmp_path):
    import gzip

    pages = tmp_path / "pages.json.gz"
    with gzip.open(pages, "wt", encoding="utf-8") as handle:
        json.dump([{"url": "https://www.rfc-editor.org/rfc/rfc8996.txt",
                    "title": "Deprecating TLS 1.0 and TLS 1.1",
                    "text": "TLS 1.0 and TLS 1.1 are deprecated."}], handle)
    cache = PageCache()
    assert import_pages(pages, cache) == 1
    page = cache.get("https://www.rfc-editor.org/rfc/rfc8996.txt")
    assert page is not None and page.ok and "deprecated" in page.text
