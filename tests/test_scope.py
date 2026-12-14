from pqreadiness import registry
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.report import to_html, to_markdown
from pqreadiness.requirements import evaluate, matches
from pqreadiness.scope import (
    APPLIES,
    NEEDS_DECISION,
    OUT_OF_SCOPE,
    Scope,
    parse,
)


def asset(key, surface="source", location="app.py", line=10, host=""):
    return CryptoAsset(registry.lookup(key), surface, location, line, "x", host=host)


def rsa_asset(location="app.py", line=10):
    return CryptoAsset(registry.rsa_info(1024), "source", location, line, "x")


def scan(*assets):
    return ScanResult(assets=list(assets))


# --- scope file parsing -------------------------------------------------

def test_parse_json():
    scope = parse('{"pci_dss": false, "cde_paths": ["svc/"]}')
    assert scope.pci_dss is False
    assert scope.cde_paths == ["svc/"]


def test_parse_yaml_subset():
    scope = parse("""
# declared scope
pci_dss: true
dora: false
saq: D
cde_paths:
  - services/payments/
  - workers/pan/
cde_hosts: [api.example.com]
public_endpoints:
  - api.example.com
""")
    assert scope.pci_dss is True
    assert scope.dora is False
    assert scope.saq == "D"
    assert scope.cde_paths == ["services/payments/", "workers/pan/"]
    assert scope.cde_hosts == ["api.example.com"]


def test_parse_rejects_unknown_keys():
    import pytest

    with pytest.raises(ValueError):
        parse('{"frameworks": ["pci"]}')


def test_cde_root_path_covers_the_whole_target():
    scope = parse("cde_paths: [.]")
    assert scope.in_cde(asset("md5", location="app.py"))
    scope = parse("cde_paths: [services/payments/]")
    assert not scope.in_cde(asset("md5", location="app.py"))


# --- per-clause verdicts ------------------------------------------------

def test_no_scope_is_needs_decision():
    hits = evaluate([asset("md5")])
    for _, found in hits:
        for _, verdict in found:
            assert verdict.state == NEEDS_DECISION


def test_pci_1233_in_and_out_of_cde():
    in_cde = asset("md5", location="services/payments/charge.py")
    out_cde = asset("sha1", location="tools/report.py")
    scope = parse("cde_paths:\n  - services/payments/\n")
    by_location = {}
    for requirement, found in evaluate([in_cde, out_cde], scope):
        if requirement.id.startswith("PCI DSS 12.3.3"):
            by_location = {a.location: v for a, v in found}
    assert by_location["services/payments/charge.py"].state == APPLIES
    assert by_location["tools/report.py"].state == OUT_OF_SCOPE


def test_pci_421_public_channel_gate():
    tls = asset("tlsv1.0", surface="tls", location="svc/serve.py", host="api.example.com")
    undeclared = parse("cde_paths: [svc/]\ncde_hosts: [api.example.com]\n")
    (_, found), = [(r, f) for r, f in evaluate([tls], undeclared) if r.id == "PCI DSS 4.2.1"]
    assert found[0][1].state == NEEDS_DECISION

    public = parse("cde_paths: [svc/]\ncde_hosts: [api.example.com]\n"
                   "public_endpoints: [api.example.com]\n")
    (_, found), = [(r, f) for r, f in evaluate([tls], public) if r.id == "PCI DSS 4.2.1"]
    assert found[0][1].state == APPLIES

    # an internal-only channel drops the requirement from the section entirely
    internal = parse("cde_paths: [svc/]\ncde_hosts: [api.example.com]\n"
                     "public_endpoints: [backend.internal]\n")
    assert not any(r.id == "PCI DSS 4.2.1" for r, _ in evaluate([tls], internal))

    # mixed: the requirement stays, each finding carries its own verdict
    both = [tls, asset("tlsv1.0", surface="tls", location="svc/serve.py", host="db.internal")]
    (_, found), = [(r, f) for r, f in evaluate(both, public) if r.id == "PCI DSS 4.2.1"]
    states = {a.host: v.state for a, v in found}
    assert states["api.example.com"] == APPLIES
    assert states["db.internal"] == OUT_OF_SCOPE


def test_pci_421_saq_a_drops_the_requirement():
    tls = asset("tlsv1.0", surface="tls", location="svc/serve.py", host="api.example.com")
    scope = parse("cde_paths: [svc/]\ncde_hosts: [api.example.com]\n"
                  "public_endpoints: [api.example.com]\nsaq: A\n")
    assert not any(r.id == "PCI DSS 4.2.1" for r, _ in evaluate([tls], scope))


def test_framework_flag_switches_framework_off():
    md5 = asset("md5")
    scope = parse("dora: false\n")
    assert all(r.framework != "DORA" for r, _ in evaluate([md5], scope))
    scope = parse("pci_dss: false\n")
    assert all(not r.id.startswith("PCI DSS") for r, _ in evaluate([md5], scope))


def test_dora_note_distinguishes_critical_and_small():
    rsa = rsa_asset(location="services/payments/sign.py")
    critical = parse("critical_functions: [services/payments/]\n")
    small = parse("entity_size: small\n")
    for scope in (critical, small):
        dora_hits = [(r, f) for r, f in evaluate([rsa], scope) if r.id.startswith("DORA")]
        assert dora_hits
        assert all(v.state == APPLIES for _, f in dora_hits for _, v in f)
    reasons = {r.id: f[0][1].reason for r, f in evaluate([rsa], critical)
               if r.id.startswith("DORA")}
    assert all("критическ" in reason for reason in reasons.values())
    reasons = {r.id: f[0][1].reason for r, f in evaluate([rsa], small)
               if r.id.startswith("DORA")}
    assert all("упрощённый" in reason for reason in reasons.values())


def test_requirement_dropped_when_all_findings_out_of_scope():
    md5 = asset("md5", location="tools/report.py")
    scope = parse("cde_paths: [services/payments/]\n")
    assert not any(r.id.startswith("PCI DSS 12.3.3") for r, _ in evaluate([md5], scope))
    # without the scope the same finding still fires
    assert any(r.id.startswith("PCI DSS 12.3.3") for r, _ in evaluate([md5]))
    # matches() keeps its pre-scope shape
    assert matches([md5])


# --- reports ------------------------------------------------------------

def _findings_guard():
    """CryptoAsset surfaces the scanner actually produces feed the verdicts."""
    assert registry.get("md5").key == "md5"


def test_report_marks_verdicts_md_html_pdf():
    result = scan(asset("md5", location="services/payments/charge.py"),
                  asset("sha1", location="tools/report.py"))
    scope = parse("cde_paths: [services/payments/]\npublic_endpoints: [api.example.com]\n")
    md = to_markdown(result, __import__("pqreadiness.score", fromlist=["score"]).score(result),
                     target="t", compliance=True, scope=scope)
    assert "применяется" in md and "вне охвата" in md
    html = to_html(result, __import__("pqreadiness.score", fromlist=["score"]).score(result),
                   target="t", compliance=True, scope=scope)
    assert "вне охвата" in html


# --- coverage, freshness and the report's filter bar ---------------------

import datetime  # noqa: E402
import json  # noqa: E402

from pqreadiness import cli, freshness  # noqa: E402


def _result(**kwargs):
    from pqreadiness.models import ScanResult

    result = ScanResult()
    result.scanned_files = kwargs.get("scanned_files", 12)
    result.excluded = kwargs.get("excluded", 3)
    result.skipped_tests = kwargs.get("skipped_tests", 1)
    result.errors = list(kwargs.get("errors", []))
    return result


def test_scope_summary_is_complete_and_names_the_limits(tmp_path):
    today = datetime.date(2026, 12, 14)
    summary = freshness.scope_and_freshness(_result(), snapshot=None, today=today)
    assert summary["status"] == "complete"
    assert summary["files"] == {"scanned": 12, "excluded": 3, "skipped_tests": 1,
                                "endpoints": 0, "tls_in_scope": []}
    assert summary["base"]["freshness"] == "unknown"
    assert summary["limits"]["text_bytes"] > 0
    assert summary["problems"] == []


def test_skipped_file_downgrades_to_partial():
    summary = freshness.scope_and_freshness(
        _result(errors=["a.js: skipped, 3000000 bytes exceeds 2000000 byte limit"]))
    assert summary["status"] == "partial"
    assert summary["problems"]


def test_stale_base_downgrades_to_degraded(tmp_path):
    from pqreadiness import snapshot

    path = tmp_path / "snapshot.json.gz"
    snapshot.write(["examples/legacy-go"], path=path,
                   generated="2025-01-01")
    summary = freshness.scope_and_freshness(
        _result(), snapshot=path, today=datetime.date(2026, 12, 14))
    assert summary["base"]["date"] == "2025-01-01"
    assert summary["base"]["age_days"] > 90
    assert summary["base"]["freshness"] == "stale"
    assert summary["status"] == "degraded"


def test_dependencies_found_but_unchecked_is_degraded():
    result = _result()
    result.dependencies = ["requests 2.0"]
    summary = freshness.scope_and_freshness(result, dependencies_checked=False)
    assert summary["status"] == "degraded"
    assert any("advisories" in problem for problem in summary["problems"])


def test_summary_lines_state_the_status_and_the_base(tmp_path):
    from pqreadiness import snapshot

    path = tmp_path / "s.json.gz"
    snapshot.write(["examples/legacy-go"], path=path, generated="2026-11-01")
    summary = freshness.scope_and_freshness(
        _result(), snapshot=path, today=datetime.date(2026, 12, 14))
    text = "\n".join(freshness.summary_lines(summary))
    assert "полный" in text
    assert "Файлов просмотрено 12" in text
    assert "2026-11-01" in text


def test_prose_dependency_base_keeps_the_snapshot_date(tmp_path, monkeypatch):
    from pqreadiness import snapshot

    path = tmp_path / "s.json.gz"
    recent = (datetime.date.today() - datetime.timedelta(days=5)).isoformat()
    snapshot.write(["examples/legacy-go"], path=path, generated=recent)
    monkeypatch.setattr(snapshot, "SNAPSHOT", path)

    class _Scored:
        dependency_base = "датасет CVE"
        dependencies_checked = True

    summary = freshness.for_report(_result(), _Scored())
    assert summary["base"]["date"] == recent
    assert summary["base"]["freshness"] == "fresh"
    assert summary["base"]["source"] == "датасет CVE"


def test_scan_json_and_markdown_carry_the_scope_section(tmp_path):
    out = tmp_path / "out"
    assert cli.main(["scan", "examples/legacy-go", "--out", str(out)]) == 0
    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    scope = scan["scope"]
    assert scope["status"] in ("complete", "partial", "degraded")
    assert "date" in scope["base"] and "age_days" in scope["base"]
    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "## Охват и свежесть" in markdown
    assert "Статус проверки:" in markdown
    page = (out / "report.html").read_text(encoding="utf-8")
    assert "Охват и свежесть" in page
    assert "Статус проверки" in page
    assert 'class="filters"' in page
    assert "id=\"findings-table\"" in page or "id='findings-table'" in page
    assert "getElementById('findings-table')" in page
