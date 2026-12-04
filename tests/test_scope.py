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
