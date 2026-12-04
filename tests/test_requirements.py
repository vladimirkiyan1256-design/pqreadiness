from pqreadiness import registry
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.report import to_html, to_markdown
from pqreadiness.requirements import REQUIREMENTS, matches
from pqreadiness.score import score


def asset(key, surface="source", line=1, evidence="x"):
    return CryptoAsset(registry.lookup(key), surface, "app.py", line, evidence)


def ids(hits):
    return [requirement.id for requirement, _ in hits]


def test_catalog_is_well_formed():
    keys = [requirement.id for requirement in REQUIREMENTS]
    assert len(keys) == len(set(keys))
    for requirement in REQUIREMENTS:
        assert requirement.quote.strip() and requirement.summary.strip()
        assert requirement.source_url.startswith("https://")
        assert requirement.text_url.startswith("https://")


def test_md5_points_to_inventory_but_not_transmission():
    hits = matches([asset("md5")])
    assert "PCI DSS 12.3.3" in ids(hits)
    assert "PCI DSS 4.2.1" not in ids(hits)


def test_tls10_triggers_transmission_clause():
    hits = matches([asset("tlsv1.0", line=16)])
    found = dict((requirement.id, items) for requirement, items in hits)["PCI DSS 4.2.1"]
    assert [item.line for item in found] == [16]


def test_quantum_only_algorithm_points_to_rts():
    hits = matches([asset("x25519")])
    assert "DORA RTS Art. 6(4)" in ids(hits)


def test_informational_assets_trigger_nothing():
    assert matches([asset("aes-256")]) == []


def test_report_section_appears_only_on_request():
    scan = ScanResult(scanned_files=1)
    scan.add(asset("md5", line=8))
    scan.add(asset("tlsv1.0", line=16))
    with_section = to_markdown(scan, score(scan), target="demo", compliance=True)
    without = to_markdown(scan, score(scan), target="demo")
    assert "## Соответствие требованиям" in with_section
    assert "PCI DSS 12.3.3" in with_section
    assert "https://www.pcisecuritystandards.org/document_library/" in with_section
    assert "Соответствие требованиям" not in without
    page = to_html(scan, score(scan), target="demo", compliance=True)
    assert "<blockquote>" in page and "PCI DSS 4.2.1" in page
