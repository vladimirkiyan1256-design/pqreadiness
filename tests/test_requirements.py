from pqreadiness import registry
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.report import to_html, to_markdown
from pqreadiness.requirements import REQUIREMENTS, evaluate, matches
from pqreadiness.scope import Scope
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


def test_every_requirement_has_a_known_scope_key():
    assert {requirement.key for requirement in REQUIREMENTS} == {
        "pci", "dora", "cra", "fips", "hipaa"}
    assert set(Scope.__dataclass_fields__) >= {
        "pci_dss", "dora", "cra", "fips140_3", "hipaa"}


def test_cra_clause_fires_on_deprecated_cipher_and_follows_the_scope_flag():
    from pqreadiness.scope import APPLIES

    hits = {r.id: found for r, found in evaluate([asset("md5")], Scope())}
    assert hits["CRA Annex I 2(e)"][0][1].state == APPLIES
    assert "CRA Annex I 2(e)" not in {r.id for r, _ in evaluate([asset("md5")], Scope(cra=False))}


def test_cra_clause_ignores_quantum_only_algorithm():
    assert "CRA Annex I 2(e)" not in ids(matches([asset("x25519")]))


def test_fips_and_hipaa_are_opt_in():
    from pqreadiness.scope import APPLIES

    defaults = Scope()
    assert defaults.fips140_3 is False and defaults.hipaa is False and defaults.cra is True

    on = {r.id: found for r, found in evaluate([asset("md5")], Scope(fips140_3=True))}
    assert on["FIPS 140-3 §10"][0][1].state == APPLIES
    assert "FIPS 140-3 §10" not in {r.id for r, _ in evaluate([asset("md5")], Scope())}

    tls = {r.id: found for r, found in evaluate([asset("tlsv1.0", line=16)], Scope(hipaa=True))}
    assert tls["HIPAA 45 CFR 164.312(e)(2)(ii)"][0][1].state == APPLIES
    assert "HIPAA 45 CFR 164.312(e)(2)(ii)" not in {r.id for r, _ in evaluate([asset("tlsv1.0")], Scope())}


def test_scope_file_can_declare_the_new_frameworks():
    from pqreadiness.scope import parse

    scope = parse("fips140_3: true\nhipaa: yes\ncra: false\n")
    assert scope.fips140_3 is True and scope.hipaa is True and scope.cra is False


def test_new_clauses_render_with_their_source():
    scan = ScanResult(scanned_files=1)
    scan.add(asset("md5", line=8))
    scan.add(asset("tlsv1.0", line=16))
    page = to_markdown(scan, score(scan), target="demo", compliance=True, scope=Scope(hipaa=True))
    assert "### CRA Annex I 2(e)" in page
    assert "https://eur-lex.europa.eu/eli/reg/2024/2847/oj" in page
    assert "### HIPAA 45 CFR 164.312(e)(2)(ii)" in page
    assert "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/" \
           "subpart-C/section-164-312" in page
