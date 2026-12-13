import json
from pathlib import Path

import jsonschema

from pqreadiness import registry
from pqreadiness.cbom import build_cbom
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.score import grade_for, score, top_findings

SCHEMA_PATH = Path(__file__).parent / "schemas" / "bom-1.6.schema.json"


def asset(key: str, location: str = "a.py", line: int = 1, surface: str = "source", **kwargs) -> CryptoAsset:
    info = registry.lookup(key)
    if info is None:
        info = registry.parameterized(key, None, kwargs.pop("label", key))
    return CryptoAsset(info, surface, location, line=line, evidence="x", **kwargs)


def test_repeat_damping_stops_at_a_component_boundary():
    same = ScanResult()
    same.add(asset("md5", location="svc/a.py"))
    same.add(asset("md5", location="svc/b.py"))
    split = ScanResult()
    split.add(asset("md5", location="svc-a/x.py"))
    split.add(asset("md5", location="svc-b/x.py"))

    # Same folder: the second copy is damped, so it costs less than two components.
    assert score(same).score > score(split).score


def _penalty_total(report) -> float:
    return sum(penalty for _label, penalty in report.penalties)


def test_two_components_are_two_algorithm_groups():
    result = ScanResult()
    result.add(asset("md5", location="alpha/x.py"))
    result.add(asset("md5", location="beta/x.py"))
    report = score(result)
    assert [label for label, _penalty in report.penalties] == [
        "MD5 at alpha/x.py", "MD5 at beta/x.py"]


def test_grade_thresholds():
    assert grade_for(100) == "A"
    assert grade_for(85) == "A"
    assert grade_for(84.9) == "B"
    assert grade_for(70) == "B"
    assert grade_for(55) == "C"
    assert grade_for(40) == "D"
    assert grade_for(0) == "F"


def test_grade_is_capped_by_worst_finding():
    from pqreadiness.models import CryptoAsset
    from pqreadiness import registry

    high_only = ScanResult()
    high_only.add(CryptoAsset(registry.lookup("sha1"), "source", "a.py", 1, "x"))
    capped = score(high_only)
    assert capped.score >= 85
    assert capped.grade == "B"
    assert capped.grade_cap == "B"
    assert "высокого риска" in capped.grade_cap_reason

    critical = ScanResult()
    critical.add(CryptoAsset(registry.lookup("md5"), "source", "a.py", 1, "x"))
    report = score(critical)
    assert report.grade == "D"
    assert report.grade_cap == "D"
    assert "критичная находка" in report.grade_cap_reason


def test_grade_cap_names_critical_dependency():
    from pqreadiness.deps import VersionFinding

    result = ScanResult()
    result.add(asset("sha256"))
    dep = VersionFinding(
        ref_id="CVE-2026-1", dependency="pkg", version="1.0", ecosystem="cargo",
        location="Cargo.lock", line=3, severity="critical", cvss=9.8, kev=False,
        title="x", url="https://example.invalid/CVE-2026-1")
    report = score(result, [dep])
    assert report.score > 70
    assert report.grade == "D"
    assert report.grade_cap == "D"
    assert "зависимостях" in report.grade_cap_reason


def test_no_cap_leaves_reason_empty():
    result = ScanResult()
    result.add(asset("sha256"))
    report = score(result)
    assert report.grade == "A"
    assert report.grade_cap == ""
    assert report.grade_cap_reason == ""


def test_clean_scan_scores_100():
    result = ScanResult()
    result.add(asset("sha256"))
    report = score(result)
    assert report.score == 100.0
    assert report.grade == "A"


def test_critical_findings_reduce_score():
    result = ScanResult()
    result.add(asset("md5"))
    report = score(result)
    assert report.score < 100
    assert report.counts["critical"] == 1
    assert report.grade in {"A", "B", "C", "D", "F"}


def test_quantum_vulnerable_counted():
    result = ScanResult()
    result.add(asset("rsa"))
    result.add(asset("ecdsa"))
    result.add(asset("sha256"))
    report = score(result)
    assert report.quantum_vulnerable == 2
    assert report.by_surface["source"] == 3


def test_tls_surface_weighs_more_than_source():
    source_only = ScanResult()
    source_only.add(asset("rsa", surface="source"))
    tls_only = ScanResult()
    tls_only.add(asset("rsa", surface="tls", location="example.com:443"))
    assert score(tls_only).pq_score < score(source_only).pq_score

    broken_source = ScanResult()
    broken_source.add(asset("tlsv1.0", surface="source"))
    broken_tls = ScanResult()
    broken_tls.add(asset("tlsv1.0", surface="tls", location="example.com:443"))
    assert score(broken_tls).score < score(broken_source).score


def test_penalties_are_capped():
    result = ScanResult()
    for index in range(50):
        result.add(asset("md5", location=f"f{index}.py"))
    report = score(result)
    assert report.score == 15.0
    assert report.grade == "F"


def test_axes_separate_broken_from_quantum_vulnerable():
    broken = ScanResult()
    broken.add(asset("md5", surface="source"))
    report = score(broken)
    assert report.grade == "D"
    assert report.pq_grade == "A"

    modern = ScanResult()
    for index in range(8):
        modern.add(asset("ecdh", location=f"server{index}.py"))
    modern.add(asset("ed25519", location="token.py"))
    report = score(modern)
    assert report.grade == "A"
    assert report.pq_grade != "A"


def test_repeat_findings_cost_less_than_distinct_ones():
    repeated = ScanResult()
    for index in range(10):
        repeated.add(asset("x25519", location=f"tls{index}", surface="source"))
    distinct = ScanResult()
    for index, key in enumerate(["x25519", "ecdh", "rsa", "dh"]):
        distinct.add(asset(key, location=f"m{index}.py"))
    assert score(repeated).pq_score > score(distinct).pq_score


def test_hawk_is_withdrawn_and_critical():
    info = registry.lookup("hawk")
    assert info is not None
    assert info.severity == "critical"
    assert info.deprecated
    result = ScanResult()
    result.add(asset("hawk", surface="source"))
    assert score(result).grade == "D"


def test_cbom_matches_cyclonedx_schema():
    result = ScanResult()
    result.add(asset("md5", "app.py", 3))
    result.add(asset("rsa", "example.com:443", surface="tls"))
    result.add(asset("tlsv1.3", "example.com:443", surface="tls"))
    report = score(result)
    document = build_cbom(result, report, target="demo")
    schema = json.loads(SCHEMA_PATH.read_text())
    jsonschema.validate(document, schema)


def test_cbom_protocol_asset_shape():
    result = ScanResult()
    result.add(asset("tlsv1.2", "host:443", surface="tls"))
    report = score(result)
    document = build_cbom(result, report, target="demo")
    protocol = [c for c in document["components"] if c["cryptoProperties"]["assetType"] == "protocol"]
    assert protocol
    assert protocol[0]["cryptoProperties"]["protocolProperties"]["version"] == "1.2"
    assert protocol[0]["cryptoProperties"]["protocolProperties"]["type"] == "tls"


def test_vendored_assets_are_inventory_only():
    mixed = ScanResult(assets=[asset("md5", "src/app.py"), asset("md5", "vendor/lib/x.py", vendored=True)])
    only_own = ScanResult(assets=[asset("md5", "src/app.py")])
    report = score(mixed)
    assert report.vendored == 1
    assert report.counts.get("critical", 0) == 1
    assert report.counts.get("high", 0) == 0
    assert (report.score, report.pq_score) == (score(only_own).score, score(only_own).pq_score)

    bom = build_cbom(mixed, report, target="demo")
    props = [
        c.get("properties") for c in bom["components"]
        if c.get("evidence", {}).get("occurrences", [{}])[0].get("location", "").startswith("vendor/")
    ]
    assert props and props[0] == [{"name": "pqreadiness:vendored", "value": "true"}]


def test_top_findings_rank_an_unreachable_place_below_a_reachable_one():
    scan = ScanResult()
    unreachable = asset("bls-unchecked-point", location="blst/bindings/blst.hpp", line=116)
    unreachable.reachability = "unreachable"
    reachable = asset("bls-unchecked-point", location="src/setup/blob.c", line=42)
    reachable.reachability = "reachable"
    scan.add(unreachable)
    scan.add(reachable)
    assert [item.location for item in top_findings(scan)] == [
        "src/setup/blob.c", "blst/bindings/blst.hpp"]
