"""The unified finding model of the master specification §2.2."""
from __future__ import annotations

import json

import pytest

from pqreadiness import verify
from pqreadiness.canonical import canonical_scan
from pqreadiness.deps import VersionFinding
from pqreadiness.detect.source import scan_path
from pqreadiness.finding import (
    CONFIDENCE_VALUES, DATA_FLOW_STATUSES, FIELDS, Finding, DataFlow,
    Location, apply_verification, finding, from_crypto_asset, from_dependency,
    from_hypothesis, from_verification, from_xmodule, language_of,
)
from pqreadiness.llm.hypothesis import Hypothesis
from pqreadiness.models import AlgorithmInfo, CryptoAsset, ScanResult
from pqreadiness.registry import lookup
from pqreadiness.score import score

GO_MD5 = 'package main\n\nimport "crypto/md5"\n\nvar h = md5.New()\n'
PY_ECB = (
    "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
    "def go(key):\n"
    "    return Cipher(algorithms.AES(key), modes.ECB()).encryptor()\n"
)

FIELD_TYPES = {
    "id": str,
    "rule_id": str,
    "title": str,
    "category": str,
    "algorithm": str,
    "surface": str,
    "language": str,
    "file": str,
    "line_start": (int, type(None)),
    "line_end": (int, type(None)),
    "evidence": str,
    "related_locations": list,
    "data_flow": dict,
    "attack_preconditions": list,
    "impact": str,
    "severity": str,
    "exploitability": str,
    "confidence": str,
    "verification_status": str,
    "detection_method": str,
    "references": list,
    "remediation": str,
    "validation": str,
    "tests": list,
    "reachability": str,
    "data_flow_status": str,
    "analysis_completeness": str,
}


def _asset(info: AlgorithmInfo, location: str = "src/a.py", **kwargs) -> CryptoAsset:
    return CryptoAsset(algorithm=info, surface="source", location=location, **kwargs)


def _hypothesis(**kwargs) -> Hypothesis:
    base = dict(
        hypothesis_id="H-1",
        title="Predictable nonce",
        vulnerability_class="randomness",
        description="counter nonce",
        affected_locations=[{"file": "app.py", "line": 7},
                            {"file": "keys.py", "line": 3}],
        related_functions=[],
        evidence=[{"file": "app.py", "line": 7, "snippet": "nonce = 1"}],
        missing_security_invariant="nonce must be fresh",
        attack_preconditions=["attacker can sign"],
        potential_impact="key recovery",
        verification_plan=["run two signatures"],
        recommended_references=[{"title": "FIPS 186", "url": "https://example.org"}],
        confidence_rationale="the model is confident",
        status="unverified",
    )
    base.update(kwargs)
    return Hypothesis(**base)


def test_every_documented_field_is_present_in_order():
    record = finding(_asset(lookup("md5")))
    assert tuple(record) == FIELDS
    # 24 §2.2 analyzer fields plus the three separated status fields:
    # reachability, data_flow_status and analysis_completeness.
    assert len(FIELDS) == 27
    assert set(FIELDS) == set(FIELD_TYPES)


def test_serialized_record_has_the_contract_types():
    record = finding(_asset(lookup("md5"), line=4, evidence="md5(data)"))
    assert set(record) == set(FIELDS)
    for name, expected in FIELD_TYPES.items():
        assert isinstance(record[name], expected), name
    flow = record["data_flow"]
    assert set(flow) == {
        "tainted", "entry", "targets", "reachability", "unknown_reason",
        "paths", "complete",
    }
    assert isinstance(flow["tainted"], bool)
    assert isinstance(flow["complete"], bool)
    assert isinstance(flow["targets"], list)
    assert isinstance(flow["paths"], list)


def test_record_identifies_the_same_finding_as_the_asset():
    asset = _asset(lookup("md5"), line=4, evidence="md5(data)")
    record = finding(asset)
    assert record["id"] == asset.id
    assert record["rule_id"] == "md5"
    assert record["line_start"] == record["line_end"] == 4
    assert record["file"] == "src/a.py"


def test_misuse_bug_is_reported_as_a_code_bug_not_a_pq_risk():
    asset = _asset(lookup("ecb-mode"), location="src/cipher.py",
                   evidence="modes.ECB()")
    record = finding(asset)
    assert record["category"] == "implementation_bug"
    assert record["detection_method"] == "misuse"
    # Confidence is not inferred from the analyzer: the asset stated none.
    assert record["confidence"] == "unknown"
    assert asset.confidence == ""


def test_confidence_comes_only_from_a_stated_value():
    asset = _asset(lookup("ecb-mode"), confidence="high")
    assert from_crypto_asset(asset).confidence == "high"
    assert from_crypto_asset(asset, confidence="low").confidence == "low"
    with pytest.raises(ValueError):
        from_crypto_asset(_asset(lookup("md5")), confidence="certain")


def test_python_sites_are_ast_and_textual_ones_are_pattern():
    assert finding(_asset(lookup("md5"), location="pkg/h.py"))["detection_method"] == "ast"
    assert finding(_asset(lookup("md5"), location="main.go"))["detection_method"] == "pattern"
    # Neither method implies a confidence level.
    assert finding(_asset(lookup("md5"), location="main.go"))["confidence"] == "unknown"


def test_configuration_and_manifest_come_from_their_own_readers():
    config = finding(CryptoAsset(algorithm=lookup("md5"), surface="config",
                                 location="nginx.conf"))
    assert config["detection_method"] == "config"
    manifest = finding(CryptoAsset(algorithm=lookup("md5"), surface="dependency",
                                   location="package.json"))
    assert manifest["detection_method"] == "manifest"


def test_language_follows_the_file_extension():
    assert language_of("a/b/c.py") == "python"
    assert language_of("c.cpp") == "c++"
    assert language_of("x.tsx") == "typescript"
    assert language_of("package.json") == ""
    assert language_of("") == ""


def test_exploitability_uses_reachability_and_taint_only():
    site = _asset(lookup("md5"), location="a.c")
    site.reachability, site.tainted = "reachable", True
    assert finding(site)["exploitability"] == "likely"
    site.tainted = False
    assert finding(site)["exploitability"] == "possible"
    site.reachability = "unreachable"
    assert finding(site)["exploitability"] == "unlikely"
    site.reachability = ""
    assert finding(site)["exploitability"] == "unknown"
    # Confirmed verification does not change exploitability.
    record = from_crypto_asset(site)
    verified = apply_verification(record, [{"outcome": "reproduced"}])
    assert verified.exploitability == record.exploitability == "unknown"


def test_data_flow_completeness_is_not_proved_by_reachability():
    site = _asset(lookup("md5"), location="a.go")
    record = from_crypto_asset(site)
    assert record.data_flow.reachability == "unknown"
    assert record.data_flow.complete is False
    assert record.reachability == "unknown"
    assert record.data_flow_status == "not_analyzed"
    assert record.analysis_completeness == "unknown"

    site.reachability, site.tainted = "reachable", True
    site.reach_entry, site.reach_targets = "main", ["h"]
    record = from_crypto_asset(site)
    assert record.data_flow.tainted is True
    assert record.data_flow.entry == "main"
    assert record.data_flow.targets == ("h",)
    # Reachability says the call runs; it does not prove a data-flow analysis.
    assert record.data_flow.complete is False
    assert record.data_flow_status == "not_analyzed"
    assert record.reachability == "reachable"

    site.reachability = "unreachable"
    record = from_crypto_asset(site)
    assert record.data_flow.complete is False
    assert record.data_flow_status == "not_analyzed"


def test_data_flow_complete_requires_confirmed_paths():
    site = _asset(lookup("md5"), location="a.c")
    site.data_flow_paths = [{"status": "confirmed", "steps": []}]
    record = from_crypto_asset(site)
    assert record.data_flow.complete is True
    assert record.data_flow_status == "confirmed_path"
    # Still not an overall completeness claim.
    assert record.analysis_completeness == "unknown"

    site.data_flow_paths = [{"status": "hypothetical", "steps": []}]
    record = from_crypto_asset(site)
    assert record.data_flow.complete is False
    assert record.data_flow_status == "hypothetical_path"

    site.data_flow_paths = [{"status": "confirmed", "steps": []},
                            {"status": "hypothetical", "steps": []}]
    assert from_crypto_asset(site).data_flow.complete is False


def test_analysis_completeness_is_not_assigned_by_analyzer_type():
    for key, location in (("md5", "a.c"), ("ecb-mode", "a.py"),
                          ("md5", "a.go")):
        record = from_crypto_asset(_asset(lookup(key), location=location))
        assert record.analysis_completeness == "unknown"
    record = from_crypto_asset(_asset(lookup("md5")), analysis_completeness="partial")
    assert record.analysis_completeness == "partial"
    with pytest.raises(ValueError):
        from_crypto_asset(_asset(lookup("md5")), analysis_completeness="mostly")


def test_uncomputed_analysis_is_empty_rather_than_guessed():
    record = finding(_asset(lookup("md5")))
    assert record["related_locations"] == []
    assert record["attack_preconditions"] == []
    assert record["references"] == []
    assert record["validation"] == ""
    assert record["verification_status"] == "not-verified"
    assert record["line_start"] is None
    assert record["line_end"] is None
    assert record["reachability"] == "unknown"
    assert record["data_flow_status"] == "not_analyzed"
    assert record["analysis_completeness"] == "unknown"


def test_serialization_is_one_way_and_json_safe():
    record = from_crypto_asset(_asset(lookup("md5"), line=2))
    assert not hasattr(Finding, "from_dict")
    first = record.to_dict()
    second = record.to_dict()
    assert first == second
    assert json.loads(json.dumps(first)) == first
    # Mutating the serialized copy does not touch the contract object.
    first["related_locations"].append({"file": "x"})
    assert record.to_dict()["related_locations"] == []


def test_contract_rejects_invalid_nested_values():
    record = from_crypto_asset(_asset(lookup("md5")))
    with pytest.raises(ValueError):
        Finding(**{**record.to_dict(), "reachability": "maybe"})
    with pytest.raises(ValueError):
        Finding(**{**record.to_dict(),
                   "data_flow": DataFlow(), "confidence": "certain"})
    bad = record.to_dict()
    bad["data_flow"] = {}
    with pytest.raises(TypeError):
        Finding(**bad)
    bad = record.to_dict()
    bad["related_locations"] = [{"file": "a"}]
    with pytest.raises(TypeError):
        Finding(**bad)


def test_dependency_adapter_maps_a_version_finding():
    item = VersionFinding(
        ref_id="GHSA-xxxx", dependency="cryptography", version="3.2",
        ecosystem="pip", location="requirements.txt", line=3,
        severity="high", cvss=7.5, kev=True,
        title="cryptography < 3.3 vulnerable", url="https://example.org/adv",
        exact=True, fixed="3.3",
    )
    record = from_dependency(item)
    assert record.surface == "dependency"
    assert record.detection_method == "manifest"
    assert record.rule_id == "GHSA-xxxx"
    assert record.file == "requirements.txt"
    assert record.line_start == record.line_end == 3
    assert record.severity == "high"
    assert record.exploitability == "likely"
    assert record.confidence == "medium"
    assert record.reachability == "unknown"
    assert record.data_flow_status == "not_analyzed"
    assert record.analysis_completeness == "unknown"
    assert record.verification_status == "not-verified"
    assert record.references == [{"title": "GHSA-xxxx", "url": "https://example.org/adv"}]
    assert "3.3" in record.remediation
    assert set(record.to_dict()) == set(FIELDS)

    loose = VersionFinding(
        ref_id="GHSA-yyyy", dependency="openssl", version="1.1",
        ecosystem="system", location="Dockerfile", line=None,
        severity="low", cvss=None, kev=False, title="openssl advisory", url="",
        exact=False,
    )
    record = from_dependency(loose)
    assert record.confidence == "low"
    assert record.line_start is None
    assert record.exploitability == "unknown"
    assert record.references == []


def test_verification_adapter_separates_status_from_analysis():
    base = from_crypto_asset(_asset(lookup("ecb-mode"), location="a.py"))
    confirmed = from_verification(base, [{"outcome": "reproduced",
                                          "name": "t.py::test"}])
    assert confirmed.verification_status == verify.CONFIRMED
    assert confirmed.tests == [{"outcome": "reproduced", "name": "t.py::test"}]
    assert confirmed.confidence == base.confidence == "unknown"
    assert confirmed.analysis_completeness == "unknown"
    assert confirmed.reachability == "unknown"
    assert confirmed.data_flow_status == "not_analyzed"
    assert base.verification_status == "not-verified"

    manual = apply_verification(base, [{"outcome": "error"}])
    assert manual.verification_status == verify.MANUAL
    rejected = apply_verification(base, [{"outcome": "not-reproduced"}])
    assert rejected.verification_status == verify.REJECTED


def test_xmodule_adapter_maps_a_data_flow_path():
    path = {
        "status": "confirmed",
        "material": "key",
        "reason": "source-to-sink path",
        "source": {"file": "src.py", "line": 1, "function": "key"},
        "sink": {"file": "app.py", "line": 9},
        "steps": [
            {"file": "src.py", "line": 1, "function": "key", "channel": "source"},
            {"file": "app.py", "line": 9, "function": "use", "channel": "sink"},
        ],
    }
    record = from_xmodule(path)
    assert record.file == "app.py"
    assert record.line_start == 9
    assert record.data_flow_status == "confirmed_path"
    assert record.data_flow.complete is True
    assert record.reachability == "unknown"
    assert record.analysis_completeness == "partial"
    assert record.confidence == "medium"
    assert [item.role for item in record.related_locations] == ["flow", "sink"]
    assert record.verification_status == "not-verified"
    assert record.to_dict()["data_flow"]["paths"][0]["status"] == "confirmed"

    hypothetical = from_xmodule({**path, "status": "hypothetical"})
    assert hypothetical.data_flow_status == "hypothetical_path"
    assert hypothetical.data_flow.complete is False
    assert hypothetical.analysis_completeness == "unknown"
    assert hypothetical.confidence == "low"

    empty = from_xmodule({**path, "status": "", "steps": []})
    assert empty.data_flow_status == "inconclusive"
    assert empty.confidence == "unknown"


def test_hypothesis_adapter_requires_verification_evidence():
    hypothesis = _hypothesis()
    with pytest.raises(ValueError):
        from_hypothesis(hypothesis)
    with pytest.raises(ValueError):
        from_hypothesis(hypothesis, validation=[])
    with pytest.raises(ValueError):
        from_hypothesis(hypothesis, validation=[{"outcome": "not-run"}])
    with pytest.raises(ValueError):
        from_hypothesis(hypothesis, validation=[{"outcome": "not-reproduced"}])

    record = from_hypothesis(
        hypothesis, validation=[{"outcome": "reproduced", "name": "t"}])
    assert record.verification_status == verify.CONFIRMED
    assert record.detection_method == "llm"
    assert record.file == "app.py"
    assert record.line_start == 7
    assert record.category == "randomness"
    assert record.confidence == "unknown"  # the model's own claim is ignored
    assert record.reachability == "unknown"
    assert record.data_flow_status == "not_analyzed"
    assert record.analysis_completeness == "unknown"
    assert record.attack_preconditions == ["attacker can sign"]
    assert [item.file for item in record.related_locations] == ["keys.py"]
    assert record.tests == [{"outcome": "reproduced", "name": "t"}]
    assert set(record.to_dict()) == set(FIELDS)

    manual = from_hypothesis(hypothesis, validation=[{"outcome": "error"}])
    assert manual.verification_status == verify.MANUAL


def test_nested_structures_and_none_values():
    location = Location(file="a.py", line=None, function="f", channel="sink",
                        role="sink")
    assert location.to_dict() == {
        "file": "a.py", "line": None, "function": "f", "channel": "sink",
        "role": "sink",
    }
    flow = DataFlow()
    assert flow.to_dict() == {
        "tainted": False, "entry": "", "targets": [], "reachability": "unknown",
        "unknown_reason": "", "paths": [], "complete": False,
    }
    assert flow.reachability == "unknown"


def test_scan_result_findings_are_primary_and_assets_stay_compatible():
    asset = _asset(lookup("md5"), location="a.go")
    result = ScanResult()
    result.add(asset)
    assert [record.id for record in result.findings] == [asset.id]
    assert result.assets == [asset]
    assert result.findings[0].legacy_asset is asset

    # A legacy stage mutating the asset is reflected in the findings list.
    asset.data_flow_paths = [{"status": "confirmed", "steps": []}]
    assert result.findings[0].data_flow.complete is True
    assert result.findings[0].data_flow_status == "confirmed_path"

    constructed = ScanResult(assets=[_asset(lookup("ecb-mode"), location="b.py")])
    assert len(constructed.findings) == 1
    assert constructed.findings[0].category == "implementation_bug"


def test_scan_json_carries_one_record_per_finding(tmp_path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "server.go").write_text(GO_MD5, encoding="utf-8")
    (target / "cipher.py").write_text(PY_ECB, encoding="utf-8")
    result = scan_path(str(target))
    report = score(result, [])
    scan = canonical_scan(result, report, target=str(target))

    records = [entry["finding"] for entry in scan["findings"]]
    assert len(records) == len(scan["findings"])
    assert {record["id"] for record in records} == {asset.id for asset in result.assets}
    assert {record["id"] for record in records} == {record.id for record in result.findings}
    assert all(tuple(record) == FIELDS for record in records)
    assert any(record["category"] == "implementation_bug" for record in records)
    # Old scan.json keys remain, the new separated statuses are present.
    assert all(record["reachability"] in ("reachable", "unreachable", "unknown")
               for record in records)
    assert all(record["data_flow_status"] in DATA_FLOW_STATUSES for record in records)
    assert all(record["confidence"] in CONFIDENCE_VALUES for record in records)
    assert all(record["analysis_completeness"] in ("complete", "partial", "unknown")
               for record in records)
    json.dumps(scan)


def test_finding_edits_are_not_overwritten_by_legacy_asset_state():
    asset = _asset(lookup("md5"), location="a.py")
    result = ScanResult(assets=[asset])
    record = result.findings[0]

    record.confidence = "high"
    record.title = "authored in Finding"
    # A legacy stage writes the asset afterwards.
    asset.confidence = "low"
    asset.reachability = "reachable"
    asset.evidence = "legacy snippet"

    current = result.findings[0]
    assert current.confidence == "high"
    assert current.title == "authored in Finding"
    # Fields not authored on the Finding still follow the legacy stage.
    assert current.reachability == "reachable"
    assert current.evidence == "legacy snippet"

    view = result.assets[0]
    assert view.confidence == "high"
    assert view.reachability == "reachable"
    assert view.evidence == "legacy snippet"


def test_finding_add_remove_update_are_reflected_in_assets_view():
    first = _asset(lookup("md5"), location="a.py")
    second = _asset(lookup("ecb-mode"), location="b.py")
    result = ScanResult()
    result.add(first)
    result.add(second)
    assert {asset.location for asset in result.assets} == {"a.py", "b.py"}

    second_record = next(r for r in result.findings if r.file == "b.py")
    second_record.surface = "config"
    second_record.evidence = "edited()"
    view = next(asset for asset in result.assets if asset.location == "b.py")
    assert view.surface == "config"
    assert view.evidence == "edited()"

    result.remove_finding(second_record)
    assert [asset.location for asset in result.assets] == ["a.py"]
    assert [record.file for record in result.findings] == ["a.py"]

    extra = from_dependency(VersionFinding(
        ref_id="GHSA-1", dependency="crypto-lib", version="1.0",
        ecosystem="pip", location="requirements.txt", line=3,
        severity="high", cvss=7.5, kev=False, title="crypto-lib advisory",
        url="https://example.org/adv"))
    result.add_finding(extra)
    assert [record.id for record in result.findings] == [result.findings[0].id, extra.id]
    assert [asset.location for asset in result.assets] == ["a.py"]

    kept = list(result.assets)
    kept_record = result.findings[0]
    kept_record.confidence = "high"
    result.assets = kept
    assert result.findings[0] is kept_record
    assert result.findings[0].confidence == "high"


def test_scan_json_is_built_from_findings_not_asset_positions():
    first = _asset(lookup("md5"), location="a.py")
    second = _asset(lookup("ecb-mode"), location="b.py")
    result = ScanResult(assets=[first, second])
    record = result.findings[0]
    record.evidence = "edited()"
    result.remove_finding(result.findings[1])
    extra = from_hypothesis(
        _hypothesis(), validation=[{"outcome": "reproduced", "name": "t"}])
    result.add_finding(extra)

    scan = canonical_scan(result, score(result, []), target="x")
    assert [entry["id"] for entry in scan["findings"]] == [record.id, extra.id]
    first_entry = scan["findings"][0]
    assert first_entry["snippet"] == "edited()"
    assert first_entry["location"] == "a.py"
    assert first_entry["finding"] == record.to_dict()
    extra_entry = scan["findings"][1]
    assert extra_entry["location"] == "app.py"
    assert extra_entry["algorithm"] == extra.algorithm
    assert extra_entry["finding"] == extra.to_dict()
