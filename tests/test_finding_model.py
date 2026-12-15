"""The unified finding model of the master specification §2.2."""
from __future__ import annotations

import json

from pqreadiness.canonical import canonical_scan
from pqreadiness.detect.source import scan_path
from pqreadiness.finding import FIELDS, finding, language_of
from pqreadiness.models import AlgorithmInfo, CryptoAsset
from pqreadiness.registry import lookup
from pqreadiness.score import score

GO_MD5 = 'package main\n\nimport "crypto/md5"\n\nvar h = md5.New()\n'
PY_ECB = (
    "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
    "def go(key):\n"
    "    return Cipher(algorithms.AES(key), modes.ECB()).encryptor()\n"
)


def _asset(info: AlgorithmInfo, location: str = "src/a.py", **kwargs) -> CryptoAsset:
    return CryptoAsset(algorithm=info, surface="source", location=location, **kwargs)


def test_every_documented_field_is_present_in_order():
    record = finding(_asset(lookup("md5")))
    assert tuple(record) == FIELDS
    # §2.2 now documents 24 fields: the 23 analyzer fields plus ``tests``, the
    # §7.5 generated tests, added when that module landed.
    assert len(FIELDS) == 24


def test_record_identifies_the_same_finding_as_the_asset():
    asset = _asset(lookup("md5"), line=4, evidence="md5(data)")
    record = finding(asset)
    assert record["id"] == asset.id
    assert record["rule_id"] == "md5"
    assert record["line_start"] == record["line_end"] == 4
    assert record["file"] == "src/a.py"


def test_misuse_bug_is_reported_as_a_code_bug_not_a_pq_risk():
    record = finding(_asset(lookup("ecb-mode"), location="src/cipher.py", evidence="modes.ECB()"))
    assert record["category"] == "implementation_bug"
    assert record["detection_method"] == "misuse"
    assert record["confidence"] == "high"


def test_python_sites_are_ast_and_textual_ones_are_pattern():
    assert finding(_asset(lookup("md5"), location="pkg/h.py"))["detection_method"] == "ast"
    assert finding(_asset(lookup("md5"), location="main.go"))["detection_method"] == "pattern"
    assert finding(_asset(lookup("md5"), location="main.go"))["confidence"] == "medium"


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


def test_data_flow_says_when_the_analysis_stopped_at_the_call_site():
    site = _asset(lookup("md5"), location="a.go")
    flow = finding(site)["data_flow"]
    assert flow["reachability"] == "unknown"
    assert flow["complete"] is False
    site.reachability, site.tainted = "reachable", True
    site.reach_entry, site.reach_targets = "main", ["h"]
    flow = finding(site)["data_flow"]
    assert flow["complete"] is True
    assert flow["tainted"] is True
    assert flow["entry"] == "main"
    assert flow["targets"] == ["h"]


def test_uncomputed_analysis_is_empty_rather_than_guessed():
    record = finding(_asset(lookup("md5")))
    assert record["related_locations"] == []
    assert record["attack_preconditions"] == []
    assert record["references"] == []
    assert record["validation"] == ""
    assert record["verification_status"] == "not-verified"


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
    assert all(tuple(record) == FIELDS for record in records)
    assert any(record["category"] == "implementation_bug" for record in records)
    json.dumps(scan)
