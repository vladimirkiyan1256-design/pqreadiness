"""Phase 2 reliability: reproducible outputs, honest VEX, BLS/BN254, dataset."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import pymupdf

from pqreadiness import cli, deps, manifests
from pqreadiness.detect.misuse import scan_file
from pqreadiness.detect.source import scan_path
from pqreadiness.models import ScanResult
from pqreadiness.vex import statements_for_suppressed

OUTPUTS = ("scan.json", "sarif.json", "cbom.json", "vex.json",
           "report.md", "report.html", "report.pdf")


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    (root / "pkg").mkdir(parents=True)
    (root / "app.py").write_text(
        "import hashlib\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n",
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("openssl==1.0.2\n", encoding="utf-8")
    return root


def test_two_runs_with_fixed_timestamp_produce_identical_bytes(tmp_path):
    project = _project(tmp_path)
    first, second = tmp_path / "out1", tmp_path / "out2"
    for out in (first, second):
        code = cli.main(["scan", str(project), "--out", str(out), "--pdf",
                         "--timestamp", "2026-12-16T12:00:00Z"])
        assert code == 0
    for name in OUTPUTS:
        assert (first / name).read_bytes() == (second / name).read_bytes(), name
    vex = json.loads((first / "vex.json").read_text(encoding="utf-8"))
    assert vex["timestamp"] == "2026-12-16T12:00:00Z"
    cbom = json.loads((first / "cbom.json").read_text(encoding="utf-8"))
    assert cbom["metadata"]["timestamp"] == "2026-12-16T12:00:00Z"
    assert cbom["serialNumber"].startswith("urn:uuid:")


def test_source_date_epoch_fixes_report_time(tmp_path, monkeypatch):
    project = _project(tmp_path)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1765886400")
    out = tmp_path / "out"
    assert cli.main(["scan", str(project), "--out", str(out)]) == 0
    cbom = json.loads((out / "cbom.json").read_text(encoding="utf-8"))
    assert cbom["metadata"]["timestamp"] == "2025-12-16T12:00:00Z"
    assert "2025-12-16 12:00 UTC" in (out / "report.md").read_text(encoding="utf-8")


def test_suppressed_vex_uses_waiver_reason_or_evidence():
    scan = {"target": "demo"}
    records = [
        {"fingerprint": "f-waf", "source": "policy", "reason": "mitigated by WAF rule 7",
         "asset_id": "MD5@a.py:1"},
        {"fingerprint": "f-waiver", "source": "policy", "reason": "tracked in JIRA-42",
         "asset_id": "SHA1@a.py:2"},
        {"fingerprint": "f-baseline", "source": "baseline", "reason": "",
         "asset_id": "MD5@a.py:3"},
        {"fingerprint": "f-dead", "source": "baseline", "reason": "",
         "asset_id": "MD5@a.py:4", "reachability": "unreachable"},
    ]
    statements = {
        item["vulnerability"]["@id"]: item
        for item in statements_for_suppressed(
            scan, ["f-waf", "f-waiver", "f-baseline", "f-dead"], records)
    }
    assert statements["f-waf"]["status"] == "not_affected"
    assert statements["f-waf"]["justification"] == "inline_mitigations_already_exist"
    assert "WAF" in statements["f-waf"]["impact_statement"]
    for key in ("f-waiver", "f-baseline"):
        assert statements[key]["status"] == "under_investigation"
        assert "justification" not in statements[key]
        assert "impact_statement" not in statements[key]
    assert "JIRA-42" in statements["f-waiver"]["status_notes"]
    assert "baseline" in statements["f-baseline"]["status_notes"]
    assert statements["f-dead"]["status"] == "not_affected"
    assert statements["f-dead"]["justification"] == "vulnerable_code_not_in_execute_path"


def test_negated_and_planned_vex_reasons_stay_under_investigation():
    scan = {"target": "demo"}
    reasons = {
        "f-not-mitigated": "not mitigated",
        "f-waf-not-deployed": "WAF is not deployed",
        "f-mitigation-planned": "mitigation is planned",
        "f-no-mitigation": "no mitigation exists",
        "f-will-be-mitigated": "will be mitigated by WAF",
        "f-not-mitigated-ru": "не смягчено",
    }
    records = [
        {"fingerprint": key, "source": "policy", "reason": reason,
         "asset_id": f"MD5@{key}.py:1"}
        for key, reason in reasons.items()
    ]
    statements = {
        item["vulnerability"]["@id"]: item
        for item in statements_for_suppressed(scan, list(reasons), records)
    }
    for key in reasons:
        statement = statements[key]
        assert statement["status"] == "under_investigation", key
        assert "justification" not in statement, key
        assert "impact_statement" not in statement, key
        assert statement["status_notes"], key


def test_negated_contradictory_and_ambiguous_vex_reasons_stay_under_investigation():
    scan = {"target": "demo"}
    reasons = {
        "f-not-unreachable": "not unreachable",
        "f-component-not-absent": "component is not absent",
        "f-code-not-removed": "code is not removed",
        "f-not-only-absent": "not only absent",
        "f-not-only-unreachable": "not only unreachable",
        "f-not-not-present": "not not present",
        "f-no-longer-absent": "no longer absent",
        "f-component-contradiction": "component not present, but component present",
        "f-reach-contradiction": "code not reachable but code is reachable",
        "f-code-contradiction": "code is not removed and code still used",
        "f-ru-not-unreachable": "не недостижимо",
        "f-ru-component-not-absent": "компонент не отсутствует",
        "f-ru-code-not-removed": "код не удалён",
        "f-ru-not-only-absent": "не только отсутствует",
        "f-ru-not-only-unreachable": "не только недостижимо",
        "f-ru-not-only-removed": "не только удалён",
        "f-ru-contradiction": "компонент отсутствует, но компонент присутствует",
        "f-possibly-absent": "possibly absent",
        "f-maybe-removed": "maybe removed",
        "f-question-absent": "absent?",
    }
    records = [
        {"fingerprint": key, "source": "policy", "reason": reason,
         "asset_id": f"MD5@{key}.py:1"}
        for key, reason in reasons.items()
    ]
    statements = {
        item["vulnerability"]["@id"]: item
        for item in statements_for_suppressed(scan, list(reasons), records)
    }
    for key in reasons:
        statement = statements[key]
        assert statement["status"] == "under_investigation", key
        assert "justification" not in statement, key
        assert "impact_statement" not in statement, key
        assert statement["status_notes"], key


def test_affirmative_negated_claims_keep_their_justification():
    scan = {"target": "demo"}
    expected = {
        "f-component": ("component not present", "component_not_present"),
        "f-package": ("package is not installed", "component_not_present"),
        "f-code-unreachable": ("code not reachable",
                               "vulnerable_code_not_in_execute_path"),
        "f-not-reachable": ("not reachable",
                            "vulnerable_code_not_in_execute_path"),
        "f-not-in-use": ("not in use", "vulnerable_code_not_present"),
        "f-not-used": ("function is not used", "vulnerable_code_not_present"),
        "f-removed": ("code removed", "vulnerable_code_not_present"),
        "f-not-controlled": ("not attacker-controlled",
                             "vulnerable_code_cannot_be_controlled_by_adversary"),
        "f-not-affected-prefix": ("not affected because component is not present",
                                  "component_not_present"),
        "f-ru-component": ("компонент отсутствует", "component_not_present"),
        "f-ru-not-used": ("код не используется", "vulnerable_code_not_present"),
        "f-ru-unreachable": ("недостижимо",
                             "vulnerable_code_not_in_execute_path"),
        "f-ru-mitigated": ("уже смягчено", "inline_mitigations_already_exist"),
    }
    records = [
        {"fingerprint": key, "source": "policy", "reason": reason,
         "asset_id": f"MD5@{key}.py:1"}
        for key, (reason, _justification) in expected.items()
    ]
    statements = {
        item["vulnerability"]["@id"]: item
        for item in statements_for_suppressed(scan, list(expected), records)
    }
    for key, (_reason, justification) in expected.items():
        statement = statements[key]
        assert statement["status"] == "not_affected", key
        assert statement["justification"] == justification, key


def test_bls12_381_and_bn254_are_detected_and_classified(tmp_path):
    (tmp_path / "prover.py").write_text(
        "from py_ecc.bls import G2ProofOfPossession\n"
        "from py_ecc.bn128 import pairing\n",
        encoding="utf-8",
    )
    (tmp_path / "lib.rs").write_text(
        "use blst::min_pk::SecretKey;\nuse ark_bn254::G1Projective;\n"
        "use halo2curves::bn256::G1Affine;\n"
        "fn check(pk: &blst::P1Affine) { blst::blst_p1_in_g1(pk); }\n",
        encoding="utf-8",
    )
    (tmp_path / "prover.go").write_text(
        'package main\nimport "github.com/consensys/gnark-crypto/ecc/bn254"\n'
        "var _ = bn254.G1Affine{}\n",
        encoding="utf-8",
    )
    (tmp_path / "curve.ts").write_text(
        "import { bls12_381 } from '@noble/curves/bls12-381';\n",
        encoding="utf-8",
    )
    (tmp_path / "verify.sol").write_text(
        "contract V { function f() public { (uint x,) = pairing(1); } }\n",
        encoding="utf-8",
    )
    result = scan_path(tmp_path)
    found = {(asset.algorithm.label, asset.location) for asset in result.assets}
    assert ("BLS12-381", "prover.py") in found
    assert ("BN254", "prover.py") in found
    assert ("BLS12-381", "lib.rs") in found
    assert ("BN254", "lib.rs") in found
    assert ("BN254", "prover.go") in found
    assert ("BLS12-381", "curve.ts") in found
    assert ("BN254", "verify.sol") in found
    for asset in result.assets:
        if asset.algorithm.label in {"BLS12-381", "BN254"}:
            assert asset.algorithm.family == "pairing"
            assert asset.algorithm.primitive == "pairing"
            assert asset.algorithm.quantum_vulnerable
            assert asset.algorithm.redesign
        if asset.algorithm.label == "BLS12-381":
            assert asset.algorithm.key in {"bls12-381", "bls-unchecked-point",
                                           "bls-unchecked-scalar", "bls-empty-aggregate"}
    assert "bls-unchecked-point" in {
        info.key for info, _line, _snippet in scan_file(
            "src/x.c", "blst_p1_affine p;\nblst_p1_uncompress(&p, c);\n", "c")
    }


def _dataset(root: Path) -> Path:
    extracted = root / "extracted"
    data = extracted / "data"
    data.mkdir(parents=True)
    header = ["cve", "published", "year", "category", "sector_reach", "severity", "cvss",
              "cwe", "kev", "epss", "epss_percentile", "poc", "msf", "nuclei", "sigma",
              "yara", "elastic", "msrc_exploited", "vendor", "product", "description",
              "url", "in_prev_report"]
    rows = [
        ["CVE-2016-0001", "2016-05-01", "2016", "financial", "direct", "high", "7.5", "",
         "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "openssl", "openssl",
         "OpenSSL before 1.1.0f mishandles a malformed certificate",
         "https://nvd.nist.gov/vuln/detail/CVE-2016-0001", "0"],
        ["CVE-2014-0002", "2014-04-01", "2014", "financial", "direct", "high", "7.5", "",
         "1", "0", "0", "0", "0", "0", "0", "0", "0", "0", "openssl", "openssl",
         "OpenSSL before 1.0.2b does not properly handle a malformed handshake",
         "https://nvd.nist.gov/vuln/detail/CVE-2014-0002", "0"],
    ]
    with (data / "bankfin-cve-2014-2016.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(rows)
    return extracted


def test_pdf_font_error_fallback_keeps_fixed_timestamp(tmp_path, monkeypatch):
    import pqreadiness.pdf as pdf_module

    def fail(*_args, **_kwargs):
        raise pdf_module.FontError("no font")

    monkeypatch.setattr(pdf_module, "render", fail)
    project = _project(tmp_path)
    out = tmp_path / "out"
    code = cli.main(["scan", str(project), "--out", str(out), "--pdf",
                     "--timestamp", "2026-12-16T12:00:00Z"])
    assert code == 0
    assert not (out / "report.pdf").exists()
    cbom = json.loads((out / "cbom.json").read_text(encoding="utf-8"))
    assert cbom["metadata"]["timestamp"] == "2026-12-16T12:00:00Z"
    assert "2026-12-16 12:00 UTC" in (out / "report.md").read_text(encoding="utf-8")
    vex = json.loads((out / "vex.json").read_text(encoding="utf-8"))
    assert vex["timestamp"] == "2026-12-16T12:00:00Z"
    snapshot = json.loads((out / "snapshot.json").read_text(encoding="utf-8"))
    assert snapshot["created"] == "2026-12-16 12:00 UTC"


def test_dataset_fixture_reports_cves_packages_evidence_and_pdf(tmp_path, monkeypatch):
    monkeypatch.setenv("PQREADINESS_CACHE", str(tmp_path / "cache"))
    project = _project(tmp_path)
    (project / "requirements.txt").write_text(
        "openssl==1.0.2\ncryptography==42.0.0\n", encoding="utf-8")
    extracted = _dataset(tmp_path)
    out = tmp_path / "out"
    assert cli.main(["scan", str(project), "--out", str(out), "--pdf",
                     "--dataset", str(extracted),
                     "--timestamp", "2026-12-16T12:00:00Z"]) == 0
    result = ScanResult()
    result.dependencies = manifests.scan_path(project)
    check = deps.collect(result, dataset=str(extracted))
    ids = {finding.ref_id for finding in check.findings}
    assert {"CVE-2016-0001", "CVE-2014-0002"} <= ids
    for finding in check.findings:
        if finding.ref_id in ids & {"CVE-2016-0001", "CVE-2014-0002"}:
            assert finding.dependency == "openssl"
            assert finding.version == "1.0.2"
            assert finding.location == "requirements.txt"
            assert finding.line == 1
    scan_json = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    sarif = json.loads((out / "sarif.json").read_text(encoding="utf-8"))
    sarif_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert any("CVE-2016-0001" in rule for rule in sarif_ids)
    md = (out / "report.md").read_text(encoding="utf-8")
    html = (out / "report.html").read_text(encoding="utf-8")
    for text in (md, html):
        assert "CVE-2016-0001" in text and "openssl 1.0.2" in text
        assert "requirements.txt" in text
    assert scan_json["target"] == str(project)
    cve_results = [r for r in sarif["runs"][0]["results"]
                   if "CVE-2016-0001" in r["ruleId"]]
    assert cve_results
    locations = cve_results[0]["locations"][0]["physicalLocation"]
    assert locations["artifactLocation"]["uri"] == "requirements.txt"
    assert locations["region"]["startLine"] == 1
    doc = pymupdf.open(out / "report.pdf")
    pdf_text = "".join(page.get_text() for page in doc)
    assert "CVE-2016-0001" in pdf_text
    assert "openssl 1.0.2" in pdf_text
    assert "requirements.txt" in pdf_text
