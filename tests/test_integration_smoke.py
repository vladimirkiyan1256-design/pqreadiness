"""End-to-end integration smoke: one fixed project through the whole pipeline.

Stages in one scenario: intake/scope -> source discovery (assets and
dependencies) -> rule-based detection -> semantic analysis and cross-module
flow -> LLM discovery -> verification -> correlation/dedupe -> risk scores ->
JSON, SARIF, CBOM, VEX, Markdown, HTML and PDF reports.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pymupdf
import pytest

from pqreadiness import cli, harness, score
from pqreadiness.canonical import canonical_scan
from pqreadiness.cli import run_scan
from pqreadiness.xmodule import runners

ROOT = Path(__file__).parent / "fixtures" / "integration_smoke"
DATE = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?(?:Z| UTC)?")

HYPOTHESES = [
    {
        "hypothesis_id": "H-1",
        "title": "AES-GCM reuses a static nonce across encryptions",
        "vulnerability_class": "cwe-323",
        "description": "seal() encrypts with `AESGCM` using the module constant STATIC_NONCE.",
        "affected_locations": [{"file": "app.py", "line": 27}],
        "related_functions": ["seal"],
        "evidence": [{"file": "app.py", "line": 27,
                      "snippet": "    return AESGCM(key).encrypt(STATIC_NONCE, plaintext, aad)"}],
        "missing_security_invariant": "AES-GCM nonces must never repeat under the same key",
        "attack_preconditions": ["two plaintexts are encrypted with the same key and nonce"],
        "potential_impact": "keystream reuse lets an attacker XOR ciphertexts to recover plaintext differences",
        "verification_plan": ["encrypt two distinct plaintexts with seal() and compare ciphertext XOR with plaintext XOR"],
        "recommended_references": [
            {"title": "NIST SP 800-38D", "source": "https://csrc.nist.gov/pubs/sp/800/38/d/final"},
            {"title": "static-iv", "source": "rule:static-iv"},
        ],
        "confidence_rationale": "constant nonce passed directly to AESGCM.encrypt",
    },
    {
        "hypothesis_id": "H-2",
        "title": "Constant string is appended to MD5 input in legacy Go helper",
        "vulnerability_class": "unclassified",
        "description": "legacy/legacy.go appends a package-level constant string named iv to the key before computing MD5. The name does not establish an IV misuse; whether the constant is a defect depends on callers outside the fixture, so no vulnerability is asserted.",
        "affected_locations": [{"file": "legacy/legacy.go", "line": 8}],
        "related_functions": ["LegacyHash"],
        "evidence": [{"file": "legacy/legacy.go", "line": 8,
                      "snippet": "const iv = \"fixed-fixed-fixed-fixed\""}],
        "missing_security_invariant": "context-dependent; no confirmed invariant violation",
        "attack_preconditions": ["not established without caller context"],
        "potential_impact": "not asserted without caller context",
        "verification_plan": ["requires caller analysis outside this fixture"],
        "recommended_references": [],
        "confidence_rationale": "routing example for the unsupported status; no defect asserted",
    },
    {
        "hypothesis_id": "H-3",
        "title": "Weak hash algorithm SHA-1 on input",
        "vulnerability_class": "cwe-328",
        "description": "handle() calls `hashlib.sha1`. SHA-1 is weak for collision resistance, but exploitability is not established without usage context.",
        "affected_locations": [{"file": "app.py", "line": 14}],
        "related_functions": ["handle"],
        "evidence": [{"file": "app.py", "line": 14,
                      "snippet": "    return hashlib.sha1(payload).hexdigest()"}],
        "missing_security_invariant": "digests that need collision resistance must use a strong hash",
        "attack_preconditions": ["context-dependent; the digest is not shown to protect anything"],
        "potential_impact": "weak-algorithm finding only; no exploitable defect confirmed",
        "verification_plan": ["detect the weak primitive; exploitability needs usage context"],
        "recommended_references": [
            {"title": "RFC 6194", "source": "https://www.rfc-editor.org/rfc/rfc6194"},
            {"title": "sha1", "source": "rule:sha1"},
        ],
        "confidence_rationale": "weak primitive detected statically; exploitability needs manual review",
    },
    {
        "hypothesis_id": "H-4",
        "title": "authenticate() hashes messages with MD5",
        "vulnerability_class": "cwe-328",
        "description": "The call to `hmac.new` in authenticate() is claimed to use MD5 as the digest.",
        "affected_locations": [{"file": "app.py", "line": 31}],
        "related_functions": ["authenticate"],
        "evidence": [{"file": "app.py", "line": 31,
                      "snippet": "    return hmac.new(key, message, hashlib.sha256).digest()"}],
        "missing_security_invariant": "weak hash MD5 must not be used for message authentication",
        "attack_preconditions": ["authenticate() computes an HMAC-MD5 digest"],
        "potential_impact": "HMAC-MD5 would weaken message authentication",
        "verification_plan": ["call authenticate() and compare with HMAC-MD5 and HMAC-SHA256"],
        "recommended_references": [
            {"title": "RFC 6151", "source": "https://www.rfc-editor.org/rfc/rfc6151"},
            {"title": "md5", "source": "rule:md5"},
        ],
        "confidence_rationale": "refutable claim: the cited call uses sha256, not md5",
    },
]


class _FakeClient:
    """Deterministic local model stand-in: one discovery reply per scan."""

    model = "smoke-local"
    is_local = True

    def __init__(self):
        self.calls = 0

    def complete(self, system: str, prompt: str) -> str:
        self.calls += 1
        if self.calls == 1:
            return json.dumps({"hypotheses": HYPOTHESES})
        return json.dumps({"hypotheses": []})


def _normalise_text(text: str) -> str:
    return DATE.sub("<date>", text)


def _normalise_scan(doc: dict) -> dict:
    payload = json.loads(json.dumps(doc))

    def strip_run_metadata(node):
        if isinstance(node, dict):
            for volatile in ("seconds", "run_id", "started_at", "finished_at",
                             "signature", "attested", "result_sha256"):
                node.pop(volatile, None)
            for value in node.values():
                strip_run_metadata(value)
        elif isinstance(node, list):
            for value in node:
                strip_run_metadata(value)

    strip_run_metadata(payload)
    return payload


def _normalise_cbom(doc: dict) -> dict:
    payload = json.loads(json.dumps(doc))
    payload.pop("serialNumber", None)
    payload.get("metadata", {}).pop("timestamp", None)
    return payload


def _normalise_vex(doc: dict) -> dict:
    payload = json.loads(json.dumps(doc))
    payload.pop("timestamp", None)
    return payload


def _cli_scan(out: Path) -> int:
    return cli.main([
        "scan", str(ROOT), "--out", str(out),
        "--llm", "--integration-tests", "--pdf",
    ])


requires_sandbox = pytest.mark.skipif(
    not harness.available(),
    reason="bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported",
)


@requires_sandbox
def test_integration_smoke_full_chain(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("pqreadiness.llm.client_from_env", lambda: _FakeClient())

    # 1. Determinism: the same input produces the same canonical content.
    out1, out2 = tmp_path / "out1", tmp_path / "out2"
    assert _cli_scan(out1) == 0
    assert _cli_scan(out2) == 0
    capsys.readouterr()

    scan1 = json.loads((out1 / "scan.json").read_text(encoding="utf-8"))
    scan2 = json.loads((out2 / "scan.json").read_text(encoding="utf-8"))
    assert _normalise_scan(scan1) == _normalise_scan(scan2)
    findings = scan1["findings"]
    dependencies = scan1["dependencies"]
    assert findings and dependencies

    for name in ("sarif.json", "cbom.json", "vex.json"):
        a = json.loads((out1 / name).read_text(encoding="utf-8"))
        b = json.loads((out2 / name).read_text(encoding="utf-8"))
        if name == "cbom.json":
            assert _normalise_cbom(a) == _normalise_cbom(b)
        elif name == "vex.json":
            assert _normalise_vex(a) == _normalise_vex(b)
        else:
            assert a == b

    md1 = _normalise_text((out1 / "report.md").read_text(encoding="utf-8"))
    md2 = _normalise_text((out2 / "report.md").read_text(encoding="utf-8"))
    assert md1 == md2
    html1 = _normalise_text((out1 / "report.html").read_text(encoding="utf-8"))
    html2 = _normalise_text((out2 / "report.html").read_text(encoding="utf-8"))
    assert html1 == html2

    pdf1 = _normalise_text("\n".join(p.get_text() for p in pymupdf.open(out1 / "report.pdf")))
    pdf2 = _normalise_text("\n".join(p.get_text() for p in pymupdf.open(out2 / "report.pdf")))
    assert pdf1 == pdf2

    # 2. Source discovery, rules, semantic analysis and cross-module flow.
    result = run_scan([str(ROOT)], [], 1.0, integration=True)
    result_again = run_scan([str(ROOT)], [], 1.0, integration=True)
    assert result.duplicates >= 1
    assert [(d.name, d.version) for d in result.dependencies] == [("cryptography", "3.3.2")]
    assert result.semantic.get("status") == "ok"
    assert result.integration["planned"] >= 3
    assert result.integration["executed"] >= 1
    if not runners.supports("go"):
        assert result.integration["unsupported"] >= 1

    assets = {a.location for a in result.assets}
    assert {"app.py", "pkg/keys.py", "legacy/legacy.go"} <= assets

    xmodule = [a for a in result.assets if a.data_flow_paths]
    assert any(p.get("source", {}).get("channel") == "param"
               for a in xmodule for p in a.data_flow_paths)
    assert any(p.get("source", {}).get("file") != p.get("sink", {}).get("file")
               for a in xmodule for p in a.data_flow_paths)
    assert all(p.get("status") for a in xmodule for p in a.data_flow_paths)

    taint = [f for f in result.findings if f.rule_id == "taint-flow"]
    assert taint and any(f.data_flow and f.data_flow.tainted for f in taint)
    state = [f for f in result.findings
             if f.rule_id == "rng-reseeded-deterministic"]
    assert state and state[0].file == "app.py"
    assert result.semantic["components"]["state"]["findings"] == len(state)

    # Generated integration tests stay separate from confirmed findings:
    # reachability probes mark the sink line reached (under-analysis), and an
    # unsupported language stays needs-manual-review.
    outcomes = {v.get("outcome"): v.get("status")
                for a in result.assets for v in a.validation}
    assert outcomes.get("reached") == "under-analysis"
    if not runners.supports("go"):
        assert outcomes.get("unsupported") == "needs-manual-review"
    assert "confirmed" not in outcomes.values()

    # 3. Correlation/dedup: duplicates merged, distinct findings preserved.
    report = score.score(result)
    canonical = canonical_scan(result, report, target=str(ROOT))
    canonical2 = canonical_scan(result_again, score.score(result_again), target=str(ROOT))
    assert (_normalise_scan({"f": canonical}) == _normalise_scan({"f": canonical2}))
    assert len(canonical["findings"]) == len(canonical2["findings"])
    ids = [f["id"] for f in canonical["findings"]]
    assert len(ids) == len(set(ids))
    assert len(canonical["findings"]) == len(result.findings)
    md5_places = {(f["location"], f["line"]) for f in canonical["findings"]
                  if f["finding"]["rule_id"] == "md5"}
    assert len(md5_places) == 3

    # 4. LLM hypotheses stay separate until verification reproduces them.
    hypotheses = json.loads((out1 / "hypotheses.json").read_text(encoding="utf-8"))
    assert hypotheses["status"] == "ok"
    assert hypotheses["sites_analyzed"] >= 1
    discovered = {h["hypothesis_id"]: h for h in hypotheses["hypotheses"]}
    assert set(discovered) == {"H-1", "H-2", "H-3", "H-4"}
    assert all(h["status"] == "unverified" for h in discovered.values())
    entries = hypotheses["audit"]["entries"]
    assert entries and entries[0]["prompt_sha256"]
    scan_before_verify = (out1 / "scan.json").read_text(encoding="utf-8")
    scan_ids = {f["finding"]["id"] for f in findings}
    assert not any(h_id in scan_ids for h_id in discovered)

    hyp_path = out1 / "hypotheses.json"
    static_out = tmp_path / "verification-static.json"
    assert cli.main(["verify", str(hyp_path), "--root", str(ROOT),
                     "--out", str(static_out)]) == 0
    static_ver = json.loads(static_out.read_text(encoding="utf-8"))
    assert static_ver["mode"] == "static-only"
    assert static_ver["findings"] == []
    assert static_ver["counts"].get("confirmed", 0) == 0
    assert (out1 / "scan.json").read_text(encoding="utf-8") == scan_before_verify

    # H-1 runs a real invariant check against the fixture: encrypting two
    # distinct plaintexts with AES-GCM under the same key and the fixture's
    # constant nonce reuses the keystream, so ciphertext XOR equals plaintext
    # XOR. H-2 pins the unsupported status path without claiming a defect;
    # H-3 keeps the detected weak primitive under manual review until usage
    # context is known; H-4 is a refutable claim routed to rejected.
    probes = tmp_path / "probes.json"
    probes.write_text(json.dumps({
        "H-1": (
            "import hashlib, app\n"
            "key = b'K' * 16\n"
            "first = b'alpha-payload-0000000000000000000000001'\n"
            "second = b'omega-payload-0000000000000000000000002'\n"
            "calls = []\n"
            "for i, plaintext in enumerate((first, second)):\n"
            "    app.seal(key, plaintext)\n"
            "    calls.append({'inputs': {'call': i}, 'observations': {\n"
            "        'iv': hashlib.sha256(app.STATIC_NONCE).hexdigest()}})\n"
            "finish_evidence('nonce-uniqueness', calls, variable='iv', target='seal',\n"
            "    detail='AES-GCM seal reuses the module constant STATIC_NONCE')\n"
        ),
        "H-2": "finish('unsupported', 'caller context is outside this fixture')",
        "H-3": "finish('unsupported', 'SHA-1 detected; exploitability needs usage context')",
        "H-4": (
            "import hashlib, hmac, app\n"
            "key, message = b'K' * 16, b'message'\n"
            "actual = app.authenticate(key, message)\n"
            "md5_match = actual == hmac.new(key, message, hashlib.md5).digest()\n"
            "finish_evidence('signature-verification', [{\n"
            "    'inputs': {'message': 'message'},\n"
            "    'observations': {'expected': 'reject',\n"
            "                     'accepted': 'true' if md5_match else 'false'}}],\n"
            "    detail='authenticate() uses HMAC-MD5' if md5_match\n"
            "    else 'authenticate() does not use MD5; output matches HMAC-SHA256')\n"
        ),
    }), encoding="utf-8")
    assisted_out = tmp_path / "verification-assisted.json"
    assert cli.main(["verify", str(hyp_path), "--root", str(ROOT),
                     "--out", str(assisted_out), "--test-assisted",
                     "--probes", str(probes)]) == 0
    assisted = json.loads(assisted_out.read_text(encoding="utf-8"))
    assert assisted["mode"] == "test-assisted"
    assert assisted["counts"] == {"confirmed": 1, "needs-manual-review": 2, "rejected": 1}
    assert len(assisted["findings"]) == 1
    promoted = assisted["findings"][0]
    assert promoted["rule_id"] == "H-1"
    assert promoted["verification_status"] == "confirmed"
    assert promoted["file"] == "app.py" and promoted["line_start"] == 27
    statuses = {r["hypothesis_id"]: r["status"] for r in assisted["hypotheses"]}
    assert statuses == {
        "H-1": "confirmed",
        "H-2": "needs-manual-review",
        "H-3": "needs-manual-review",
        "H-4": "rejected",
    }
    assert any(f.algorithm == "SHA-1" for f in result.findings)
    promoted_ids = {f["rule_id"] for f in assisted["findings"]}
    assert promoted_ids == {"H-1"}
    assert (out1 / "scan.json").read_text(encoding="utf-8") == scan_before_verify

    # 5. Risk Today and PQ-readiness stay independent of analysis records.
    plain = run_scan([str(ROOT)], [], 1.0, integration=False)
    assert score.score(plain).score == score.score(result).score
    assert score.score(plain).pq_score == score.score(result).pq_score
    assert "pq_score" in scan1["summary"] and "score" in scan1["summary"]

    # 6. All report formats agree with the canonical Finding model.
    assert len(findings) == len(result.findings)
    n, d = len(findings), len(dependencies)
    sarif = json.loads((out1 / "sarif.json").read_text(encoding="utf-8"))
    sarif_results = sarif["runs"][0]["results"]
    assert len(sarif_results) == n + d
    finding_results = [r for r in sarif_results if "finding_id" in r["properties"]]
    dep_results = [r for r in sarif_results if "dependency" in r["properties"]]
    assert len(finding_results) == n and len(dep_results) == d
    assert {r["properties"]["finding_id"] for r in finding_results} == {f["id"] for f in findings}
    assert {r["partialFingerprints"]["pqreadinessDependency"] for r in dep_results} == {dep["id"] for dep in dependencies}
    for f, r in zip(findings, sarif_results[:n]):
        assert r["partialFingerprints"]["pqreadinessFinding"] == f["id"]
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == f["location"]
        assert loc["region"]["startLine"] == f["line"]

    cbom = json.loads((out1 / "cbom.json").read_text(encoding="utf-8"))
    assert len(cbom["components"]) == n + len(result.dependencies)
    assert any(c["name"] == "cryptography" for c in cbom["components"])
    cbom_places = {(o["location"], o["line"], c["name"])
                   for c in cbom["components"] if c["type"] == "cryptographic-asset"
                   for o in c.get("evidence", {}).get("occurrences", [])}
    for f in findings:
        assert (f["location"], f["line"], f["algorithm"]) in cbom_places

    vex = json.loads((out1 / "vex.json").read_text(encoding="utf-8"))
    assert len(vex["statements"]) == n
    vex_by_id = {s["vulnerability"]["@id"]: s for s in vex["statements"]}
    assert set(vex_by_id) == {f["id"] for f in findings}
    assert all(vex_by_id[f["id"]]["vulnerability"]["name"] == f["algorithm"]
               for f in findings)
    assert all(s["status"] in {"affected", "not_affected", "under_investigation"}
               for s in vex["statements"])

    md = _normalise_text((out1 / "report.md").read_text(encoding="utf-8"))
    html = html1
    pdf = pdf1
    expected_score = f"{scan1['summary']['score']:.1f} из 100"
    expected_pq = f"{scan1['summary']['pq_score']:.1f} из 100"
    for text in (md, html, pdf):
        assert expected_score in text
        assert expected_pq in text
        for f in findings:
            assert f["location"] in text
            assert f["algorithm"] in text
    assert scan1["summary"]["grade"] in md and scan1["summary"]["pq_grade"] in md
    assert f"активов: {n}" in md
    assert f"активов: {n}" in html
    assert f"активов {n}:" in pdf
