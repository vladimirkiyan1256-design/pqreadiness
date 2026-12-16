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

from pqreadiness import cli, score
from pqreadiness.canonical import canonical_scan
from pqreadiness.cli import run_scan

ROOT = Path(__file__).parent / "fixtures" / "integration_smoke"
DATE = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?(?:Z| UTC)?")

HYPOTHESES = [
    {
        "hypothesis_id": "H-1",
        "title": "Static nonce reused in SHA-256 input",
        "vulnerability_class": "cwe-329",
        "description": "seal_nonce() mixes `hashlib.sha256` with a constant nonce.",
        "affected_locations": [{"file": "app.py", "line": 25}],
        "related_functions": ["seal_nonce"],
        "evidence": [{"file": "app.py", "line": 25,
                      "snippet": "    nonce = STATIC_NONCE"}],
        "missing_security_invariant": "the nonce must be unique per message",
        "attack_preconditions": ["two messages are produced with the same nonce"],
        "potential_impact": "identical outputs for identical inputs expose the fixed nonce",
        "verification_plan": ["call seal_nonce twice with the same arguments"],
        "recommended_references": [
            {"title": "NIST SP 800-38D", "source": "https://example.com/nonce"},
            {"title": "static-iv", "source": "rule:static-iv"},
        ],
        "confidence_rationale": "constant nonce visible at the cited line",
    },
    {
        "hypothesis_id": "H-2",
        "title": "IV constant in HMAC input",
        "vulnerability_class": "cwe-329",
        "description": "seal_iv() uses a constant `IV` value.",
        "affected_locations": [{"file": "app.py", "line": 33}],
        "related_functions": ["seal_iv"],
        "evidence": [{"file": "app.py", "line": 33,
                      "snippet": "    iv = IV"}],
        "missing_security_invariant": "the IV must be unpredictable",
        "attack_preconditions": ["an attacker observes two outputs"],
        "potential_impact": "static input weakens the construction",
        "verification_plan": ["inspect the IV constant"],
        "recommended_references": [
            {"title": "NIST SP 800-38D", "source": "https://example.com/iv"},
            {"title": "static-iv", "source": "rule:static-iv"},
        ],
        "confidence_rationale": "constant IV visible in the module",
    },
    {
        "hypothesis_id": "H-3",
        "title": "Weak hash algorithm SHA-1 on input",
        "vulnerability_class": "cwe-328",
        "description": "handle() hashes input with `hashlib.sha1`, which is not collision resistant.",
        "affected_locations": [{"file": "app.py", "line": 9}],
        "related_functions": ["handle"],
        "evidence": [{"file": "app.py", "line": 9,
                      "snippet": "    return hashlib.sha1(payload).hexdigest()"}],
        "missing_security_invariant": "digests that need collision resistance must use a strong hash",
        "attack_preconditions": ["an attacker can supply inputs whose SHA-1 digests must stay distinct"],
        "potential_impact": "SHA-1 collisions make the digest non-binding for attacker-supplied data",
        "verification_plan": ["inspect handle() and the hash algorithm it calls"],
        "recommended_references": [
            {"title": "RFC 6194", "source": "https://example.com/sha1"},
            {"title": "sha1", "source": "rule:sha1"},
        ],
        "confidence_rationale": "direct weak-hash call",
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

    def strip_seconds(node):
        if isinstance(node, dict):
            node.pop("seconds", None)
            for value in node.values():
                strip_seconds(value)
        elif isinstance(node, list):
            for value in node:
                strip_seconds(value)

    strip_seconds(payload)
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

    # unsupported never becomes a confirmed check; a reproduced test does.
    outcomes = {v.get("outcome"): v.get("status")
                for a in result.assets for v in a.validation}
    assert outcomes.get("reproduced") == "confirmed"
    assert outcomes.get("unsupported") == "needs-manual-review"
    assert "unsupported" not in {f.verification_status for f in result.findings
                                 if f.verification_status == "confirmed"}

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
    assert set(discovered) == {"H-1", "H-2", "H-3"}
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

    # H-1 runs a real invariant check against the fixture: seal_nonce() must
    # return the same bytes for two identical calls only because its nonce is
    # a module constant. H-2 and H-3 only pin verifier status routing.
    probes = tmp_path / "probes.json"
    probes.write_text(json.dumps({
        "H-1": (
            "import app\n"
            "first = app.seal_nonce(b'key', b'message')\n"
            "second = app.seal_nonce(b'key', b'message')\n"
            "if first == second:\n"
            "    finish('reproduced', 'seal_nonce output is identical for identical inputs')\n"
            "else:\n"
            "    finish('not-reproduced', 'seal_nonce outputs differ')\n"
        ),
        "H-2": "finish('unsupported', 'no runner for this platform')",
        "H-3": "finish('not-reproduced', 'digest differs for distinct inputs')",
    }), encoding="utf-8")
    assisted_out = tmp_path / "verification-assisted.json"
    assert cli.main(["verify", str(hyp_path), "--root", str(ROOT),
                     "--out", str(assisted_out), "--test-assisted",
                     "--probes", str(probes)]) == 0
    assisted = json.loads(assisted_out.read_text(encoding="utf-8"))
    assert assisted["mode"] == "test-assisted"
    assert assisted["counts"] == {"confirmed": 1, "needs-manual-review": 1, "rejected": 1}
    assert len(assisted["findings"]) == 1
    promoted = assisted["findings"][0]
    assert promoted["rule_id"] == "H-1"
    assert promoted["verification_status"] == "confirmed"
    assert promoted["file"] == "app.py" and promoted["line_start"] == 25
    statuses = {r["hypothesis_id"]: r["status"] for r in assisted["hypotheses"]}
    assert statuses == {"H-1": "confirmed", "H-2": "needs-manual-review", "H-3": "rejected"}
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
