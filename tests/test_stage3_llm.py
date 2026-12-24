import json
from pathlib import Path

import pytest

from pqreadiness import cli
from pqreadiness.llm import (
    FULL_DRAFT7,
    INVALID,
    PARTIAL_MANUAL,
    UNSUPPORTED_SCHEMA_CONSTRAINT,
    Budget,
    LLMError,
    schema_validation,
    validate_hypothesis,
)
from pqreadiness.llm import hypothesis as hypothesis_module

SECRET_VALUE = "AbCdEf0123456789AbCdEf0123456789"

SOURCE = f'''\
import hashlib

API_KEY = "{SECRET_VALUE}"


def derive(key):
    return hashlib.md5(key).digest()
'''


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "crypto.py").write_text(SOURCE, encoding="utf-8")
    return root


def _hypothesis(**overrides):
    base = {
        "hypothesis_id": "H-1",
        "title": "MD5 key derivation",
        "vulnerability_class": "cwe-328",
        "description": "derive() uses `hashlib.md5` on the key.",
        "affected_locations": [{"file": "crypto.py", "line": 7}],
        "related_functions": ["derive"],
        "evidence": [{"file": "crypto.py", "line": 7,
                      "snippet": "return hashlib.md5(key).digest()"}],
        "missing_security_invariant": "key derivation must use a slow KDF",
        "attack_preconditions": ["key is derived from a password"],
        "potential_impact": "fast guessing of the derived key",
        "verification_plan": ["call derive with a known key and check the digest"],
        "recommended_references": [
            {"title": "RSS", "source": "https://example.com/kdf"},
            {"title": "weak-hash", "source": "rule:md5"},
        ],
        "confidence_rationale": "direct call in the cited line",
    }
    base.update(overrides)
    return base


class FakeClient:
    model = "fake-1"

    def __init__(self, reply="", *, is_local=True):
        self.reply = reply
        self.is_local = is_local
        self.calls = []

    def complete(self, system: str, prompt: str) -> str:
        self.calls.append((system, prompt))
        return self.reply


def test_full_draft7_validation_mode(tmp_path):
    root = _project(tmp_path)
    outcome = validate_hypothesis(_hypothesis(), root, model="m")
    assert outcome.ok
    assert outcome.validation_mode == FULL_DRAFT7
    assert outcome.hypothesis.validation_mode == FULL_DRAFT7
    assert outcome.hypothesis.status == "unverified"


def test_manual_mode_without_jsonschema(monkeypatch, tmp_path):
    root = _project(tmp_path)
    monkeypatch.setattr(hypothesis_module, "Draft7Validator", None)
    outcome = validate_hypothesis(_hypothesis(), root, model="m")
    assert outcome.ok
    assert outcome.validation_mode == PARTIAL_MANUAL
    assert outcome.hypothesis.validation_mode == PARTIAL_MANUAL
    assert outcome.hypothesis.status == "unverified"

    bad = validate_hypothesis(_hypothesis(evidence=[]), root, model="m")
    assert not bad.ok
    assert bad.validation_mode == INVALID
    assert any("too few items" in e for e in bad.errors)


def test_manual_validator_checks_extended_constraints(monkeypatch):
    monkeypatch.setattr(hypothesis_module, "Draft7Validator", None)
    schema = {
        "type": "object",
        "required": ["name"],
        "additionalProperties": False,
        "properties": {
            "name": {"type": "string", "maxLength": 3, "pattern": "^[a-z]+$"},
            "count": {"type": "integer", "minimum": 1, "maximum": 5},
            "kind": {"type": "string", "enum": ["a", "b"]},
        },
    }
    errors, mode = schema_validation(
        {"name": "abcd", "count": 9, "kind": "c"}, schema)
    assert mode == INVALID
    assert len(errors) == 3

    errors, mode = schema_validation({"name": "abc", "count": 5, "kind": "b"}, schema)
    assert errors == []
    assert mode == PARTIAL_MANUAL


def test_unsupported_constraint_keeps_hypothesis_unverified(monkeypatch, tmp_path):
    root = _project(tmp_path)
    monkeypatch.setattr(hypothesis_module, "Draft7Validator", None)
    errors, mode = schema_validation(
        {"x": "yes"}, {"type": "object", "properties": {"x": {"type": "string", "format": "email"}}})
    assert errors == []
    assert mode == UNSUPPORTED_SCHEMA_CONSTRAINT

    schema = dict(hypothesis_module.HYPOTHESIS_SCHEMA)
    schema["properties"] = dict(schema["properties"])
    schema["properties"]["hypothesis_id"] = {
        **schema["properties"]["hypothesis_id"], "format": "uuid"}
    monkeypatch.setattr(hypothesis_module, "HYPOTHESIS_SCHEMA", schema)
    outcome = validate_hypothesis(_hypothesis(hypothesis_id="H-1"), root, model="m")
    assert outcome.ok
    assert outcome.validation_mode == UNSUPPORTED_SCHEMA_CONSTRAINT
    assert outcome.hypothesis.validation_mode == UNSUPPORTED_SCHEMA_CONSTRAINT
    assert outcome.hypothesis.status == "unverified"


def test_llm_discovery_is_separate_from_scan_findings(tmp_path, monkeypatch):
    root = _project(tmp_path)
    out = tmp_path / "out"
    reply = json.dumps({"hypotheses": [_hypothesis()]})
    fake = FakeClient(reply, is_local=True)
    monkeypatch.setattr("pqreadiness.llm.client_from_env", lambda: fake)

    code = cli.main(["scan", str(root), "--out", str(out), "--llm"])
    assert code == 0
    assert len(fake.calls) >= 1

    scan = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    assert not any(
        item.get("hypothesis_id") == "H-1" or item.get("id") == "H-1"
        for item in scan.get("findings", [])
    )

    hypotheses = json.loads((out / "hypotheses.json").read_text(encoding="utf-8"))
    assert hypotheses["schema"] == "pqreadiness-hypotheses/1"
    assert hypotheses["status"] == "ok"
    assert hypotheses["promotion"] == "verification-engine-only"
    assert len(hypotheses["hypotheses"]) == 1
    item = hypotheses["hypotheses"][0]
    assert item["status"] == "unverified"
    assert item["validation_mode"] in ("full_draft7", "partial_manual")
    assert item["site"]["file"] == "crypto.py"

    text = (out / "hypotheses.json").read_text(encoding="utf-8")
    audit_text = json.dumps(hypotheses["audit"])
    assert SECRET_VALUE not in audit_text
    assert "hashlib.md5" not in audit_text
    assert "entries" in hypotheses["audit"]
    assert text  # written


def test_external_provider_needs_explicit_consent(tmp_path):
    from pqreadiness.llm.pipeline import run_llm_discovery
    from pqreadiness.models import ScanResult

    root = _project(tmp_path)
    out = tmp_path / "out"
    result = ScanResult()
    fake = FakeClient(json.dumps({"hypotheses": []}), is_local=False)

    blocked = run_llm_discovery(result, [str(root)], out, str(root), client=fake)
    assert blocked["status"] == "blocked"
    assert blocked["external"] is True
    assert fake.calls == []
    assert any("consent" in e for e in blocked["errors"])

    allowed = run_llm_discovery(result, [str(root)], out, str(root), client=fake,
                                allow_external=True, budget=Budget())
    assert allowed["external"] is True
    assert len(fake.calls) >= 1
    assert allowed["status"] in ("ok", "partial", "error")


def test_missing_api_key_reports_unavailable_and_scan_succeeds(tmp_path, monkeypatch):
    root = _project(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr("pqreadiness.llm.client_from_env", lambda: None)

    code = cli.main(["scan", str(root), "--out", str(out), "--llm"])
    assert code == 0
    payload = json.loads((out / "hypotheses.json").read_text(encoding="utf-8"))
    assert payload["status"] == "unavailable"
    assert payload["hypotheses"] == []
    assert any("PQREADINESS_LLM_API_KEY" in e for e in payload["errors"])


def test_llm_error_per_site_does_not_break_scan(tmp_path, monkeypatch):
    root = _project(tmp_path)
    out = tmp_path / "out"

    class FailingClient(FakeClient):
        def complete(self, system: str, prompt: str) -> str:
            raise LLMError("provider down")

    monkeypatch.setattr("pqreadiness.llm.client_from_env", lambda: FailingClient())
    code = cli.main(["scan", str(root), "--out", str(out), "--llm"])
    assert code == 0
    payload = json.loads((out / "hypotheses.json").read_text(encoding="utf-8"))
    assert payload["status"] == "error"
    assert any("provider down" in e for e in payload["errors"])
    assert (out / "scan.json").is_file()


def test_malicious_reply_cannot_self_confirm(tmp_path, monkeypatch):
    root = _project(tmp_path)
    out = tmp_path / "out"
    forged = _hypothesis(status="confirmed", severity="critical")
    fake = FakeClient(json.dumps({"hypotheses": [forged]}))
    monkeypatch.setattr("pqreadiness.llm.client_from_env", lambda: fake)

    code = cli.main(["scan", str(root), "--out", str(out), "--llm"])
    assert code == 0
    payload = json.loads((out / "hypotheses.json").read_text(encoding="utf-8"))
    assert payload["hypotheses"] == []
    assert payload["rejected"]
    assert any("confirmed" in " ".join(r["errors"]) or "status" in " ".join(r["errors"])
               for r in payload["rejected"])
    scan_text = (out / "scan.json").read_text(encoding="utf-8")
    assert "H-1" not in scan_text or "hypothesis" not in scan_text
