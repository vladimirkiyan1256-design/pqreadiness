import json

import pytest

from pqreadiness.agents.contracts import Finding
from pqreadiness.llm import (
    LLMError,
    OpenAICompatibleClient,
    client_from_env,
    explain,
    rule_explanations,
    to_json,
    to_markdown,
)


def finding(algorithm="MD5", location="server.go", line=4, surface="source",
            replacement="SHA-256 or SHA-3", quantum=False, deprecated=True,
            evidence='"crypto/md5"', severity="critical"):
    return Finding(
        algorithm=algorithm,
        severity=severity,
        surface=surface,
        location=location,
        line=line,
        replacement=replacement,
        quantum_vulnerable=quantum,
        deprecated=deprecated,
        evidence=evidence,
    )


class FakeClient:
    model = "fake-1"

    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    def complete(self, system, prompt):
        self.calls.append(prompt)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def test_rule_explanation_covers_quantum_and_patch():
    item = finding(algorithm="RSA-2048", quantum=True, deprecated=False,
                   replacement="ML-KEM or ML-DSA", location="Keys.java")
    text = rule_explanations([item])[0]
    assert "Shor" in text.summary
    assert "ML-KEM" in text.summary
    assert text.source == "rule"
    assert "ML-DSA" in text.patch


def test_rule_explanation_language_hint():
    go = rule_explanations([finding()])[0]
    python = rule_explanations([finding(location="app.py")])[0]
    assert "sha256" in go.patch
    assert "hashlib" in python.patch


def test_llm_path_uses_model_reply():
    client = FakeClient(json.dumps([
        {"key": finding().key, "summary": "MD5 collisions are practical.", "patch": "sha256.Sum256(data)"}
    ]))
    items, errors = explain([finding()], client)
    assert errors == []
    assert items[0].source == "llm:fake-1"
    assert "practical" in items[0].summary
    assert client.calls


def test_unknown_keys_are_dropped_and_rules_fill_gaps():
    client = FakeClient(json.dumps([
        {"key": "ghost|file|1|source", "summary": "invented", "patch": "x"},
    ]))
    items, errors = explain([finding()], client)
    assert len(items) == 1
    assert items[0].source == "rule"
    assert any("not covered" in message for message in errors)


def test_invalid_json_falls_back():
    items, errors = explain([finding()], FakeClient("not json at all"))
    assert items[0].source == "rule"
    assert any("not JSON" in message for message in errors)


def test_llm_error_falls_back():
    items, errors = explain([finding()], FakeClient(LLMError("boom")))
    assert items[0].source == "rule"
    assert errors == ["llm: boom"]


def test_fenced_json_is_accepted():
    reply = "```json\n" + json.dumps([{"key": finding().key, "summary": "s", "patch": "p"}]) + "\n```"
    items, errors = explain([finding()], FakeClient(reply))
    assert errors == []
    assert items[0].source == "llm:fake-1"


def test_client_requires_key(monkeypatch):
    monkeypatch.delenv("PQREADINESS_LLM_API_KEY", raising=False)
    assert client_from_env() is None
    with pytest.raises(LLMError):
        OpenAICompatibleClient(api_key="").complete("s", "p")


def test_client_reads_env(monkeypatch):
    monkeypatch.setenv("PQREADINESS_LLM_API_KEY", "test-key")
    monkeypatch.setenv("PQREADINESS_LLM_MODEL", "test-model")
    client = client_from_env()
    assert client is not None
    assert client.model == "test-model"


def test_markdown_and_json_render():
    items, errors = explain([finding()], FakeClient("bad"))
    markdown = to_markdown(items, errors)
    assert "Объяснения находок" in markdown
    assert "Предупреждения" in markdown
    payload = json.loads(to_json(items, errors))
    assert payload["explanations"][0]["key"] == finding().key
    assert payload["errors"]
