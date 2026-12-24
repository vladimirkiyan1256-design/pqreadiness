"""Тесты документа языковых уровней (scripts/language_coverage.py, §4.6)."""
from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "language_coverage.py"


def _module():
    spec = importlib.util.spec_from_file_location("language_coverage", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_document_matches_the_code():
    module = _module()
    committed = module.OUT.read_text(encoding="utf-8")
    assert committed == module.render(module.facts())


def test_every_intake_extension_has_a_row():
    module = _module()
    facts = module.facts()
    text = module.render(facts)
    for ext in facts["extensions"]:
        assert f"| `{ext}` |" in text, ext


def test_tiers_follow_the_actual_layers():
    module = _module()
    facts = module.facts()
    for ext in facts["c_like"] + ["py"]:
        if ext in facts["extensions"]:
            assert module.tier(ext, facts) == 1, ext
    for ext in facts["reach"]:
        if ext != "py":
            assert module.tier(ext, facts) == 2, ext
    for ext in facts["extensions"]:
        if ext not in facts["c_like"] and ext != "py" and ext not in facts["reach"]:
            assert module.tier(ext, facts) == 3, ext


def test_a_new_reach_language_changes_the_document(tmp_path, monkeypatch):
    module = _module()
    facts = module.facts()
    before = module.render(facts)
    facts["reach"]["php"] = "js"
    after = module.render(facts)
    assert before != after
    assert "| `php` | 2 |" in after
