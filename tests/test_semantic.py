from pqreadiness import semantic
from pqreadiness.cli import main


HITS = [
    {"source_file": "out/report.md", "text": "TLS 1.0 in legacy-java", "similarity": 0.91},
    {"source_file": "notes.md", "text": "weak RSA keys in the payment gateway", "similarity": 0.77},
]


def test_recall_without_mempalace_explains_the_extra(monkeypatch, capsys):
    monkeypatch.setattr(semantic, "available", lambda: False)
    assert main(["recall", "search", "weak tls"]) == 2
    err = capsys.readouterr().err
    assert "mempalace is not installed" in err
    assert "pqreadiness[mempalace]" in err


def test_recall_search_prints_hits(monkeypatch, capsys):
    monkeypatch.setattr(semantic, "search", lambda *a, **k: HITS)
    assert main(["recall", "search", "weak tls", "--limit", "2"]) == 0
    out = capsys.readouterr().out
    assert "out/report.md" in out
    assert "0.91" in out
    assert "weak RSA keys" in out


def test_recall_search_json(monkeypatch, capsys):
    monkeypatch.setattr(semantic, "search", lambda *a, **k: HITS)
    assert main(["recall", "search", "weak tls", "--json"]) == 0
    import json

    payload = json.loads(capsys.readouterr().out)
    assert [hit["source_file"] for hit in payload] == ["out/report.md", "notes.md"]


def test_recall_index_passes_wing_and_palace(monkeypatch, tmp_path):
    calls = {}

    def fake_index(paths, *, palace=None, wing=None):
        calls.update(paths=list(paths), palace=palace, wing=wing)
        return [{"success": True, "files": 3}]

    monkeypatch.setattr(semantic, "index", fake_index)
    code = main(["recall", "index", str(tmp_path), "--palace", "/tmp/palace",
                 "--wing", "audit"])
    assert code == 0
    assert calls == {"paths": [str(tmp_path)], "palace": "/tmp/palace", "wing": "audit"}


def test_recall_reports_backend_error(monkeypatch, capsys):
    def boom(*args, **kwargs):
        raise semantic.SemanticError("palace is empty")

    monkeypatch.setattr(semantic, "search", boom)
    assert main(["recall", "search", "anything"]) == 1
    assert "palace is empty" in capsys.readouterr().err


def test_index_single_file_uses_files_payload(monkeypatch, tmp_path):
    import sys
    import types
    from pathlib import Path

    report = tmp_path / "report.md"
    report.write_text("weak TLS", encoding="utf-8")
    captured = {}

    def fake_run_mine(payload):
        captured.update(payload)
        return {"success": True}

    fake_service = types.ModuleType("mempalace.service")
    fake_service.run_mine = fake_run_mine
    monkeypatch.setitem(sys.modules, "mempalace", types.ModuleType("mempalace"))
    monkeypatch.setitem(sys.modules, "mempalace.service", fake_service)
    monkeypatch.setattr(semantic, "available", lambda: True)
    monkeypatch.setattr(semantic, "default_palace", lambda: Path("/tmp/palace"))

    semantic.index([str(report)], wing="audit")
    assert captured["files"] == ["report.md"]
    assert captured["source"] == str(tmp_path)
    assert captured["wing"] == "audit"
    assert captured["mode"] == "projects"


def test_semantic_search_uses_default_wing(monkeypatch):
    from pathlib import Path

    recorded = {}

    def fake_search_memories(**kwargs):
        recorded.update(kwargs)
        return {"results": []}

    monkeypatch.setattr(semantic, "available", lambda: True)
    monkeypatch.setattr(semantic, "default_palace", lambda: Path("/tmp/palace"))
    import sys
    import types

    fake_pkg = types.ModuleType("mempalace")
    fake_sub = types.ModuleType("mempalace.searcher")
    fake_sub.search_memories = fake_search_memories
    monkeypatch.setitem(sys.modules, "mempalace", fake_pkg)
    monkeypatch.setitem(sys.modules, "mempalace.searcher", fake_sub)

    assert semantic.search("q", limit=3) == []
    assert recorded["wing"] == semantic.DEFAULT_WING
    assert recorded["n_results"] == 3
    assert recorded["palace_path"] == "/tmp/palace"
