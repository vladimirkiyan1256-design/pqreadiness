from pqreadiness.agents import Finding, FindingSet, Orchestrator
from pqreadiness.agents.stages import RecallAgent
from pqreadiness.llm import explain, to_markdown


def finding(algorithm="MD5", location="app.py", line=4, surface="source") -> Finding:
    return Finding(
        algorithm=algorithm,
        severity="high",
        surface=surface,
        location=location,
        line=line,
        replacement="SHA-256 or SHA-3",
        quantum_vulnerable=False,
        deprecated=True,
        evidence="hashlib.md5",
    )


def test_recall_queries_each_algorithm_once(tmp_path):
    queries: list[str] = []

    def search(query, limit=2):
        queries.append(query)
        return [
            {"content": "past report: MD5 moved to SHA-256", "similarity": 0.52},
            {"content": "unrelated noise", "similarity": 0.05},
        ]

    result = RecallAgent(search).run(FindingSet(
        findings=(finding(), finding(line=9), finding("SHA-1", "b.py")),
        scanned_files=2, scanned_endpoints=0))

    assert len(queries) == 2
    assert set(result) == {"MD5", "SHA-1"}
    assert result["MD5"][0].startswith("(0.52)")
    assert "noise" not in result["MD5"][0]


def test_recall_failure_does_not_break_the_scan(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("import hashlib\n\nd = hashlib.md5(b'x')\n",
                                    encoding="utf-8")

    def boom(query, limit=2):
        raise RuntimeError("no palace found")

    pipeline = Orchestrator(tmp_path / "out", str(project), recall_search=boom).run(
        [str(project)], [])

    assert pipeline.findings.findings
    assert any(item.status == "warning" for item in pipeline.trace)
    assert all(snippets == () for snippets in pipeline.history.values())


def test_history_reaches_explanations(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("import hashlib\n\nd = hashlib.md5(b'x')\n",
                                    encoding="utf-8")

    def search(query, limit=2):
        return [{"content": "Q3 report: MD5 replaced by SHA-256 in the gateway",
                 "similarity": 0.61}]

    pipeline = Orchestrator(tmp_path / "out", str(project), recall_search=search).run(
        [str(project)], [])

    assert pipeline.history["MD5"]
    markdown = (tmp_path / "out" / "explanations.md").read_text(encoding="utf-8")
    assert "Q3 report: MD5 replaced by SHA-256" in markdown
    assert "Из прошлых отчётов и заметок" in markdown


def test_explain_attaches_history_to_rules():
    explanations, errors = explain([finding()], history={"MD5": ("(0.5) old note",)})
    assert not errors
    assert explanations[0].history == ("(0.5) old note",)
    assert "old note" in to_markdown(explanations, [])
