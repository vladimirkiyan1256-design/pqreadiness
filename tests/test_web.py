import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from urllib.parse import urlencode

import pytest

from pqreadiness.web import Panel, make_handler, render_index, split_artifact

LEGACY = """
import hashlib

def digest(data):
    return hashlib.md5(data).hexdigest()
"""


@pytest.fixture
def panel_server(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text(LEGACY, encoding="utf-8")
    panel = Panel(tmp_path / "work")
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(panel))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], panel, project
    server.shutdown()
    server.server_close()


def request(port: int, method: str, path: str, body: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Content-Type": "application/x-www-form-urlencoded"} if body else {}
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    payload = response.read().decode("utf-8")
    status, location = response.status, response.getheader("Location")
    conn.close()
    return status, location, payload


def test_index_renders_form(panel_server):
    port, _, _ = panel_server
    status, _, body = request(port, "GET", "/")
    assert status == 200
    assert "<form" in body and "Путь к проекту" in body
    assert "Пока нет ни одного скана" in body


def test_scan_redirects_to_report(panel_server):
    port, _, project = panel_server
    status, location, _ = request(port, "POST", "/scan", urlencode({"path": str(project)}))
    assert status == 303
    assert location.startswith("/report/")
    report_status, _, report = request(port, "GET", location)
    assert report_status == 200
    assert "Риск сегодня" in report
    assert "PQ-готовность" in report
    assert "MD5" in report


def test_artifacts_are_served(panel_server):
    port, _, project = panel_server
    _, location, _ = request(port, "POST", "/scan", urlencode({"path": str(project)}))
    scan_id = location.rsplit("/", 1)[-1]
    status, _, body = request(port, "GET", f"/artifacts/{scan_id}/cbom.json")
    assert status == 200
    assert json.loads(body)["specVersion"] == "1.6"


def test_traversal_is_blocked(panel_server):
    port, _, project = panel_server
    _, location, _ = request(port, "POST", "/scan", urlencode({"path": str(project)}))
    scan_id = location.rsplit("/", 1)[-1]
    status, _, _ = request(port, "GET", f"/artifacts/{scan_id}/..%2f..%2fetc%2fpasswd")
    assert status == 404


def test_unknown_report_returns_404(panel_server):
    port, _, _ = panel_server
    status, _, _ = request(port, "GET", "/report/deadbeef")
    assert status == 404


def test_empty_path_is_rejected(panel_server):
    port, _, _ = panel_server
    status, _, body = request(port, "POST", "/scan", urlencode({"path": "  "}))
    assert status == 400
    assert "Укажите путь" in body


def test_missing_path_is_reported(panel_server, tmp_path):
    port, _, _ = panel_server
    status, _, body = request(port, "POST", "/scan",
                              urlencode({"path": str(tmp_path / "absent")}))
    assert status == 400
    assert "не выполнен" in body


def test_history_lists_scans(panel_server):
    port, _, project = panel_server
    request(port, "POST", "/scan", urlencode({"path": str(project)}))
    status, _, body = request(port, "GET", "/")
    assert status == 200
    assert str(project) in body
    assert "badge" in body


def test_endpoint_parsing_accepts_host_only():
    from pqreadiness.web import _parse_endpoints
    assert _parse_endpoints("example.com, 10.0.0.5:8443") == [
        ("example.com", 443), ("10.0.0.5", 8443),
    ]


def test_render_index_escapes_target():
    class FakePanel:
        history = []

    body = render_index(FakePanel(), error="<script>alert(1)</script>")
    assert "<script>alert(1)</script>" not in body


def test_dashboard_renders_scans_and_findings(panel_server):
    port, panel, project = panel_server
    status, _, _ = request(port, "POST", "/scan", urlencode({"path": str(project), "timeout": "1"}))
    assert status == 303
    status, _, body = request(port, "GET", "/dashboard")
    assert status == 200
    assert "Дашборд" in body
    assert "data-severity='critical'" in body
    assert "MD5" in body
    assert "показано 1 из 1" in body


def test_dashboard_empty_state(tmp_path):
    panel = Panel(tmp_path / "work")
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(panel))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, _, body = request(server.server_address[1], "GET", "/dashboard")
    finally:
        server.shutdown()
        server.server_close()
    assert status == 200
    assert "История пуста" in body


def test_dashboard_filters_by_query(panel_server):
    port, panel, project = panel_server
    request(port, "POST", "/scan", urlencode({"path": str(project), "timeout": "1"}))
    status, _, body = request(port, "GET", "/dashboard?severity=high")
    assert status == 200
    assert "показано 0 из 1" in body
    assert body.count(" hidden>") == 1

    status, _, body = request(port, "GET", "/dashboard?q=md5")
    assert status == 200
    assert "показано 1 из 1" in body
    assert " hidden>" not in body

    status, _, body = request(port, "GET", "/dashboard?q=nothing-matches")
    assert status == 200
    assert "показано 0 из 1" in body


def test_split_artifact_accepts_known_names_only():
    assert split_artifact(["abc123", "cbom.json"]) == ("abc123", "cbom.json")
    assert split_artifact(["a", "b", "report.md"]) == ("a/b", "report.md")
    assert split_artifact(["abc123", "secret.txt"]) is None
    assert split_artifact(["cbom.json"]) is None
    assert split_artifact([]) is None


def test_artifacts_route_serves_known_file_and_rejects_others(panel_server):
    port, panel, project = panel_server
    status, location, _ = request(port, "POST", "/scan", urlencode({"path": str(project), "timeout": "1"}))
    assert status == 303
    scan_id = location.rsplit("/", 1)[-1]
    status, _, body = request(port, "GET", f"/artifacts/{scan_id}/cbom.json")
    assert status == 200
    assert json.loads(body)["bomFormat"] == "CycloneDX"
    status, _, _ = request(port, "GET", f"/artifacts/{scan_id}/history.sqlite3")
    assert status == 404
    status, _, _ = request(port, "GET", "/artifacts/missing/cbom.json")
    assert status == 404
