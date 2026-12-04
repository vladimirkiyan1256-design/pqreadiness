from __future__ import annotations

import html
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .agents import AgentError, Orchestrator
from .backfill import backfill_pq
from .store import ScanRow, Store

ARTIFACTS = {"report.html", "report.md", "cbom.json", "sarif.json", "trace.json"}
GRADE_CLASS = {"A": "ok", "B": "good", "C": "warn", "D": "high", "F": "bad"}

STYLE = """
:root { color-scheme: light dark; --fg:#16181d; --muted:#5b6472; --line:#d8dde5; --bg:#fff;
  --accent:#0b5cff; --panel:#f6f8fb; }
@media (prefers-color-scheme: dark) { :root { --fg:#e8ecf3; --muted:#9aa4b2; --line:#2a303a;
  --bg:#12151a; --panel:#181c22; --accent:#7aa2ff; } }
* { box-sizing: border-box; }
body { margin:0 auto; max-width:880px; padding:28px 18px 64px; background:var(--bg); color:var(--fg);
  font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
h1 { font-size:24px; line-height:1.2; margin:0 0 6px; }
h2 { font-size:17px; margin:28px 0 12px; }
.sub { color:var(--muted); font-size:14px; margin-bottom:24px; }
form { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:18px; }
label { display:block; font-size:13px; color:var(--muted); margin:12px 0 6px; }
label:first-of-type { margin-top:0; }
input { width:100%; padding:11px 12px; border:1px solid var(--line); border-radius:9px;
  background:var(--bg); color:var(--fg); font:inherit; }
button { margin-top:16px; padding:12px 18px; border:0; border-radius:9px; background:var(--accent);
  color:#fff; font:inherit; font-weight:600; cursor:pointer; }
ul { list-style:none; padding:0; margin:0; }
li.scan { display:flex; gap:12px; align-items:center; padding:12px 0; border-bottom:1px solid var(--line); }
.badge { flex:0 0 auto; width:38px; height:38px; border-radius:10px; border:2px solid var(--muted);
  display:grid; place-items:center; font-weight:700; font-size:17px; }
.badge.ok, .badge.good { border-color:#2b8a3e; color:#2b8a3e; }
.badge.warn { border-color:#b8860b; color:#b8860b; }
.badge.high { border-color:#d9480f; color:#d9480f; }
.badge.bad { border-color:#c1121f; color:#c1121f; }
.badge.pq { border-style:dashed; width:34px; height:34px; font-size:15px; }
.meta { min-width:0; flex:1; }
.meta code { display:block; font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;
  overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.meta span { color:var(--muted); font-size:13px; display:block; margin-top:2px; }
a { color:var(--accent); }
.empty { color:var(--muted); font-size:14px; }
.error { background:#c1121f14; border:1px solid #c1121f66; padding:12px 14px; border-radius:10px; }
"""


@dataclass
class ScanRecord:
    id: str
    target: str
    grade: str
    score: float
    findings: int
    created: str
    out_dir: Path
    files: list[str] = field(default_factory=list)
    pq_grade: str = ""
    pq_score: float = 0.0


def split_artifact(rest: list[str]) -> tuple[str, str] | None:
    """Split `/artifacts/<scan id…>/<file>` into a scan id and a known artifact name."""
    if len(rest) < 2:
        return None
    name = rest[-1]
    if name not in ARTIFACTS:
        return None
    return "/".join(rest[:-1]), name


class Panel:
    def __init__(self, workdir: Path, store: Store | None = None) -> None:
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.store = store or Store(self.workdir / "history.sqlite3")
        backfill_pq(self.store)

    @property
    def history(self) -> list[ScanRecord]:
        return [
            ScanRecord(id=row.id, target=row.target, grade=row.grade, score=row.score,
                       findings=row.findings, created=row.created, out_dir=row.out_dir,
                       files=list(row.files), pq_grade=row.pq_grade, pq_score=row.pq_score)
            for row in self.store.all()
        ]

    def submit(self, path: str, endpoints: list[tuple[str, int]], timeout: float) -> ScanRecord:
        scan_id = uuid.uuid4().hex[:12]
        out_dir = self.workdir / scan_id
        pipeline = Orchestrator(out_dir, path).run([path], endpoints)
        record = ScanRecord(
            id=scan_id,
            target=path,
            grade=pipeline.risk.grade,
            score=pipeline.risk.score,
            findings=len(pipeline.findings.findings),
            created=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            out_dir=out_dir,
            files=sorted(pipeline.artifacts),
            pq_grade=pipeline.risk.pq_grade,
            pq_score=pipeline.risk.pq_score,
        )
        self.store.add(ScanRow(id=record.id, target=record.target, grade=record.grade,
                               score=record.score, findings=record.findings,
                               created=record.created, out_dir=record.out_dir,
                               files=list(record.files), pq_grade=record.pq_grade,
                               pq_score=record.pq_score))
        return record

    def find(self, scan_id: str) -> ScanRecord | None:
        row = self.store.get(scan_id)
        if row is None:
            return None
        return ScanRecord(id=row.id, target=row.target, grade=row.grade, score=row.score,
                          findings=row.findings, created=row.created, out_dir=row.out_dir,
                          files=list(row.files), pq_grade=row.pq_grade, pq_score=row.pq_score)


def render_index(panel: Panel, error: str = "") -> str:
    rows = []
    for record in panel.history:
        css = GRADE_CLASS.get(record.grade, "")
        pq = ""
        if record.pq_grade:
            pq = (f"<div class='badge pq {GRADE_CLASS.get(record.pq_grade, '')}' "
                  f"title='PQ-готовность'>{html.escape(record.pq_grade)}</div>")
        detail = f"{record.findings} находок · риск {record.score}/100"
        if record.pq_grade:
            detail += f" · PQ {record.pq_score}/100"
        rows.append(
            f"<li class='scan'><div class='badge {css}'>{html.escape(record.grade)}</div>{pq}"
            f"<div class='meta'><code>{html.escape(record.target)}</code>"
            f"<span>{detail} · {record.created}</span></div>"
            f"<a href='/report/{record.id}'>отчёт</a></li>"
        )
    history = "".join(rows) or "<p class='empty'>Пока нет ни одного скана.</p>"
    error_block = f"<p class='error'>{html.escape(error)}</p>" if error else ""
    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pqreadiness</title><style>{STYLE}</style></head><body>
<h1>Проверка готовности к постквантовой миграции</h1>
<p class="sub">Укажите путь к проекту на этой машине и, если нужно, TLS-эндпоинты.</p>
{error_block}
<form method="post" action="/scan">
  <label for="path">Путь к проекту</label>
  <input id="path" name="path" value="" placeholder="/srv/app" required>
  <label for="tls">TLS-эндпоинты через запятую</label>
  <input id="tls" name="tls" placeholder="example.com:443, 10.0.0.5:8443">
  <label for="timeout">Таймаут пробы, секунды</label>
  <input id="timeout" name="timeout" value="5" inputmode="decimal">
  <button type="submit">Запустить скан</button>
</form>
<h2>История</h2>
<p><a href="/dashboard">Открыть дашборд →</a></p>
<ul>{history}</ul>
</body></html>
"""


def dashboard_data(panel: Panel) -> dict:
    import json

    scans = panel.history
    grades = {letter: 0 for letter in "ABCDF"}
    severities = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    findings: list[dict] = []
    for scan in scans:
        grades[scan.grade] = grades.get(scan.grade, 0) + 1
        sarif_path = scan.out_dir / "sarif.json"
        if not sarif_path.exists():
            continue
        try:
            document = json.loads(sarif_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for run in document.get("runs", []):
            rules = {rule.get("id"): rule for rule in run.get("tool", {}).get("driver", {}).get("rules", [])}
            for result in run.get("results", []):
                rule = rules.get(result.get("ruleId"), {})
                severity = (
                    result.get("properties", {}).get("severity")
                    or rule.get("properties", {}).get("severity")
                    or _severity_from_level(result.get("level")
                                            or rule.get("defaultConfiguration", {}).get("level")
                                            or "warning")
                )
                severity = str(severity).lower()
                if severity not in severities:
                    severity = _severity_from_level(result.get("level") or "warning")
                severities[severity] += 1
                location = ""
                line = None
                occurrences = result.get("locations") or []
                if occurrences:
                    physical = occurrences[0].get("physicalLocation", {})
                    location = physical.get("artifactLocation", {}).get("uri", "")
                    line = physical.get("region", {}).get("startLine")
                findings.append({
                    "scan": scan.id,
                    "target": scan.target,
                    "algorithm": rule.get("name") or result.get("ruleId", ""),
                    "severity": severity,
                    "surface": result.get("properties", {}).get("surface", ""),
                    "location": location,
                    "line": line,
                    "replacement": result.get("properties", {}).get("replacement", ""),
                })
    return {
        "scans": [
            {"id": scan.id, "target": scan.target, "grade": scan.grade,
             "score": scan.score, "pq_grade": scan.pq_grade, "pq_score": scan.pq_score,
             "findings": scan.findings, "created": scan.created}
            for scan in scans
        ],
        "grades": grades,
        "severities": severities,
        "findings": findings,
    }


def _severity_from_level(level: str) -> str:
    return {"error": "critical", "warning": "high", "note": "medium", "none": "info"}.get(level, level)


DASHBOARD_SCRIPT = """
const grid = document.getElementById('grid');
const search = document.getElementById('search');
const count = document.getElementById('count');
const cards = Array.from(grid.querySelectorAll('.card'));
let active = 'all';

function apply() {
  const query = search.value.trim().toLowerCase();
  let shown = 0;
  cards.forEach(card => {
    const okSeverity = active === 'all' || card.dataset.severity === active;
    const okQuery = !query || card.dataset.text.includes(query);
    const visible = okSeverity && okQuery;
    card.hidden = !visible;
    if (visible) shown += 1;
  });
  count.textContent = 'показано ' + shown + ' из ' + cards.length;
}

document.getElementById('chips').addEventListener('click', event => {
  const button = event.target.closest('.chip');
  if (!button) return;
  active = button.dataset.key;
  document.querySelectorAll('.chip').forEach(item => {
    item.classList.toggle('on', item.dataset.key === active);
  });
  apply();
});

search.addEventListener('input', apply);
"""


PALETTE = {"critical": "#c1121f", "high": "#d9480f", "medium": "#b8860b",
           "low": "#2b8a3e", "info": "#6b7280"}


def _severity_query(value: str) -> str:
    return value if value in PALETTE else "all"


def render_dashboard(panel: Panel, severity: str = "all", query: str = "") -> str:
    data = dashboard_data(panel)
    scans = data["scans"]
    total = len(scans)
    severity = _severity_query(severity)
    needle = query.strip().lower()
    worst = next((scan["grade"] for scan in scans if scan["grade"] in "DF"), None)
    worst = worst or (scans[0]["grade"] if scans else "—")
    bars = "".join(
        f"<div class='bar'><span>{grade}</span><i style='width:{count / max(total, 1) * 100:.0f}%'></i>"
        f"<b>{count}</b></div>"
        for grade, count in data["grades"].items() if count
    ) or "<p class='empty'>История пуста — запустите скан.</p>"

    chips = []
    for key, label, value in [("all", "все", len(data["findings"]))] + [
        (key, key, count) for key, count in data["severities"].items()
    ]:
        classes = "chip on" if key == severity else "chip"
        colour = PALETTE.get(key, "#5b6472")
        chips.append(
            f"<button class='{classes}' data-key='{key}' style='--c:{colour}'>"
            f"{html.escape(label)} · {value}</button>"
        )

    cards = []
    shown = 0
    for item in data["findings"]:
        haystack = f"{item['algorithm']} {item['location']} {item['target']}".lower()
        visible = (severity == "all" or item["severity"] == severity) and (
            not needle or needle in haystack)
        if visible:
            shown += 1
        where = html.escape(item["location"] or item["surface"])
        if item["line"]:
            where += f":{item['line']}"
        cards.append(
            f"<article class='card' data-severity='{html.escape(item['severity'])}' "
            f"data-text='{html.escape(haystack)}'{'' if visible else ' hidden'}>"
            f"<header><strong>{html.escape(item['algorithm'])}</strong>"
            f"<span class='sev' style='background:{PALETTE.get(item['severity'], '#6b7280')}'>"
            f"{html.escape(item['severity'])}</span></header>"
            f"<code>{where}</code>"
            f"<p>{html.escape(item['replacement'])}</p>"
            f"<a href='/artifacts/{html.escape(item['scan'])}/report.html'>отчёт</a></article>"
        )
    if not cards:
        cards.append("<p class='empty'>Находок нет.</p>")

    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Дашборд pqreadiness</title><style>{STYLE}
.wrap {{ max-width:1100px; }}
.back {{ font-size:14px; display:inline-block; margin-bottom:16px; }}
.stats {{ display:grid; gap:12px; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); margin:20px 0; }}
.stat {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:14px; }}
.stat b {{ display:block; font-size:28px; line-height:1.1; }}
.stat span {{ color:var(--muted); font-size:13px; }}
.bar {{ display:grid; grid-template-columns:18px 1fr 34px; gap:10px; align-items:center; font-size:13px; margin:6px 0; }}
.bar i {{ display:block; height:10px; border-radius:6px; background:var(--accent); min-width:2px; }}
.bar b {{ text-align:right; color:var(--muted); }}
#search {{ max-width:420px; }}
#chips {{ display:flex; gap:8px; flex-wrap:wrap; margin:14px 0 10px; }}
.chip {{ margin:0; padding:8px 12px; border:1px solid var(--line); background:var(--panel);
  color:var(--fg); border-radius:999px; font-size:13px; cursor:pointer; }}
.chip.on {{ border-color:var(--c); box-shadow:inset 0 0 0 1px var(--c); color:var(--c); }}
#grid {{ display:grid; gap:12px; grid-template-columns:repeat(auto-fill,minmax(260px,1fr)); }}
.card {{ border:1px solid var(--line); border-radius:12px; padding:14px; background:var(--panel); }}
.card header {{ display:flex; justify-content:space-between; gap:8px; align-items:center; }}
.card code {{ display:block; font:12px/1.4 ui-monospace,Menlo,monospace; color:var(--muted);
  margin:8px 0; overflow:hidden; text-overflow:ellipsis; }}
.card p {{ font-size:13px; margin:0 0 10px; }}
.sev {{ color:#fff; font-size:11px; padding:3px 8px; border-radius:999px; }}
</style></head><body><div class="wrap">
<a class="back" href="/">← к сканам</a>
<h1>Дашборд</h1>
<p class="sub">Собрано из истории панели и SARIF каждого скана.</p>
<div class="stats">
  <div class="stat"><b>{total}</b><span>сканов</span></div>
  <div class="stat"><b>{worst}</b><span>худший грейд</span></div>
  <div class="stat"><b>{len(data['findings'])}</b><span>находок</span></div>
  <div class="stat"><b>{data['severities']['critical']}</b><span>критичных</span></div>
</div>
<h2>Грейды</h2>{bars}
<h2>Находки</h2>
<input id="search" value="{html.escape(query)}" placeholder="Фильтр: алгоритм, файл, проект"
 aria-label="Фильтр находок">
<div id="chips">{''.join(chips)}</div>
<p id="count" class="sub">показано {shown} из {len(data['findings'])}</p>
<div id="grid">{''.join(cards)}</div>
<script>{DASHBOARD_SCRIPT}</script>
</div></body></html>
"""


def _parse_endpoints(raw: str) -> list[tuple[str, int]]:
    endpoints: list[tuple[str, int]] = []
    for chunk in raw.replace(",", " ").split():
        host, _, port = chunk.rpartition(":")
        if host and port.isdigit():
            endpoints.append((host, int(port)))
        else:
            endpoints.append((chunk, 443))
    return endpoints


def make_handler(panel: Panel):
    class Handler(BaseHTTPRequestHandler):
        server_version = "pqreadiness"

        def log_message(self, fmt: str, *args) -> None:
            return

        def _send(self, body: str, status: int = 200, content_type: str = "text/html; charset=utf-8") -> None:
            payload = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/":
                self._send(render_index(panel))
                return
            if parsed.path == "/dashboard":
                params = parse_qs(parsed.query)
                self._send(render_dashboard(
                    panel,
                    severity=(params.get("severity") or ["all"])[0],
                    query=(params.get("q") or [""])[0],
                ))
                return
            segments = [segment for segment in parsed.path.split("/") if segment]
            if segments and segments[0] == "report":
                record = panel.find("/".join(segments[1:]))
                if not record:
                    self._send(render_index(panel, "Скан не найден"), 404)
                    return
                self._send((record.out_dir / "report.html").read_text(encoding="utf-8"))
                return
            if segments and segments[0] == "artifacts":
                target = split_artifact(segments[1:])
                if target is None:
                    self._send("not found", 404, "text/plain; charset=utf-8")
                    return
                scan_id, name = target
                record = panel.find(scan_id)
                if not record:
                    self._send("not found", 404, "text/plain; charset=utf-8")
                    return
                content_type = "application/json" if name.endswith(".json") else "text/plain; charset=utf-8"
                self._send((record.out_dir / name).read_text(encoding="utf-8"), 200, content_type)
                return
            self._send("not found", 404, "text/plain; charset=utf-8")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            fields = parse_qs(self.rfile.read(length).decode("utf-8"))
            path = (fields.get("path") or [""])[0].strip()
            tls_raw = (fields.get("tls") or [""])[0]
            try:
                timeout = float((fields.get("timeout") or ["5"])[0] or 5)
            except ValueError:
                timeout = 5.0
            if not path:
                self._send(render_index(panel, "Укажите путь к проекту"), 400)
                return
            try:
                record = panel.submit(path, _parse_endpoints(tls_raw), timeout)
            except (AgentError, FileNotFoundError) as exc:
                self._send(render_index(panel, f"Скан не выполнен: {exc}"), 400)
                return
            self.send_response(303)
            self.send_header("Location", f"/report/{record.id}")
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


def serve(host: str = "127.0.0.1", port: int = 8000, workdir: str | Path = "pqreadiness-panel") -> None:
    panel = Panel(Path(workdir))
    server = ThreadingHTTPServer((host, port), make_handler(panel))
    print(f"pqreadiness panel: http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
