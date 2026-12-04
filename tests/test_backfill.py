import json
from pathlib import Path

from pqreadiness import registry
from pqreadiness.backfill import assets_from_sarif, backfill_pq, recompute_pq
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.sarif import build_sarif
from pqreadiness.score import score
from pqreadiness.store import ScanRow, Store
from pqreadiness.web import Panel


def sample_result() -> ScanResult:
    return ScanResult(assets=[
        CryptoAsset(registry.ALGORITHMS["md5"], "source", "app.py", 3),
        CryptoAsset(registry.rsa_info(2048), "tls", "example.com:443"),
        CryptoAsset(registry.parameterized("aes", "256", "AES-256"), "source", "app.py", 9),
        CryptoAsset(registry.lookup("tlsv1.0"), "config", "nginx.conf", 12),
    ])


def write_scan(out_dir: Path, result: ScanResult | None = None) -> ScanResult:
    result = result or sample_result()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sarif.json").write_text(
        json.dumps(build_sarif(result, target="demo")), encoding="utf-8")
    return result


def legacy_row(scan_id: str, out_dir: Path) -> ScanRow:
    return ScanRow(id=scan_id, target="/tmp/demo", grade="F", score=0.0, findings=4,
                   created="2026-12-01 10:00 UTC", out_dir=out_dir,
                   files=["sarif.json"], pq_grade="", pq_score=0.0)


def test_recompute_matches_live_score(tmp_path):
    result = write_scan(tmp_path / "scan")
    expected = score(result)
    assert recompute_pq(tmp_path / "scan") == (expected.pq_grade, expected.pq_score)


def test_sarif_keeps_surface_and_severity(tmp_path):
    write_scan(tmp_path / "scan")
    assets = assets_from_sarif(tmp_path / "scan" / "sarif.json")
    surfaces = sorted(asset.surface for asset in assets)
    assert surfaces == ["config", "source", "source", "tls"]
    by_key = {asset.algorithm.key: asset.algorithm for asset in assets}
    assert by_key["rsa"].severity == "high"
    assert by_key["rsa"].quantum_vulnerable is True
    assert by_key["md5"].deprecated is True
    assert by_key["tlsv1.0"].family == "protocol"


def test_backfill_fills_empty_pq_grade(tmp_path):
    result = write_scan(tmp_path / "work" / "old")
    store = Store(tmp_path / "work" / "history.sqlite3")
    store.add(legacy_row("old", tmp_path / "work" / "old"))
    assert backfill_pq(store) == 1
    loaded = Store(tmp_path / "work" / "history.sqlite3").get("old")
    expected = score(result)
    assert loaded is not None
    assert (loaded.pq_grade, loaded.pq_score) == (expected.pq_grade, expected.pq_score)


def test_backfill_leaves_rows_without_artifacts_alone(tmp_path):
    store = Store(tmp_path / "history.sqlite3")
    store.add(legacy_row("gone", tmp_path / "missing"))
    assert backfill_pq(store) == 0
    assert store.get("gone").pq_grade == ""


def test_backfill_ignores_corrupt_sarif(tmp_path):
    out_dir = tmp_path / "scan"
    out_dir.mkdir()
    (out_dir / "sarif.json").write_text("{not json", encoding="utf-8")
    store = Store(tmp_path / "history.sqlite3")
    store.add(legacy_row("broken", out_dir))
    assert backfill_pq(store) == 0
    assert store.get("broken").pq_score == 0.0


def test_backfill_skips_sarif_without_results(tmp_path):
    out_dir = tmp_path / "scan"
    out_dir.mkdir()
    (out_dir / "sarif.json").write_text(json.dumps({"runs": [{"results": []}]}), encoding="utf-8")
    store = Store(tmp_path / "history.sqlite3")
    store.add(legacy_row("empty", out_dir))
    assert backfill_pq(store) == 0
    assert store.get("empty").pq_grade == ""


def test_panel_backfills_when_it_opens(tmp_path):
    work = tmp_path / "work"
    result = write_scan(work / "scan")
    Store(work / "history.sqlite3").add(legacy_row("scan", work / "scan"))
    panel = Panel(work)
    record = panel.find("scan")
    assert record is not None
    assert (record.pq_grade, record.pq_score) == (score(result).pq_grade, score(result).pq_score)
