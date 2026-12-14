"""Сверка закоммиченных отчётов со свежим прогоном сканера.

Сгенерированные отчёты нельзя держать в репозитории, не проверяя, что они
соответствуют текущему генератору: правила детекции меняются, а отчёт остаётся
со старыми находками. Скрипт пересобирает отчёт во временный каталог теми же
флагами, какими он собирается в репозиторий, и сравнивает устойчивую проекцию
снимка (всё, кроме поля created).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = ROOT / "pqreadiness-out"
PROFILE = "enterprise"
VOLATILE = ("created",)


def projection(snapshot: dict) -> dict:
    """Снимок без полей, которые меняются от прогона к прогону."""
    return {key: value for key, value in snapshot.items() if key not in VOLATILE}


def normalize_findings(findings: dict) -> dict:
    """Находки без номеров строк: правка выше по файлу сдвигает их, а суть не меняет."""
    return {fid: {k: v for k, v in finding.items() if k not in ("line", "column")}
            for fid, finding in (findings or {}).items()}


def differences(committed: dict, fresh: dict) -> list[str]:
    """Человекочитаемые расхождения двух проекций снимка."""
    out: list[str] = []
    for key in sorted(set(committed) | set(fresh)):
        if key == "findings":
            continue
        if committed.get(key) != fresh.get(key):
            out.append(f"{key}: в репозитории {committed.get(key)!r}, "
                       f"свежий прогон {fresh.get(key)!r}")
    old = normalize_findings(committed.get("findings"))
    new = normalize_findings(fresh.get("findings"))
    for fid in sorted(set(old) - set(new)):
        out.append(f"находка исчезла: {fid} ({old[fid].get('location')})")
    for fid in sorted(set(new) - set(old)):
        out.append(f"новая находка: {fid} ({new[fid].get('location')})")
    for fid in sorted(set(old) & set(new)):
        if old[fid] != new[fid]:
            out.append(f"находка изменилась: {fid}: {old[fid]} -> {new[fid]}")
    return out


def generate(out: Path) -> None:
    command = [sys.executable, "-m", "pqreadiness", "scan", ".",
               "--out", str(out), "--profile", PROFILE, "--json"]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout[-2000:])
        sys.stderr.write(result.stderr[-2000:])
        raise SystemExit(f"сканер завершился с кодом {result.returncode}")


def _display(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="пересобрать pqreadiness-out/ вместо проверки")
    args = parser.parse_args(argv)

    if args.write:
        generate(REPORT_DIR)
        print(f"отчёты пересобраны: {REPORT_DIR.relative_to(ROOT)}")
        return 0

    committed_path = REPORT_DIR / "snapshot.json"
    if not committed_path.exists():
        raise SystemExit(f"нет {_display(committed_path)}: отчёты не собраны")
    with tempfile.TemporaryDirectory() as tmp:
        fresh_dir = Path(tmp) / "report"
        generate(fresh_dir)
        committed = projection(json.loads(committed_path.read_text(encoding="utf-8")))
        fresh = projection(json.loads((fresh_dir / "snapshot.json").read_text(encoding="utf-8")))

    found = differences(committed, fresh)
    if found:
        print(f"отчёты в {REPORT_DIR.relative_to(ROOT)} не соответствуют генератору "
              f"({len(found)} расхождений):")
        for line in found[:20]:
            print(f"  - {line}")
        if len(found) > 20:
            print(f"  ... ещё {len(found) - 20}")
        print("пересоберите: python scripts/check_reports.py --write")
        return 1
    print(f"отчёты соответствуют генератору: {len(fresh.get('findings') or {})} находок")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
