from __future__ import annotations

import json
from pathlib import Path

from pqreadiness.detect.source import scan_path

GOLDEN = Path(__file__).parent / "corpus" / "golden"


def _rows(result):
    return sorted((asset.location, asset.algorithm.label, asset.algorithm.severity, asset.id)
                  for asset in result.assets)


def test_golden_corpus_findings_are_exactly_as_expected():
    expected = json.loads((GOLDEN / "expected.json").read_text(encoding="utf-8"))
    wanted = sorted((row["file"], row["algorithm"], row["severity"], row["id"])
                    for row in expected["findings"])
    assert _rows(scan_path(str(GOLDEN / "src"))) == wanted


def test_golden_corpus_ids_do_not_move_between_runs():
    first = _rows(scan_path(str(GOLDEN / "src")))
    second = _rows(scan_path(str(GOLDEN / "src")))
    assert first == second
    assert len({row[3] for row in first}) == len(first)


def test_golden_corpus_survives_a_comment_inserted_above(tmp_path):
    source = (GOLDEN / "src" / "legacy.c").read_text(encoding="utf-8")
    shifted = tmp_path / "shifted"
    shifted.mkdir()
    (shifted / "legacy.c").write_text("/* moved down */\n" * 3 + source, encoding="utf-8")
    before = [row for row in _rows(scan_path(str(GOLDEN / "src"))) if row[0] == "legacy.c"]
    after = _rows(scan_path(str(shifted)))
    assert [row[3] for row in before] == [row[3] for row in after]
