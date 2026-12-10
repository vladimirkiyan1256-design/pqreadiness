from __future__ import annotations

from pathlib import Path

from pqreadiness.detect.reach import analyze, parse_file
from pqreadiness.detect.source import scan_path
from pqreadiness.models import ScanResult
from pqreadiness.report import reachability_ru

API_H = """\
#include <stdint.h>
int verify_proof(const uint8_t *input, size_t len);
"""

API_C = """\
#include "api.h"

static int parse_point(const uint8_t *data) {
    blst_p1_affine point;
    blst_p1_uncompress(&point, data);
    return 0;
}

static void unused_helper(void) {
    blst_scalar s;
    blst_scalar_from_bendian(&s, (const unsigned char *)"x");
}

int verify_proof(const uint8_t *input, size_t len) {
    return parse_point(input);
}
"""


def project(tmp_path: Path) -> Path:
    (tmp_path / "api.h").write_text(API_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(API_C, encoding="utf-8")
    return tmp_path


def test_parser_finds_functions_and_calls():
    functions = {function.name: function for function in parse_file("api.c", API_C)}

    assert set(functions) == {"parse_point", "unused_helper", "verify_proof"}
    assert ("parse_point", "input") in functions["verify_proof"].calls


def test_entry_points_are_header_prototypes(tmp_path: Path):
    analysis = analyze(project(tmp_path), ["api.h", "api.c"])

    assert analysis.entries == {"verify_proof"}


def test_reachable_and_tainted_from_the_entry(tmp_path: Path):
    analysis = analyze(project(tmp_path), ["api.h", "api.c"])

    verdict, entry, tainted = analysis.classify("api.c", 5)

    assert verdict == "reachable"
    assert entry == "verify_proof"
    assert tainted is True


def test_function_without_a_path_is_unreachable(tmp_path: Path):
    analysis = analyze(project(tmp_path), ["api.h", "api.c"])

    verdict, entry, tainted = analysis.classify("api.c", 11)

    assert verdict == "unreachable"
    assert entry == ""
    assert tainted is False


def test_line_outside_any_function_is_unknown(tmp_path: Path):
    analysis = analyze(project(tmp_path), ["api.h", "api.c"])

    assert analysis.classify("api.c", 1) == ("unknown", "", False)


def test_report_says_where_the_call_is_reachable_from():
    class Asset:
        reachability = "reachable"
        reach_entry = "verify_proof"
        tainted = True

    text = reachability_ru(Asset())

    assert "verify_proof" in text and "параметров" in text


def test_report_names_an_unreachable_call():
    class Asset:
        reachability = "unreachable"
        reach_entry = ""
        tainted = False

    assert "не найдено" in reachability_ru(Asset())


def test_scan_path_annotates_misuse_findings(tmp_path: Path):
    result = ScanResult()

    scan_path(project(tmp_path), result)

    assets = {asset.algorithm.key: asset for asset in result.assets}
    point = assets["bls-unchecked-point"]
    scalar = assets["bls-unchecked-scalar"]
    assert (point.reachability, point.reach_entry, point.tainted) == (
        "reachable", "verify_proof", True)
    assert (scalar.reachability, scalar.tainted) == ("unreachable", False)
