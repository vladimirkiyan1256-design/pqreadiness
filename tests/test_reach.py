from __future__ import annotations

from pathlib import Path

from pqreadiness.detect.reach import analyze, parse_file, resolve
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

    assert {analysis.names[node] for node in analysis.entries} == {"verify_proof"}


def test_same_named_static_helpers_do_not_merge(tmp_path: Path):
    (tmp_path / "api.h").write_text("int entry(void);\n", encoding="utf-8")
    (tmp_path / "a.c").write_text(
        "static int helper(void) { return 0; }\n"
        "int entry(void) { return helper(); }\n", encoding="utf-8")
    (tmp_path / "b.c").write_text(
        "static int helper(void) {\n"
        "    blst_p1_affine p;\n"
        "    blst_p1_uncompress(&p, 0);\n"
        "    return 0;\n"
        "}\n", encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "a.c", "b.c"])

    assert analysis.classify("b.c", 3)[0] == "unreachable"
    assert analysis.classify("a.c", 1)[0] == "reachable"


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


CXX_C = """\
#include "api.h"

class Codec {
public:
    static int decode(const unsigned char *data) {
        blst_p1_affine p;
        blst_p1_uncompress(&p, data);
        return 0;
    }
};

static int parse_point(const unsigned char *data) {
    blst_p1_affine p;
    blst_p1_uncompress(&p, data);
    return 0;
}

static void install(void) {
    handler = parse_point;
}

int start(void) {
    install();
    return Codec::decode(0);
}
"""


def _line_of(text: str, needle: str, occurrence: int = 0) -> int:
    hits = [number for number, line in enumerate(text.splitlines(), start=1)
            if needle in line]
    return hits[occurrence]


def test_cxx_method_and_callback_are_reachable(tmp_path: Path):
    (tmp_path / "api.h").write_text("int start(void);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(CXX_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    method_line = _line_of(CXX_C, "blst_p1_uncompress", 0)
    callback_line = _line_of(CXX_C, "blst_p1_uncompress", 1)
    assert analysis.function_at("api.c", method_line).name == "Codec::decode"
    assert analysis.classify("api.c", method_line)[:2] == ("reachable", "start")
    assert analysis.classify("api.c", callback_line)[:2] == ("reachable", "start")


def test_two_classes_with_the_same_method_stay_apart(tmp_path: Path):
    source = """\
#include "api.h"

class A {
public:
    static int init(const unsigned char *d) {
        blst_p1_affine p;
        blst_p1_uncompress(&p, d);
        return 0;
    }
};

class B {
public:
    static int init(const unsigned char *d) {
        blst_p1_affine p;
        blst_p1_uncompress(&p, d);
        return 0;
    }
};

int start(void) {
    return A::init(0);
}
"""
    (tmp_path / "api.h").write_text("int start(void);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(source, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    a_line = _line_of(source, "blst_p1_uncompress", 0)
    b_line = _line_of(source, "blst_p1_uncompress", 1)
    assert analysis.classify("api.c", a_line)[:2] == ("reachable", "start")
    assert analysis.classify("api.c", b_line)[0] == "unreachable"


def test_a_field_assignment_registers_the_callback(tmp_path: Path):
    source = """\
#include "api.h"

struct ops {
    int (*parse)(const char *data);
};

static int parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
    return 0;
}

static void install(struct ops *o) {
    o->parse = parse_point;
}

int start(void) {
    struct ops o;
    install(&o);
    return o.parse(0);
}
"""
    (tmp_path / "api.h").write_text("int start(void);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(source, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    line = _line_of(source, "blst_p1_uncompress")
    assert analysis.classify("api.c", line)[:2] == ("reachable", "start")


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


def test_a_definition_is_an_entry_only_through_its_own_header(tmp_path: Path):
    (tmp_path / "api.h").write_text("int start(void);\nint helper(void);\n",
                                   encoding="utf-8")
    (tmp_path / "other.h").write_text("int entry(void);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(
        '#include "api.h"\n\n'
        "int start(void) {\n"
        "    blst_p1_affine p;\n"
        "    blst_p1_uncompress(&p, 0);\n"
        "    return 0;\n"
        "}\n", encoding="utf-8")
    (tmp_path / "helper.c").write_text(
        '#include "other.h"\n\n'
        "int helper(void) {\n"
        "    blst_p1_affine p;\n"
        "    blst_p1_uncompress(&p, 0);\n"
        "    return 0;\n"
        "}\n\n"
        "int entry(void) {\n"
        "    return 0;\n"
        "}\n", encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "other.h", "api.c", "helper.c"])

    api_text = (tmp_path / "api.c").read_text(encoding="utf-8")
    helper_text = (tmp_path / "helper.c").read_text(encoding="utf-8")
    start_line = _line_of(api_text, "blst_p1_uncompress")
    helper_line = _line_of(helper_text, "blst_p1_uncompress")
    assert analysis.classify("api.c", start_line)[:2] == ("reachable", "start")
    assert analysis.classify("helper.c", helper_line)[0] == "unreachable"


def test_resolve_prefers_the_signature_the_call_fits(tmp_path: Path):
    definitions: dict[str, list] = {}
    for name, source in (("a.c", "int parse(int value) { return value; }\n"),
                         ("b.c", "int parse(int left, int right) { return left + right; }\n")):
        for function in parse_file(name, source):
            definitions.setdefault(function.name, []).append(function)

    assert [function.path for function in resolve(definitions, "c.c", "parse", 1)] == ["a.c"]
    assert {function.path for function in resolve(definitions, "c.c", "parse", 2)} == {"b.c"}
    assert {function.path for function in resolve(definitions, "c.c", "parse")} == {"a.c", "b.c"}


CALLBACK_TYPE_CHAIN = """\
#include "api.h"

typedef int (*ParseFn)(const char *data);
typedef ParseFn Handler;

struct ops {
    Handler parse;
};

typedef struct ops ops_t;

static int parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
    return 0;
}

static void install(ops_t *o) {
    o->parse = &parse_point;
}

int start(void *ctx) {
    return ((ops_t *)ctx)->parse("x");
}
"""


def test_a_cast_reaches_the_field_implementation(tmp_path: Path):
    (tmp_path / "api.h").write_text("int start(void *ctx);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(CALLBACK_TYPE_CHAIN, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    line = _line_of(CALLBACK_TYPE_CHAIN, "blst_p1_uncompress")
    assert analysis.classify("api.c", line)[:2] == ("reachable", "start")


PRECISE_CALLBACK = """\
#include "api.h"

typedef int (*ParseFn)(const char *data);

struct ops {
    ParseFn parse;
};

static int parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
    return 0;
}

static int parse_safe(const char *data) {
    (void)data;
    return 0;
}

static void install(struct ops *o) {
    o->parse = parse_point;
}

int start(void) {
    struct ops o;
    o.parse = parse_safe;
    return o.parse(0);
}
"""


def test_a_local_assignment_pins_the_callback(tmp_path: Path):
    (tmp_path / "api.h").write_text("int start(void);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(PRECISE_CALLBACK, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    line = _line_of(PRECISE_CALLBACK, "blst_p1_uncompress")
    assert analysis.classify("api.c", line)[0] == "unreachable"


def test_an_array_element_callback_reaches_its_function(tmp_path: Path):
    source = """\
#include "api.h"

typedef int (*ParseFn)(const char *data);

static int parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
    return 0;
}

static int parse_safe(const char *data) {
    (void)data;
    return 0;
}

int start(void) {
    ParseFn table[2];
    table[0] = parse_point;
    table[1] = parse_safe;
    return table[0](0);
}
"""
    (tmp_path / "api.h").write_text("int start(void);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(source, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    line = _line_of(source, "blst_p1_uncompress")
    assert analysis.classify("api.c", line)[:2] == ("reachable", "start")
