from __future__ import annotations

from pathlib import Path

from pqreadiness.detect.ctypes import parse_types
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


PROJECT_TYPES = """\
#include "api.h"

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
    struct ops o;
    install(&o, parse_point);
    install_other(&o, parse_safe);
    return o.parse("x");
}
"""

PROJECT_HEADER = """\
typedef int parse_fn(const char *data);

struct ops {
    parse_fn *parse;
};

void install(struct ops *o, parse_fn *f);
void install_other(struct ops *o, parse_fn *f);
int start(void);
"""

PROJECT_INSTALLER = """\
#include "api.h"

void install(struct ops *o, parse_fn *f) {
    o->parse = f;
}

void install_other(struct ops *o, parse_fn *f) {
    o->parse = f;
}
"""


def test_an_installer_forwards_the_argument_it_is_given(tmp_path: Path):
    (tmp_path / "api.h").write_text(PROJECT_HEADER, encoding="utf-8")
    (tmp_path / "api.c").write_text(PROJECT_TYPES, encoding="utf-8")
    (tmp_path / "install.c").write_text(PROJECT_INSTALLER, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c", "install.c"])

    line = _line_of(PROJECT_TYPES, "blst_p1_uncompress")
    assert analysis.classify("api.c", line)[:2] == ("reachable", "start")
    assert analysis.classify("install.c", 4)[0] == "reachable"


MACRO_FIELD = """\
#include "api.h"

static int parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
    return 0;
}

static void install(struct ops *o) {
    o->MBEDTLS_PRIVATE(parse) = &parse_point;
}

int start(void) {
    struct ops o;
    install(&o);
    return o->MBEDTLS_PRIVATE(parse)("x");
}
"""


def test_a_macro_wrapped_field_is_the_same_field(tmp_path: Path):
    (tmp_path / "api.h").write_text(
        "typedef int parse_fn(const char *data);\n"
        "struct ops { parse_fn *MBEDTLS_PRIVATE(parse); };\n"
        "void install(struct ops *o);\n"
        "int start(void);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(MACRO_FIELD, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    line = _line_of(MACRO_FIELD, "blst_p1_uncompress")
    assert analysis.classify("api.c", line)[:2] == ("reachable", "start")


CONFLICTING_HEADERS = """\
typedef int (*handler)(const char *data);
typedef int (*handler)(void);
struct ops { handler parse; };
void install(struct ops *o);
int start(void);
"""

CONFLICTING_SOURCE = """\
#include "api.h"

static void parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
}

static void install(struct ops *o) {
    o->parse = parse_point;
}

static int run(void) {
    struct ops o;
    install(&o);
    return o.parse("x");
}

int start(void) {
    return 0;
}
"""


def test_a_typedef_that_means_two_things_stays_undecided(tmp_path: Path):
    (tmp_path / "api.h").write_text(CONFLICTING_HEADERS, encoding="utf-8")
    (tmp_path / "api.c").write_text(CONFLICTING_SOURCE, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    call_line = _line_of(CONFLICTING_SOURCE, 'o.parse("x")')
    misuse_line = _line_of(CONFLICTING_SOURCE, "blst_p1_uncompress")
    assert analysis.classify("api.c", call_line)[0] == "unknown"
    assert analysis.classify("api.c", misuse_line)[0] == "unreachable"


POINTER_TYPEDEFS = """\
typedef int (*callback_t)(const char *data);
typedef int parse_fn(const char *data);
struct ops { parse_fn *parse; int count; };
"""


def test_a_pointer_typedef_does_not_name_its_return_type():
    types = parse_types(POINTER_TYPEDEFS)

    assert "int" not in types.fnptrs
    assert types.fnptrs["callback_t"] == 1
    assert types.fnptrs["parse_fn"] == 1
    assert ("ops", "count") not in types.fields
    assert types.fields[("ops", "parse")] == 1


POSITIONAL_TABLE = """\
#include "api.h"

typedef int (*ParseFn)(const char *data);

struct ops {
    ParseFn parse;
    void (*release)(void *ctx);
    int weight;
};

static int parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
    return 0;
}

static void release_point(void *ctx) {
    (void)ctx;
}

static const struct ops table[] = {
    { parse_point, release_point, 3 },
};

int start(int index) {
    return table[index].parse("x");
}
"""


def test_a_positional_table_entry_is_mapped_by_field_order(tmp_path: Path):
    (tmp_path / "api.h").write_text("int start(int index);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(POSITIONAL_TABLE, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    line = _line_of(POSITIONAL_TABLE, "blst_p1_uncompress")
    assert analysis.classify("api.c", line)[:2] == ("reachable", "start")


BRANCHED_STRUCT = """\
#include "api.h"

typedef int (*ParseFn)(const char *data);

struct ops {
    ParseFn parse;
#if defined(WIDE)
    int extra;
#endif
    void (*release)(void *ctx);
};

static int parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
    return 0;
}

static const struct ops table[] = {
    { parse_point, release_point },
};

int start(int index) {
    return table[index].parse("x");
}
"""


def test_a_conditional_field_order_is_never_guessed(tmp_path: Path):
    (tmp_path / "api.h").write_text("int start(int index);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(BRANCHED_STRUCT, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    line = _line_of(BRANCHED_STRUCT, "blst_p1_uncompress")
    # The table entry cannot be mapped onto a field we are not sure of, so no
    # implementation may be attributed to the call.
    assert "ops.parse" not in analysis.callback_targets
    assert analysis.classify("api.c", line)[:2] != ("reachable", "start")


def test_the_benchmark_separates_a_missing_site_from_a_wrong_target():
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    from bench_callbacks import score_truth

    sites = [
        ("a.c", 10, "f", "s.parse", ["parse_point"]),
        ("a.c", 20, "f", "s.free", ["release_point"]),
    ]
    truth = [
        {"file": "a.c", "line": 10, "key": "s.parse", "expected": ["parse_point"]},
        {"file": "a.c", "line": 20, "key": "s.free", "expected": ["free_point"]},
        {"file": "a.c", "line": 30, "key": "s.other", "expected": ["other"]},
    ]

    report = score_truth(sites, truth)

    assert report["resolved"] == 2
    assert report["contained"] == 1
    assert report["exact"] == 1
    assert report["precision"] == 0.5
    assert [item["line"] for item in report["wrong"]] == [20]
    assert [item["line"] for item in report["missing"]] == [30]


UNIMPLEMENTED_C = """\
#include "api.h"

static int decode(const char *data) {
    struct ops *ops = 0;
    return ops->parse(data);
}

int entry(const char *data) {
    return 0;
}
"""

INSTALLED_C = """\
#include "api.h"

static int decoder(const char *data) {
    return 0;
}

static int decode(const char *data) {
    struct ops *ops = 0;
    return ops->parse(data);
}

int entry(const char *data) {
    struct ops *ops = 0;
    ops->parse = decoder;
    return 0;
}
"""

OPS_H = """\
typedef int (*parse_t)(const char *data);
struct ops {
    parse_t parse;
};
int entry(const char *data);
"""


def test_a_known_callback_type_with_no_implementation_is_unknown(tmp_path: Path):
    (tmp_path / "api.h").write_text(OPS_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(UNIMPLEMENTED_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    # Nothing in the tree installs a parse_t, so the installer may live
    # outside it and "unreachable" would be a claim we cannot make.
    assert analysis.classify("api.c", 5)[0] == "unknown"


def test_a_known_callback_type_with_an_implementation_stays_decided(
        tmp_path: Path):
    (tmp_path / "api.h").write_text(OPS_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(INSTALLED_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    assert analysis.classify("api.c", 10)[0] == "unreachable"


DIGESTS_H = """\
typedef int (*digest_t)(const char *data);
struct codec {
    digest_t digest;
};
int start(const char *data);
"""

TWO_OBJECTS_C = """\
#include "api.h"

static int fast_digest(const char *data) {
    return 0;
}

static int safe_digest(const char *data) {
    return 0;
}

int start(const char *data) {
    struct codec fast;
    struct codec safe;
    struct codec *codec = &fast;
    codec->digest = fast_digest;
    codec->digest(data);
    codec = &safe;
    codec->digest = safe_digest;
    codec->digest(data);
    return 0;
}
"""


def test_a_call_through_an_object_names_its_own_callback(tmp_path: Path):
    (tmp_path / "api.h").write_text(DIGESTS_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(TWO_OBJECTS_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    assert analysis.site_targets[("api.c", 16)] == {"fast_digest"}
    assert analysis.site_targets[("api.c", 19)] == {"safe_digest"}


UNWIRED_C = """\
#include "api.h"

static int fast_digest(const char *data) {
    return 0;
}

static int safe_digest(const char *data) {
    return 0;
}

int other(const char *data) {
    struct codec probe;
    struct codec *p = &probe;
    p->digest = safe_digest;
    p->digest(data);
    return 0;
}

int start(const char *data) {
    struct codec fast;
    struct codec *codec = &fast;
    struct codec *opaque = 0;
    codec->digest = fast_digest;
    codec->digest(data);
    opaque->digest(data);
    return 0;
}
"""


def test_an_object_wired_elsewhere_keeps_every_implementation(tmp_path: Path):
    (tmp_path / "api.h").write_text(DIGESTS_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(UNWIRED_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    # `codec` names one object; `opaque` may have been wired up outside the
    # tree, so narrowing it to the functions seen here would be a guess.
    assert analysis.site_targets[("api.c", 24)] == {"fast_digest"}
    assert analysis.site_targets[("api.c", 25)] == {"fast_digest", "safe_digest"}


WRAPPER_C = """\
#include "api.h"

static int fast_digest(const char *data) {
    return 0;
}

static int safe_digest(const char *data) {
    return 0;
}

void use(struct codec *codec, const char *data) {
    codec->digest(data);
}

int probe(const char *data) {
    struct codec other;
    struct codec *p = &other;
    p->digest = safe_digest;
    p->digest(data);
    return 0;
}

int start(const char *data) {
    struct codec first;
    struct codec *a = &first;
    a->digest = fast_digest;
    use(a, data);
    struct codec second;
    struct codec *b = &second;
    b->digest = fast_digest;
    use(b, data);
    return 0;
}
"""

WRAPPER_H = """\
typedef int (*digest_t)(const char *data);
struct codec {
    digest_t digest;
};
void use(struct codec *codec, const char *data);
int start(const char *data);
"""


def test_a_parameter_runs_what_its_callers_install(tmp_path: Path):
    (tmp_path / "api.h").write_text(WRAPPER_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(WRAPPER_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    # Both callers install fast_digest into the object they pass; the type
    # also has safe_digest from `probe`, which never reaches this parameter.
    assert analysis.callback_targets["codec.digest"] == {
        "fast_digest", "safe_digest"}
    assert analysis.site_targets[("api.c", 12)] == {"fast_digest"}


WIRING_C = """\
#include "api.h"

static int fast_digest(const char *data) {
    return 0;
}

static int safe_digest(const char *data) {
    return 0;
}

void wire(struct codec *codec) {
    codec->digest = fast_digest;
}

int probe(const char *data) {
    struct codec other;
    struct codec *p = &other;
    p->digest = safe_digest;
    p->digest(data);
    return 0;
}

int start(const char *data) {
    struct codec obj;
    struct codec *p = &obj;
    wire(p);
    p->digest(data);
    return 0;
}
"""

WIRING_H = """\
typedef int (*digest_t)(const char *data);
struct codec {
    digest_t digest;
};
void wire(struct codec *codec);
int start(const char *data);
"""


def test_a_wiring_helper_installs_into_the_callers_object(tmp_path: Path):
    (tmp_path / "api.h").write_text(WIRING_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(WIRING_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    # `wire` installs fast_digest through its parameter, so the object `start`
    # passes runs fast_digest — not the type's other implementation.
    assert analysis.callback_targets["codec.digest"] == {
        "fast_digest", "safe_digest"}
    assert analysis.site_targets[("api.c", 27)] == {"fast_digest"}


CONDITIONAL_TABLE_C = """\
#include "api.h"
static int parse_one(const char *data) { return 0; }
static int parse_two(const char *data) { return 0; }
static int init_two(const char *name) { return 0; }
static const struct ops table[] = {
#ifdef ONE
    { "one", 1, NULL, parse_one },
#endif
#ifdef TWO
    { "two", 2, init_two, parse_two },
#endif
};
int start(const char *data) {
    int i = 0;
    return table[i].parse(data);
}
"""

CONDITIONAL_TABLE_H = """\
typedef int (*parse_t)(const char *data);
typedef int (*init_t)(const char *name);
struct ops {
    const char *name;
    int id;
    init_t init;
    parse_t parse;
};
int start(const char *data);
"""


def test_a_conditional_table_entry_maps_by_slot(tmp_path: Path):
    (tmp_path / "api.h").write_text(CONDITIONAL_TABLE_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(CONDITIONAL_TABLE_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    # Every branch may be compiled, so both entries are real; slots are told
    # apart by field order and a NULL slot installs nothing.
    assert analysis.callback_targets["ops.parse"] == {"parse_one", "parse_two"}
    assert analysis.callback_targets["ops.init"] == {"init_two"}
    assert analysis.site_targets[("api.c", 15)] == {"parse_one", "parse_two"}


FNPTR_ARRAY_C = """\
#include "api.h"
static int rsa_import(const char *name, void *out) { return 0; }
static int ec_import(const char *name, void *out) { return 0; }
static int unused_import(const char *name, void *out) { return 0; }
static const import_fn imports[2] = {
    [0] = (import_fn)rsa_import,
    [1] = (import_fn)ec_import,
};
int start(const char *name, void *out) {
    int k = 0;
    return imports[k](name, out);
}
"""

FNPTR_ARRAY_H = """\
typedef int (*import_fn)(const char *name, void *out);
int start(const char *name, void *out);
"""


def test_a_fnptr_array_names_only_its_entries(tmp_path: Path):
    (tmp_path / "api.h").write_text(FNPTR_ARRAY_H, encoding="utf-8")
    (tmp_path / "api.c").write_text(FNPTR_ARRAY_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    # Index designators and the cast are skipped; a same-signature function
    # that is not in the array is not an implementation of the slot.
    assert analysis.callback_targets["import_fn"] == {"rsa_import", "ec_import"}


def test_report_names_the_callback_that_runs():
    class Asset:
        reachability = "reachable"
        reach_entry = "start"
        tainted = False
        reach_targets = ["fast_digest"]

    text = reachability_ru(Asset())

    assert "Выполняется `fast_digest`" in text


def test_report_lists_every_callback_target_it_knows():
    class Asset:
        reachability = "reachable"
        reach_entry = "start"
        tainted = False
        reach_targets = ["a", "b", "c", "d", "e", "f", "g"]

    text = reachability_ru(Asset())

    assert "Возможные цели: `a`, `b`, `c`, `d`, `e`, `f` и ещё 1." in text


def test_unknown_carries_the_reason_it_is_unknown():
    import tempfile

    directory = Path(tempfile.mkdtemp())
    (directory / "api.h").write_text(OPS_H, encoding="utf-8")
    (directory / "api.c").write_text(UNIMPLEMENTED_C, encoding="utf-8")

    analysis = analyze(directory, ["api.h", "api.c"])

    assert analysis.classify("api.c", 5)[0] == "unknown"
    assert analysis.unknown_reason("api.c", 5) == "callback"


UNTYPED_FIELD_C = """\
#include "api.h"

static int helper(struct opaque *p) {
    return p->parse(0);
}

int start(const char *data) {
    return 0;
}
"""


def test_an_untyped_field_is_a_different_reason(tmp_path: Path):
    (tmp_path / "api.h").write_text("int start(const char *data);\n",
                                    encoding="utf-8")
    (tmp_path / "api.c").write_text(UNTYPED_FIELD_C, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    assert analysis.classify("api.c", 4)[0] == "unknown"
    assert analysis.unknown_reason("api.c", 4) == "field"


def test_report_explains_a_callback_without_an_implementation():
    class Asset:
        reachability = "unknown"
        reach_entry = ""
        tainted = False
        reach_targets = []
        reach_unknown_reason = "callback"

    text = reachability_ru(Asset())

    assert "реализация которого вне проекта" in text


def test_callback_calls_reads_the_callee_after_any_separator():
    from pqreadiness.detect.ctypes import callback_calls

    body = (
        "x = a->read(p);\n"
        "if (b->write(q)) { c[0](r); }\n"
        "d->parse(s), e->free();\n"
        "plain_call(t);\n"
    )

    assert [expr for _, expr in callback_calls(body)] == [
        "a->read", "b->write", "c[0]", "d->parse", "e->free",
    ]


def test_declarations_skip_a_body_without_any_known_type():
    from pqreadiness.detect.ctypes import declarations

    types = parse_types("typedef uint64_t word_t;\n")
    hints = types.declaration_names()

    assert {"word_t", "struct"} <= hints
    assert declarations(types, "x = a->read(p); y = size * 2;\n") == {}
    assert declarations(types, "word_t w;\n") == {"w": "uint64_t"}
    assert declarations(types, "struct blst_raw raw;\n") == {"raw": "blst_raw"}


def test_a_merged_types_knows_the_names_of_both_sides():
    from pqreadiness.detect.ctypes import declarations, merge

    base = parse_types("")
    base.declaration_names()
    header = parse_types("typedef void (*foo_handler)(int);\n")

    merged = merge(base, header)

    assert declarations(merged, "foo_handler h;\n") == {"h": "foo_handler"}


def test_parse_file_reuses_the_types_it_is_given(tmp_path: Path):
    root = project(tmp_path)
    text = API_C
    own = parse_types(text)

    given = parse_file("api.c", text, None, own=own)
    recomputed = parse_file("api.c", text)

    assert [f.name for f in given] == [f.name for f in recomputed]
    assert [f.body for f in given] == [f.body for f in recomputed]


def test_an_anonymous_struct_typedef_local_registers_the_callback(tmp_path: Path):
    source = """\
#include "api.h"

typedef struct {
    int (*parse)(const char *data);
} ops;

static int parse_point(const char *data) {
    blst_p1_affine p;
    blst_p1_uncompress((blst_p1_affine_serialized *)p, data);
    return 0;
}

static void install(ops *o) {
    o->parse = parse_point;
}

int start(void) {
    ops o;
    install(&o);
    return o.parse(0);
}
"""
    (tmp_path / "api.h").write_text("int start(void);\n", encoding="utf-8")
    (tmp_path / "api.c").write_text(source, encoding="utf-8")

    analysis = analyze(tmp_path, ["api.h", "api.c"])

    line = _line_of(source, "blst_p1_uncompress")
    assert analysis.classify("api.c", line)[:2] == ("reachable", "start")
