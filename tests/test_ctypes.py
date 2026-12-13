from __future__ import annotations

from pqreadiness.detect import ctypes

SOURCE = """\
typedef uint64_t word_t;
typedef word_t counter_t;
typedef int (*handler)(int, void *);
typedef void (*note)(void);
struct ops {
    int (*parse)(const char *);
    int (*free_)(void);
    int count;
};
typedef struct {
    int (*read)(int);
} reader;
typedef struct raw raw_t;
"""


def test_arity_reads_the_parameter_list():
    assert ctypes.arity("void") == 0
    assert ctypes.arity("int, const char *") == 2
    assert ctypes.arity("...") is None
    assert ctypes.arity("") is None


def test_parse_types_collects_aliases_fnptrs_and_structs():
    types = ctypes.parse_types(SOURCE)

    assert types.aliases["word_t"] == "uint64_t"
    assert types.aliases["counter_t"] == "word_t"
    assert types.fnptrs == {"handler": 2, "note": 0}
    assert types.structs == {"ops", "raw", "reader"}


def test_canonical_follows_a_chain_and_stops_on_a_cycle():
    types = ctypes.parse_types(SOURCE)
    cycle = ctypes.parse_types("typedef a b;\ntypedef b a;\n")

    assert types.canonical("counter_t") == "uint64_t"
    assert types.canonical("raw_t") == "raw"
    assert types.canonical("nope") == "nope"
    assert cycle.canonical("a") == "a"
    assert cycle.canonical("b") == "b"


def test_is_fnptr_sees_through_an_alias():
    types = ctypes.parse_types("typedef int (*handler)(int, void *);\n"
                               "typedef handler callback;\n")

    assert types.is_fnptr("handler")
    assert types.fnptr_arity("callback") == 2
    assert not types.is_fnptr("word_t")


def test_field_type_names_a_function_pointer_field_only():
    types = ctypes.parse_types(SOURCE)

    assert types.field_type("ops", "parse") == "ops.parse"
    assert types.field_type("ops", "free_") == "ops.free_"
    assert types.field_type("ops", "count") is None
    assert types.field_type("raw_t", "parse") is None


def test_layouts_keep_declaration_order():
    types = ctypes.parse_types(SOURCE)

    assert [name for name, _ in types.layouts["ops"]] == ["parse", "free_", "count"]
    assert types.layouts["ops"][0] == ("parse", 1)
    assert types.layouts["ops"][1] == ("free_", 0)


def test_a_conflicting_typedef_stays_unresolved():
    types = ctypes.parse_types("typedef uint32_t size_t;\ntypedef uint64_t size_t;\n")

    assert types.aliases == {}


def test_merge_keeps_only_what_every_source_agrees_on():
    merged = ctypes.merge(
        ctypes.parse_types("typedef int a_t;\nstruct A { int (*f)(int); };\n"),
        ctypes.parse_types("typedef long a_t;\ntypedef char b_t;\n"
                           "struct B { int (*g)(void); };\n"),
    )

    assert merged.aliases == {"b_t": "char"}
    assert merged.structs == {"A", "B"}
    assert merged.fields == {("A", "f"): 1, ("B", "g"): 0}
    assert set(merged.layouts) == {"A", "B"}


def test_declarations_canonicalise_aliases_and_structs():
    types = ctypes.parse_types(SOURCE)

    assert ctypes.declarations(types, "counter_t c;\n") == {"c": "uint64_t"}
    assert ctypes.declarations(types, "handler h;\n") == {"h": "handler"}
    assert ctypes.declarations(types, "reader r;\n") == {"r": "reader"}
    assert ctypes.declarations(types, "struct raw x;\n") == {"x": "raw"}


def test_declarations_skip_a_body_without_a_type_name():
    types = ctypes.parse_types(SOURCE)

    assert ctypes.declarations(types, "x = y->parse(1); z = n * 2;\n") == {}
    assert ctypes.declarations(types, "let parse = 1;\n") == {}


def test_declaration_names_include_structs_and_the_keyword():
    types = ctypes.parse_types(SOURCE)

    assert {"counter_t", "handler", "reader", "struct"} <= types.declaration_names()


def test_the_probe_is_cached_for_one_table():
    types = ctypes.parse_types(SOURCE)

    assert types.declaration_names() is types.declaration_names()


def test_a_merged_table_probes_the_names_of_both_sides():
    merged = ctypes.merge(ctypes.parse_types("typedef int a_t;\n"),
                          ctypes.parse_types("typedef char b_t;\n"))

    assert {"a_t", "b_t", "struct"} <= merged.declaration_names()


def test_struct_bodies_are_brace_balanced():
    bodies = list(ctypes.struct_bodies("struct A { struct B { int x; } inner; };"))

    assert [tag for tag, _, _ in bodies] == ["A", "B"]
    assert bodies[0][1].strip() == "struct B { int x; } inner;"


def test_normalise_reads_a_field_and_the_cast_around_it():
    types = ctypes.parse_types(SOURCE)

    assert ctypes.normalise("((struct ops *)ctx)->parse", types) == ("ctx.parse", "ops")
    assert ctypes.normalise("table[0].free_", types) == ("table[0].free_", None)
    assert ctypes.normalise("o.parse", types) == ("o.parse", None)


def test_rhs_target_names_a_stored_function_and_nothing_else():
    types = ctypes.parse_types(SOURCE)

    assert ctypes.rhs_target("&parse_point", types) == "parse_point"
    assert ctypes.rhs_target("parse_point", types) == "parse_point"
    assert ctypes.rhs_target("1 + 2", types) is None
    assert ctypes.rhs_target("((void *)0)", types) is None
