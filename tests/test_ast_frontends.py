from pathlib import Path

from pqreadiness.detect import ast_frontends, python_ast, source


def labels(code: str) -> set[str]:
    return {info.label for info, _, _ in python_ast.scan_python("sample.py", code)}


def test_every_intake_extension_has_one_frontend():
    mapped: dict[str, str] = {}
    for frontend in ast_frontends.FRONTENDS:
        for ext in frontend.extensions:
            assert ext not in mapped, f"{ext} listed by {mapped[ext]} and {frontend.id}"
            mapped[ext] = frontend.id
    assert set(source.CODE_EXTENSIONS) <= set(mapped)


def test_frontend_capabilities_are_known_and_limits_are_stated():
    for frontend in ast_frontends.FRONTENDS:
        assert frontend.supported
        assert set(frontend.supported) <= set(ast_frontends.CAPABILITIES)
        assert frontend.limits


def test_generated_document_matches_code():
    path = Path("docs/ast-frontends.md")
    assert path.exists()
    assert path.read_text(encoding="utf-8") == ast_frontends.render_markdown()


def test_assignment_alias_resolves_library_call():
    code = "import hashlib\ndigest = hashlib.md5\ndigest(b'x')\n"
    assert "MD5" in labels(code)


def test_alias_chain_resolves():
    code = (
        "from hashlib import sha1 as weak\n"
        "first = weak\n"
        "second = first\n"
        "second(b'x')\n"
    )
    assert "SHA-1" in labels(code)


def test_reassigned_alias_is_not_guessed():
    code = "import hashlib\ndigest = hashlib.md5\ndigest = something_else\ndigest(b'x')\n"
    assert "MD5" not in labels(code)


def test_parameter_shadows_imported_name():
    code = "from hashlib import md5\ndef run(md5, data):\n    return md5(data)\n"
    assert "MD5" not in labels(code)


def test_import_inside_function_overrides_parameter_name():
    code = (
        "def run(x):\n"
        "    import hashlib as x\n"
        "    return x.md5(b'')\n"
    )
    assert "MD5" in labels(code)
