from __future__ import annotations

import json

from pqreadiness.manifests import parse, scan_path
from pqreadiness.versions import affected, mentions, parse_version


def test_requirements_keep_only_pinned_and_lower_bounds():
    deps = parse("requirements.txt", "openssl==1.1.1\nrequests>=2.31.0\nflask\n-r other.txt\n",
                 "requirements.txt")

    assert [(d.name, d.version) for d in deps] == [("openssl", "1.1.1"), ("requests", "2.31.0")]
    assert deps[0].purl == "pkg:pip/openssl@1.1.1"


def test_go_mod_skips_module_line():
    deps = parse("go.mod", "module demo\n\nrequire (\n\tgolang.org/x/crypto v0.17.0\n)\n", "go.mod")

    assert [(d.name, d.version, d.ecosystem) for d in deps] == [
        ("golang.org/x/crypto", "0.17.0", "golang")]


def test_package_json_reads_ranges():
    deps = parse("package.json", json.dumps({"dependencies": {"node-forge": "^1.3.1"}}),
                 "package.json")

    assert [(d.name, d.version) for d in deps] == [("node-forge", "1.3.1")]


def test_scan_path_collapses_duplicates_and_reads_pyproject(tmp_path):
    (tmp_path / "requirements.txt").write_text("openssl==1.1.1\nopenssl==1.1.1\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["cryptography>=41.0.0"]\n', encoding="utf-8")

    deps = scan_path(tmp_path)

    assert sorted((d.name, d.version) for d in deps) == [
        ("cryptography", "41.0.0"), ("openssl", "1.1.1")]


def test_scan_path_ignores_vendored_and_missing_dirs(tmp_path):
    nested = tmp_path / "node_modules" / "x"
    nested.mkdir(parents=True)
    (nested / "requirements.txt").write_text("openssl==1.0.2\n", encoding="utf-8")

    assert scan_path(tmp_path) == []
    assert scan_path(tmp_path / "missing") == []


def test_version_suffixes_sort_after_the_release():
    assert parse_version("1.1.1k") > parse_version("1.1.1")
    assert parse_version("0.9.6d") > parse_version("0.9.6")


def test_two_letter_openssl_suffixes_keep_their_order():
    assert parse_version("0.9.8za") > parse_version("0.9.8z")
    assert parse_version("0.9.8zb") > parse_version("0.9.8za")
    assert parse_version("0.9.8zh") > parse_version("0.9.8zg")
    assert affected("issues in 0.9.8za and earlier", "0.9.8zb") is False
    assert affected("issues in 0.9.8za and earlier", "0.9.8a") is True


def test_affected_reads_the_common_phrasings():
    assert affected("OpenSSL before 1.1.1k has a flaw", "1.1.1j") is True
    assert affected("OpenSSL before 1.1.1k has a flaw", "1.1.1m") is False
    assert affected("Buffer overflows in OpenSSL 0.9.6d and earlier", "0.9.6c") is True
    assert affected("versions through 0.01 for Perl", "0.02") is False
    assert affected("OpenSSL allows remote attackers", "1.1.1") is None


def test_line_prefixed_before_stays_inside_its_release_line():
    text = "OpenSSL 0.9.7 before 0.9.7l, 0.9.8 before 0.9.8d, and earlier versions"

    assert affected(text, "0.9.7k") is True
    assert affected(text, "0.9.7m") is False
    assert affected(text, "1.0.0") is False


def test_mentions_needs_whole_version_token():
    assert mentions("fixed in 1.0.2a", "1.0.2a") is True
    assert mentions("fixed in 1.0.2ab", "1.0.2a") is False


def test_two_sided_range_excludes_versions_below_it():
    text = "From 45.0.0 to before 46.0.7 an overflow was possible"

    assert affected(text, "3.3.2") is False
    assert affected(text, "45.0.0") is True
    assert affected(text, "46.0.7") is False


def test_lower_bound_is_not_reported_as_installed_version():
    deps = parse("pyproject.toml", '[project]\ndependencies = ["cryptography>=42"]\n',
                 "pyproject.toml")
    pinned = parse("requirements.txt", "cryptography==41.0.2\n", "requirements.txt")

    assert deps[0].exact is False
    assert deps[0].label == "cryptography ≥ 42"
    assert pinned[0].exact is True
    assert pinned[0].label == "cryptography 41.0.2"


def test_cargo_lock_pins_versions():
    text = (
        'version = 3\n\n[[package]]\nname = "ring"\nversion = "0.17.8"\n\n'
        '[[package]]\nname = "rustls"\nversion = "0.23.5"\n'
    )
    deps = parse("Cargo.lock", text, "Cargo.lock")

    assert [(d.name, d.version, d.ecosystem, d.exact) for d in deps] == [
        ("ring", "0.17.8", "cargo", True), ("rustls", "0.23.5", "cargo", True)]


def test_cargo_toml_reads_dependency_sections_only():
    text = (
        '[package]\nname = "demo"\nversion = "1.0.0"\n\n'
        '[dependencies]\nring = "0.17"\nserde = { version = "1.0", features = ["derive"] }\n'
        'local = { path = "../local" }\n\n'
        '[dev-dependencies]\nzeroize = "1.7"\n'
    )
    deps = parse("Cargo.toml", text, "Cargo.toml")

    assert [(d.name, d.version) for d in deps] == [("ring", "0.17"), ("serde", "1.0"),
                                                   ("zeroize", "1.7")]


def test_scan_prefers_the_lock_over_the_manifest(tmp_path):
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nring = "0.17"\n')
    (tmp_path / "Cargo.lock").write_text('[[package]]\nname = "ring"\nversion = "0.17.8"\n')
    deps = scan_path(tmp_path)

    assert [(d.name, d.version, d.exact) for d in deps] == [("ring", "0.17.8", True)]


def test_setup_py_reads_install_requires_not_extras():
    text = (
        "from setuptools import setup\n\n"
        "setup(\n"
        "    name='pyopenssl',\n"
        "    install_requires=[\n"
        "        'cryptography>=49.0.0,<52',\n"
        '        "typing-extensions>=4.9; python_version < \'3.13\'",\n'
        "    ],\n"
        "    extras_require={\n"
        '        "test": ["pytest-rerunfailures", "pretend"],\n'
        "    },\n"
        ")\n"
    )
    deps = parse("setup.py", text, "setup.py")

    assert [(d.name, d.version, d.line) for d in deps] == [
        ("cryptography", "49.0.0", 6), ("typing-extensions", "4.9", 7)]


def test_setup_cfg_reads_install_requires_block():
    text = (
        "[metadata]\nname = demo\n\n"
        "[options]\ninstall_requires =\n"
        "    cryptography>=49.0.0\n"
        "    typing-extensions>=4.9\n"
        "\n[options.extras_require]\ndocs =\n    sphinx\n"
    )
    deps = parse("setup.cfg", text, "setup.cfg")

    assert [(d.name, d.version, d.line) for d in deps] == [
        ("cryptography", "49.0.0", 6), ("typing-extensions", "4.9", 7)]


def test_manifest_files_names_what_a_zero_read(tmp_path):
    from pqreadiness.manifests import manifest_files

    (tmp_path / "go.mod").write_text("module example.com/demo\n\ngo 1.21\n")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "go.mod").write_text("module example.com/other\n")

    assert [str(p.relative_to(tmp_path)) for p in manifest_files(tmp_path)] == ["go.mod"]
    assert scan_path(tmp_path) == []


def test_pyproject_keeps_pins_and_floors_apart(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["cryptography==44.0.0", "requests>=2.31"]\n',
        encoding="utf-8")

    deps = {dep.name: dep for dep in scan_path(tmp_path)}

    assert deps["cryptography"].exact is True
    assert deps["cryptography"].label == "cryptography 44.0.0"
    assert deps["requests"].exact is False
    assert deps["requests"].label == "requests ≥ 2.31"


def test_cargo_toml_marks_dev_and_build_scopes():
    text = ('[package]\nname = "kzg"\n\n[dependencies]\nserde = "1.0"\n\n'
            '[dev-dependencies]\ncriterion = "0.5"\n\n[build-dependencies]\ncc = "1.0"\n')

    scopes = {dep.name: dep.scope for dep in parse("Cargo.toml", text, "Cargo.toml")}

    assert scopes == {"serde": "runtime", "criterion": "dev", "cc": "build"}


def test_npm_dev_dependencies_are_marked_not_dropped():
    text = json.dumps({"dependencies": {"node-forge": "^1.3.1"},
                       "devDependencies": {"glob": "^13.0.6"}})

    scopes = {dep.name: dep.scope for dep in parse("package.json", text, "package.json")}

    assert scopes == {"node-forge": "runtime", "glob": "dev"}


def test_pyproject_dev_groups_are_marked():
    text = ('[project]\ndependencies = ["cryptography>=41.0.0"]\n\n'
            '[tool.poetry.group.dev.dependencies]\npytest = "^7.0"\n\n'
            '[[tool.poetry.group.test.dependencies]]\n'
            )

    deps = {dep.name: dep.scope for dep in parse("pyproject.toml", text, "pyproject.toml")}

    assert deps["cryptography"] == "runtime"
    assert deps["pytest"] == "dev"


def test_pep621_optional_dependencies_groups_are_scoped():
    text = ('[build-system]\nrequires = ["setuptools>=68"]\n\n'
            '[project]\ndependencies = ["click>=8"]\n\n'
            '[project.optional-dependencies]\n'
            'dev = ["pytest>=8", "cryptography>=42"]\n'
            'prod = ["gunicorn>=21"]\n')

    deps = {dep.name: dep.scope for dep in parse("pyproject.toml", text, "pyproject.toml")}

    assert deps == {"setuptools": "build", "click": "runtime",
                    "pytest": "dev", "cryptography": "dev", "gunicorn": "runtime"}


def test_pep621_multiline_group_keeps_its_scope():
    text = ('[project]\ndependencies = ["click>=8"]\n\n'
            '[project.optional-dependencies]\n'
            'dev = [\n    "pytest>=8",\n    "cryptography>=42",\n]\n'
            '[project]\nname = "x"\n')

    deps = {dep.name: dep.scope for dep in parse("pyproject.toml", text, "pyproject.toml")}

    assert deps["pytest"] == "dev"
    assert deps["cryptography"] == "dev"
    assert deps["click"] == "runtime"


def test_requirements_dev_file_is_dev():
    deps = parse("requirements-dev.txt", "pytest==7.4.0\n", "requirements-dev.txt")
    assert deps[0].scope == "dev"


def test_cargo_lock_scope_comes_from_the_manifest(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[dependencies]\nserde = "1.0.150"\n\n[dev-dependencies]\ncriterion = "0.5"\n',
        encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text(
        '[[package]]\nname = "serde"\nversion = "1.0.150"\n\n'
        '[[package]]\nname = "criterion"\nversion = "0.5.1"\n\n'
        '[[package]]\nname = "libc"\nversion = "0.2.150"\n', encoding="utf-8")

    scopes = {dep.name: dep.scope for dep in scan_path(tmp_path)}

    assert scopes["serde"] == "runtime"
    assert scopes["criterion"] == "dev"
    assert scopes["libc"] == "lock"


def test_prerelease_suffixes_sort_before_the_release():
    assert parse_version("3.0.0-rc1")[3] < 0
    assert parse_version("3.0.0-alpha1")[3] < parse_version("3.0.0-beta1")[3]
    assert parse_version("3.0.0.dev0")[3] < parse_version("3.0.0rc1")[3]
    assert affected("OpenSSL before 3.0.0 has a flaw", "3.0.0-rc1") is True
    assert affected("OpenSSL before 3.0.0 has a flaw", "3.0.0") is False
