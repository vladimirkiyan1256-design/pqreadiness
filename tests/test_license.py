from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_licence_file_is_proprietary():
    text = _read("LICENSE")
    assert "All rights reserved" in text
    assert "PROPRIETARY" in text.upper()


def test_licence_forbids_use_of_code_and_datasets():
    text = _read("LICENSE").lower()
    for forbidden in ("copy", "modify", "distribute", "sublicense", "sell"):
        assert forbidden in text
    for part in ("data/", "oss-reports/", "pqreadiness-out/", "tests/"):
        assert part in text


def test_no_open_licence_is_left_in_the_metadata():
    metadata = _read("pyproject.toml")
    readme = _read("README.md")
    assert "Apache-2.0" not in metadata
    assert "Apache-2.0" not in readme.split("## Лицензия", 1)[-1]
    assert 'license = { file = "LICENSE" }' in metadata
    assert "Proprietary" in readme.split("## Лицензия", 1)[-1]
