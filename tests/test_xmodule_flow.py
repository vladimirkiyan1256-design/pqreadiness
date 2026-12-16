"""Cross-module data flow (§7.3): channels, return values and path sensitivity."""
from __future__ import annotations

from pqreadiness.cli import run_scan


def _paths(tmp_path, source: str) -> list[dict]:
    (tmp_path / "crypto.py").write_text(source, encoding="utf-8")
    result = run_scan([str(tmp_path)], [], 0.5, integration=False)
    return [path for asset in result.assets for path in asset.data_flow_paths]


def test_parameter_to_sink_is_a_confirmed_path(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    return hashlib.sha256(key).digest()\n")
    assert paths
    assert any(path["status"] == "confirmed" for path in paths)
    assert paths[0]["source"]["channel"] == "param"
    assert paths[0]["sink"]["line"] == 4


def test_local_hop_keeps_the_path_confirmed(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    material = key\n"
        "    return hashlib.sha256(material).digest()\n")
    channels = [step["channel"] for path in paths for step in path["steps"]]
    assert "local" in channels
    assert any(path["status"] == "confirmed" for path in paths)


def test_return_value_propagation_is_tracked_and_hypothetical(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def kdf(secret):\n"
        "    return hashlib.sha256(secret).digest()\n"
        "\n"
        "def enc(secret):\n"
        "    key = kdf(secret)\n"
        "    return hashlib.sha256(key).digest()\n")
    returns = [path for path in paths
               if any(step["channel"] == "return" for step in path["steps"])]
    assert returns
    assert all(path["status"] != "confirmed" for path in returns)


def test_unrelated_overwrite_before_the_sink_downgrades_the_path(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    material = key\n"
        "    material = b'static-static-st'\n"
        "    return hashlib.sha256(material).digest()\n")
    assert paths
    assert all(path["status"] == "hypothetical" for path in paths)


def test_the_assignment_carrying_the_material_is_not_an_overwrite(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    material = key\n"
        "    return hashlib.sha256(material).digest()\n")
    assert any(path["status"] == "confirmed" for path in paths)


def test_cross_module_parameter_flow_reaches_the_sink(tmp_path):
    (tmp_path / "keys.py").write_text(
        "def derive(key):\n"
        "    return key\n", encoding="utf-8")
    (tmp_path / "cipher.py").write_text(
        "import hashlib\n"
        "from keys import derive\n"
        "\n"
        "def enc(key):\n"
        "    material = derive(key)\n"
        "    return hashlib.sha256(material).digest()\n", encoding="utf-8")
    result = run_scan([str(tmp_path)], [], 0.5, integration=False)
    paths = [path for asset in result.assets for path in asset.data_flow_paths]
    assert paths
    files = {step["file"] for path in paths for step in path["steps"]}
    assert "cipher.py" in files


def test_sink_line_using_only_an_attribute_does_not_match(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(state):\n"
        "    return hashlib.sha256(state.other).digest()\n")
    assert paths == []


def test_plain_variable_passed_to_a_sink_is_a_confirmed_path(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    return hashlib.sha256(key).digest()\n")
    assert [(path["source"]["name"], path["sink"]["name"], path["status"])
            for path in paths] == [("key", "key", "confirmed")]


def test_attribute_of_a_tracked_variable_does_not_reach_the_sink(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    return hashlib.sha256(key.other).digest()\n")
    assert paths == []


def test_assignment_to_a_field_and_reading_that_field_is_a_field_path(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    self.material = key\n"
        "    return hashlib.sha256(self.material).digest()\n")
    assert paths
    field_steps = [step for path in paths for step in path["steps"]
                   if step["channel"] == "field"]
    assert field_steps
    assert all(step["name"] == "self.material" for step in field_steps)
    assert not any(step["channel"] == "local"
                   for path in paths for step in path["steps"])
    assert all(path["status"] == "hypothetical" for path in paths)


def test_field_assignment_alone_does_not_flow_to_a_bare_local(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    self.material = key\n"
        "    return hashlib.sha256(material).digest()\n")
    assert paths == []


def test_reading_another_field_does_not_match_the_tracked_field(tmp_path):
    paths = _paths(tmp_path,
        "import hashlib\n"
        "\n"
        "def enc(key):\n"
        "    self.material = key\n"
        "    return hashlib.sha256(self.other).digest()\n")
    assert paths == []
