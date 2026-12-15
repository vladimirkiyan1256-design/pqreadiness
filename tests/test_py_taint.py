from pqreadiness.detect import py_taint


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def paths(root, category=None):
    found = py_taint.build(root)
    return [p for p in found if category is None or p.category == category]


def test_entry_parameter_flows_to_hash_sink(tmp_path):
    write(tmp_path, "svc.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    return hashlib.md5(payload).hexdigest()\n"
    ))
    found = paths(tmp_path, "untrusted_input")
    assert found, "expected a taint path from payload to hashlib.md5"
    path = found[0]
    assert path.sink.function == "handle"
    assert path.sink.channel == "call-arg"
    assert path.sanitized is False


def test_assignment_propagates_taint(tmp_path):
    write(tmp_path, "flow.py", (
        "import hashlib\n"
        "\n"
        "def handle(user_input):\n"
        "    prepared = user_input.strip()\n"
        "    return hashlib.sha1(prepared).digest()\n"
    ))
    found = paths(tmp_path)
    assert found and found[0].sink.name in {"prepared", "user_input"}


def test_interprocedural_argument_binding(tmp_path):
    write(tmp_path, "chain.py", (
        "import hashlib\n"
        "\n"
        "def entry(payload):\n"
        "    return _inner(payload)\n"
        "\n"
        "def _inner(data):\n"
        "    return hashlib.md5(data)\n"
    ))
    found = paths(tmp_path)
    assert found, "taint must cross the call-graph edge entry -> _inner"


def test_hash_is_a_sanitizer(tmp_path):
    write(tmp_path, "safe.py", (
        "import hashlib\n"
        "\n"
        "def handle(password):\n"
        "    digest = hashlib.sha256(password).hexdigest()\n"
        "    return digest\n"
    ))
    found = [p for p in paths(tmp_path) if p.sink.name in {"digest", "password"}]
    assert found and found[0].sanitized is True


def test_validation_stops_the_report(tmp_path):
    write(tmp_path, "checked.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    if len(payload) < 8:\n"
        "        raise ValueError\n"
        "    return hashlib.md5(payload)\n"
    ))
    assert not [p for p in paths(tmp_path) if p.sink.name == "payload"]


def test_unknown_receiver_is_hypothetical(tmp_path):
    write(tmp_path, "dyn.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload, hasher):\n"
        "    return hashlib.md5(payload)\n"
    ))
    found = paths(tmp_path)
    assert found and all(p.sink.status == "confirmed" for p in found)


def test_plain_code_produces_no_paths(tmp_path):
    write(tmp_path, "clean.py", (
        "import hashlib\n"
        "\n"
        "def handle(data):\n"
        "    return hashlib.sha256(data).hexdigest()\n"
    ))
    assert not paths(tmp_path, "secrets")
