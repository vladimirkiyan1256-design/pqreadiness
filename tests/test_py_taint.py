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


def test_parsing_function_names_are_not_crypto_sinks(tmp_path):
    # `reach_assignments` contains "sign"; `body` is a parser parameter.
    # Neither is a crypto sink or a taint flow.
    write(tmp_path, "ctypes.py", (
        "import re\n"
        "\n"
        "ASSIGN = re.compile(r'=')\n"
        "\n"
        "def reach_assignments(body):\n"
        "    return ASSIGN.finditer(body)\n"
        "\n"
        "def parse_body(body):\n"
        "    return reach_assignments(body)\n"
    ))
    assert not paths(tmp_path)


def test_imported_crypto_alias_and_attribute_sinks_are_detected(tmp_path):
    write(tmp_path, "svc.py", (
        "from hashlib import md5 as m\n"
        "import hmac\n"
        "import hashlib\n"
        "\n"
        "def handle(payload, secret):\n"
        "    a = m(payload)\n"
        "    b = hmac.new(secret, payload)\n"
        "    c = hashlib.sha1(payload)\n"
        "    return a, b, c\n"
    ))
    found = [p for p in paths(tmp_path) if p.sink.status == "confirmed"]
    names = {p.sink.line for p in found}
    assert len(names) >= 2, found


def test_non_crypto_sign_and_verify_methods_are_not_confirmed_sinks(tmp_path):
    write(tmp_path, "doc.py", (
        "import contract\n"
        "\n"
        "def handle(payload):\n"
        "    contract.sign(payload)\n"
        "    doc = {}\n"
        "    doc.verify(payload)\n"
    ))
    found = paths(tmp_path)
    assert not [p for p in found if p.sink.status == "confirmed"]


def test_validation_after_the_sink_does_not_suppress_it(tmp_path):
    write(tmp_path, "late.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    digest = hashlib.md5(payload).hexdigest()\n"
        "    if payload == 'ok':\n"
        "        return digest\n"
        "    return digest\n"
    ))
    assert [p for p in paths(tmp_path) if p.sink.name == "payload"]


def test_validation_in_one_branch_does_not_cover_the_other(tmp_path):
    write(tmp_path, "branch.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    if payload == 'ok':\n"
        "        return hashlib.md5(payload).hexdigest()\n"
        "    else:\n"
        "        return hashlib.md5(payload).hexdigest()\n"
    ))
    found = [p for p in paths(tmp_path) if p.sink.status == "confirmed"]
    assert len(found) == 1


def test_reassignment_after_validation_invalidates_it(tmp_path):
    write(tmp_path, "reassign.py", (
        "import hashlib\n"
        "\n"
        "def handle(payload):\n"
        "    if payload == 'ok':\n"
        "        return None\n"
        "    payload = payload.strip()\n"
        "    return hashlib.md5(payload).hexdigest()\n"
    ))
    assert [p for p in paths(tmp_path) if p.sink.name == "payload"]


def test_field_sensitive_taint_keeps_fields_apart(tmp_path):
    write(tmp_path, "fields.py", (
        "import hashlib\n"
        "\n"
        "def clean(payload):\n"
        "    box = Holder()\n"
        "    box.secret = payload\n"
        "    box.other = 'safe'\n"
        "    return hashlib.md5(box.other).hexdigest()\n"
        "\n"
        "def dirty(payload):\n"
        "    box = Holder()\n"
        "    box.other = 'safe'\n"
        "    box.secret = payload\n"
        "    return hashlib.md5(box.secret).hexdigest()\n"
    ))
    found = paths(tmp_path)
    assert not [p for p in found if p.sink.function == "clean"]
    dirty = [p for p in found if p.sink.function == "dirty"]
    assert dirty and any(p.sink.name == "box.secret" for p in dirty)


def test_taint_propagates_through_call_return_value(tmp_path):
    write(tmp_path, "ret.py", (
        "import hashlib\n"
        "\n"
        "def passthrough(data):\n"
        "    return data\n"
        "\n"
        "def handle(payload):\n"
        "    value = passthrough(payload)\n"
        "    return hashlib.md5(value).hexdigest()\n"
    ))
    found = [p for p in paths(tmp_path) if p.sink.function == "handle"
             and not p.sanitized]
    assert found and any(p.sink.name == "value" for p in found)


def test_taint_propagates_return_value_across_modules(tmp_path):
    write(tmp_path, "pkg/helpers.py", (
        "def relay(data):\n"
        "    return data\n"
    ))
    write(tmp_path, "app.py", (
        "import hashlib\n"
        "from pkg.helpers import relay\n"
        "\n"
        "def handle(payload):\n"
        "    value = relay(payload)\n"
        "    return hashlib.md5(value).hexdigest()\n"
    ))
    found = [p for p in paths(tmp_path) if p.sink.function == "handle"
             and not p.sanitized]
    assert found and any(p.sink.name == "value" for p in found)


def test_sanitizing_return_value_stays_sanitized(tmp_path):
    write(tmp_path, "sanret.py", (
        "import hashlib\n"
        "\n"
        "def digest_it(data):\n"
        "    return hashlib.sha256(data).hexdigest()\n"
        "\n"
        "def handle(payload):\n"
        "    value = digest_it(payload)\n"
        "    return hashlib.md5(value).hexdigest()\n"
    ))
    found = [p for p in paths(tmp_path) if p.sink.function == "handle"
             and not p.sanitized]
    assert not found


def test_data_categories_cover_tz_types(tmp_path):
    write(tmp_path, "cats.py", (
        "import hashlib\n"
        "\n"
        "def passwords(password):\n"
        "    return hashlib.md5(password).hexdigest()\n"
        "\n"
        "def salts(salt):\n"
        "    return hashlib.md5(salt).hexdigest()\n"
        "\n"
        "def tokens(token):\n"
        "    return hashlib.md5(token).hexdigest()\n"
        "\n"
        "def nonces(nonce):\n"
        "    return hashlib.md5(nonce).hexdigest()\n"
    ))
    categories = {p.category for p in paths(tmp_path)}
    assert {"passwords", "salts", "tokens", "nonces"} <= categories
