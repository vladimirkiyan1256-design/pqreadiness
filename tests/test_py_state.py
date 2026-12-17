from pathlib import Path

from pqreadiness.detect import py_state


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def rules(root):
    return [f.rule for f in py_state.build(root)]


def test_nonce_counter_restart_is_flagged(tmp_path):
    write(tmp_path, "ctr.py", (
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "\n"
        "def encrypt_all(chunks, key):\n"
        "    counter = 0\n"
        "    out = []\n"
        "    for chunk in chunks:\n"
        "        counter += 1\n"
        "        enc = Cipher(algorithms.AES(key), modes.CTR(counter.to_bytes(16, 'big')))\n"
        "        out.append(enc)\n"
        "    return out\n"
    ))
    assert "nonce-counter-restart" in rules(tmp_path)


def test_counter_passed_as_parameter_is_not_flagged(tmp_path):
    write(tmp_path, "ok.py", (
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "\n"
        "def encrypt_one(counter, key):\n"
        "    nonce = counter.to_bytes(16, 'big')\n"
        "    return Cipher(algorithms.AES(key), modes.CTR(nonce))\n"
    ))
    assert "nonce-counter-restart" not in rules(tmp_path)


def test_deterministic_rng_reseed_is_flagged(tmp_path):
    write(tmp_path, "rng.py", (
        "import random\n"
        "\n"
        "def make_key():\n"
        "    random.seed(42)\n"
        "    return random.randbytes(32)\n"
    ))
    found = [f for f in py_state.build(tmp_path) if f.rule == "rng-reseeded-deterministic"]
    assert found and found[0].line == 4


def test_secrets_module_is_not_flagged(tmp_path):
    write(tmp_path, "safe_rng.py", (
        "import secrets\n"
        "\n"
        "def make_key():\n"
        "    return secrets.token_bytes(32)\n"
    ))
    assert rules(tmp_path) == []


def test_cipher_context_reinitialized_is_flagged(tmp_path):
    write(tmp_path, "reinit.py", (
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "\n"
        "def run(key, data):\n"
        "    ctx = Cipher(algorithms.AES(key), modes.CBC(b'0' * 16))\n"
        "    ctx = Cipher(algorithms.AES(key), modes.CBC(b'1' * 16))\n"
        "    return ctx\n"
    ))
    found = [f for f in py_state.build(tmp_path)
             if f.rule == "cipher-context-reinitialized"]
    assert found and found[0].line == 5


def test_verification_result_overwritten_is_flagged(tmp_path):
    write(tmp_path, "ver.py", (
        "def handler(sig, msg, pub):\n"
        "    ok = pub.verify(sig, msg)\n"
        "    ok = True\n"
        "    return ok\n"
    ))
    found = [f for f in py_state.build(tmp_path)
             if f.rule == "verification-state-overwritten"]
    assert found and found[0].line == 3


def test_verification_result_checked_is_not_flagged(tmp_path):
    write(tmp_path, "ver_ok.py", (
        "def handler(sig, msg, pub):\n"
        "    ok = pub.verify(sig, msg)\n"
        "    if not ok:\n"
        "        raise ValueError\n"
        "    ok = False\n"
        "    return ok\n"
    ))
    assert "verification-state-overwritten" not in rules(tmp_path)


def test_static_secret_key_literal_used_in_cipher_is_flagged(tmp_path):
    write(tmp_path, "static_key.py", (
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "\n"
        "def encrypt(data):\n"
        "    api_key = b'0123456789abcdef'\n"
        "    return Cipher(algorithms.AES(api_key), modes.ECB())\n"
    ))
    found = [f for f in py_state.build(tmp_path)
             if f.rule == "key-lifecycle-static-secret"]
    assert found and found[0].line == 4


def test_generated_key_overwritten_is_flagged(tmp_path):
    write(tmp_path, "overwrite_key.py", (
        "import secrets\n"
        "\n"
        "def make():\n"
        "    key = secrets.token_bytes(32)\n"
        "    key = b'fixed-key-value'\n"
        "    return key\n"
    ))
    found = [f for f in py_state.build(tmp_path)
             if f.rule == "key-lifecycle-overwritten"]
    assert found and found[0].line == 5


def test_tls_verification_disabled_is_flagged(tmp_path):
    write(tmp_path, "tls.py", (
        "import ssl\n"
        "import requests\n"
        "\n"
        "def fetch(url):\n"
        "    ctx = ssl.create_default_context()\n"
        "    ctx.check_hostname = False\n"
        "    ctx.verify_mode = ssl.CERT_NONE\n"
        "    return requests.get(url, verify=False)\n"
    ))
    found = [f for f in py_state.build(tmp_path)
             if f.rule == "tls-verification-disabled"]
    assert {f.line for f in found} == {6, 7, 8}


def test_weak_tls_protocol_is_flagged(tmp_path):
    write(tmp_path, "weak_tls.py", (
        "import ssl\n"
        "\n"
        "def context():\n"
        "    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
        "    ctx.minimum_version = ssl.TLSVersion.TLSv1\n"
        "    return ctx\n"
    ))
    found = [f for f in py_state.build(tmp_path)
             if f.rule == "tls-weak-protocol-configured"]
    assert {f.line for f in found} == {4, 5}


def test_insecure_session_cookie_flag_is_flagged(tmp_path):
    write(tmp_path, "session.py", (
        "app.config['SESSION_COOKIE_SECURE'] = False\n"
        "app.config['SESSION_COOKIE_HTTPONLY'] = False\n"
        "app.config.update(SESSION_COOKIE_SAMESITE='None')\n"
    ))
    found = [f for f in py_state.build(tmp_path)
             if f.rule == "session-state-cookie-insecure"]
    assert {f.line for f in found} == {1, 2, 3}


def test_secure_session_cookie_config_is_not_flagged(tmp_path):
    write(tmp_path, "session_ok.py", (
        "app.config['SESSION_COOKIE_SECURE'] = True\n"
        "app.config['SESSION_COOKIE_HTTPONLY'] = True\n"
    ))
    assert "session-state-cookie-insecure" not in rules(tmp_path)


def test_build_applies_exclude_to_walk_and_given_files(tmp_path):
    body = (
        "import ssl\n"
        "\n\n"
        "def context():\n"
        "    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
    )
    write(tmp_path, "generated/weak.py", body)
    write(tmp_path, "src/weak.py", body)
    write(tmp_path, "tests/test_weak.py", body)
    walked = py_state.build(tmp_path, exclude=["generated"], exclude_tests=True)
    assert {Path(f.file).relative_to(tmp_path).as_posix() for f in walked} == {
        "src/weak.py"}
    given = py_state.build(tmp_path, [tmp_path / "generated/weak.py"],
                           exclude=["generated"])
    assert given == []


def test_weak_tls_finding_is_configuration_risk_with_remediation(tmp_path):
    from pqreadiness import finding
    from pqreadiness.context import usage_context

    write(tmp_path, "weak_tls.py", (
        "import ssl\n"
        "\n"
        "def context():\n"
        "    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
    ))
    item = [f for f in py_state.build(tmp_path)
            if f.rule == "tls-weak-protocol-configured"][0]
    record = finding.from_state(item, root=str(tmp_path))
    assert record.category == "configuration_risk"
    assert record.remediation
    assert usage_context(record.legacy_asset) == "key_exchange"
