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
