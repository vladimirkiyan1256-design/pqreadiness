from __future__ import annotations

from pqreadiness import registry
from pqreadiness.detect.misuse import scan_file

NEW_KEYS = (
    "padding-oracle",
    "cbc-without-mac",
    "rsa-key-too-small",
    "rsa-public-exponent",
    "rsa-keygen-weak-random",
    "ec-custom-curve",
    "ec-unchecked-point",
    "small-subgroup",
    "tls-min-version-weak",
    "transcript-without-domain-label",
    "key-reuse-across-protocols",
    "tls-client-auth-optional",
    "secret-dependent-branch",
    "unsafe-custom-crypto",
    "random-seeded-from-time",
)


def keys(text: str, extension: str = "py") -> list[str]:
    return [info.key for info, _line, _snippet in scan_file("src/x" + "." + extension, text, extension)]


def test_backlog_keys_are_registered_bug_rules():
    for key in NEW_KEYS:
        assert key in registry.ALGORITHMS, key
        assert key in registry.BUG_KEYS, key


def test_padding_error_after_decrypt_is_flagged():
    code = (
        "from Crypto.Cipher import AES\n"
        "def dec(key, iv, ct):\n"
        "    try:\n"
        "        return AES.new(key, AES.MODE_CBC, iv).decrypt(ct)\n"
        "    except ValueError:\n"
        "        raise ValueError('bad padding')\n"
    )
    assert "padding-oracle" in keys(code)


def test_single_decryption_error_is_not_a_padding_oracle():
    code = (
        "from Crypto.Cipher import AES\n"
        "def dec(key, iv, ct):\n"
        "    try:\n"
        "        return AES.new(key, AES.MODE_CBC, iv).decrypt(ct)\n"
        "    except Exception:\n"
        "        raise ValueError('decryption failed')\n"
    )
    assert "padding-oracle" not in keys(code)


def test_cbc_without_mac_is_flagged_and_with_hmac_is_quiet():
    bare = "c = Cipher(algorithms.AES(key), modes.CBC(iv))\n"
    assert "cbc-without-mac" in keys(bare)
    with_mac = ("c = Cipher(algorithms.AES(key), modes.CBC(iv))\n"
                "tag = hmac.new(mac_key, ct, hashlib.sha256).digest()\n")
    assert "cbc-without-mac" not in keys(with_mac)


def test_rsa_key_below_2048_is_flagged():
    small = "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
    assert "rsa-key-too-small" in keys(small)
    good = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    assert "rsa-key-too-small" not in keys(good)
    go_small = "key, err := rsa.GenerateKey(rand.Reader, 1024)\n"
    assert "rsa-key-too-small" in keys(go_small, "go")
    go_good = "key, err := rsa.GenerateKey(rand.Reader, 2048)\n"
    assert "rsa-key-too-small" not in keys(go_good, "go")


def test_rsa_exponent_other_than_65537_is_flagged():
    assert "rsa-public-exponent" in keys(
        "k = generate_private_key(public_exponent=3, key_size=2048)\n")
    assert "rsa-public-exponent" not in keys(
        "k = generate_private_key(public_exponent=65537, key_size=2048)\n")


def test_rsa_primes_from_non_crypto_rng_are_flagged():
    weak = "p = random.getrandbits(512)\n"
    assert "rsa-keygen-weak-random" in keys(weak)
    good = "p = secrets.randbits(512)\n"
    assert "rsa-keygen-weak-random" not in keys(good)
    assert "rsa-keygen-weak-random" in keys("p = getPrime(512, randfunc=random.randbits)\n")
    assert "rsa-keygen-weak-random" not in keys(
        "p = getPrime(512, randfunc=Crypto.Random.get_random_bytes)\n")


def test_custom_ec_curve_is_flagged_and_named_curve_is_quiet():
    assert "ec-custom-curve" in keys("curve = CurveFp(p, a, b)\n")
    assert "ec-custom-curve" not in keys("curve = ec.SECP256R1()\n")
    assert "ec-custom-curve" in keys("c := &elliptic.CurveParams{Name: \"c\"}\n", "go")


def test_go_point_decode_without_is_on_curve_is_flagged():
    bare = "x, y := elliptic.Unmarshal(elliptic.P256(), raw)\n"
    assert "ec-unchecked-point" in keys(bare, "go")
    checked = ("x, y := elliptic.Unmarshal(elliptic.P256(), raw)\n"
               "if !elliptic.P256().IsOnCurve(x, y) { return err }\n")
    assert "ec-unchecked-point" not in keys(checked, "go")
    c_bare = "if (!EC_POINT_oct2point(group, point, buf, len, ctx)) return 0;\n"
    assert "ec-unchecked-point" in keys(c_bare, "c")
    c_checked = ("if (!EC_POINT_oct2point(group, point, buf, len, ctx)) return 0;\n"
                 "if (!EC_POINT_is_on_curve(group, point, ctx)) return 0;\n")
    assert "ec-unchecked-point" not in keys(c_checked, "c")
    py_bare = "import ecdsa\np = ecdsa.Point(curve, x, y)\n"
    assert "ec-unchecked-point" in keys(py_bare)
    py_checked = ("import ecdsa\np = ecdsa.Point(curve, x, y)\n"
                  "if not curve.contains_point(x, y): raise ValueError\n")
    assert "ec-unchecked-point" not in keys(py_checked)


def test_dh_pow_without_subgroup_check_is_flagged():
    bare = "shared = pow(peer, priv, p)\n"
    assert "small-subgroup" in keys(bare)
    checked = ("if peer <= 1 or peer >= p - 1:\n    raise ValueError('bad peer')\n"
               "shared = pow(peer, priv, p)\n")
    assert "small-subgroup" not in keys(checked)
    go_bare = "shared.Exp(peer, priv, p)\n"
    assert "small-subgroup" in keys(go_bare, "go")


def test_tls_min_version_below_1_2_is_flagged():
    assert "tls-min-version-weak" in keys(
        "ctx.minimum_version = ssl.TLSVersion.TLSv1_1\n")
    assert "tls-min-version-weak" not in keys(
        "ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n")
    assert "tls-min-version-weak" in keys(
        "cfg := &tls.Config{MinVersion: tls.VersionTLS10}\n", "go")
    assert "tls-min-version-weak" not in keys(
        "cfg := &tls.Config{MinVersion: tls.VersionTLS12}\n", "go")
    assert "tls-min-version-weak" in keys(
        "socket.setEnabledProtocols(new String[]{\"TLSv1\"});\n", "java")


def test_transcript_hash_without_label_is_flagged():
    bare = "h = hashlib.sha256(commit_a + commit_b).digest()\n"
    assert "transcript-without-domain-label" in keys(bare)
    labelled = "h = hashlib.sha256(b'proto-v1' + commit_a + commit_b).digest()\n"
    assert "transcript-without-domain-label" not in keys(labelled)
    go_bare = "h := sha256.Sum256(append(transcript, msg...))\n"
    assert "transcript-without-domain-label" in keys(go_bare, "go")
    go_labelled = "h := sha256.Sum256(append([]byte(\"hs-v1\"), transcript...))\n"
    assert "transcript-without-domain-label" not in keys(go_labelled, "go")


def test_key_shared_by_sign_and_encrypt_is_flagged():
    reused = "sig = sign(key, msg)\nct = encrypt(key, data)\n"
    assert "key-reuse-across-protocols" in keys(reused)
    separate = "sig = sign(sign_key, msg)\nct = encrypt(enc_key, data)\n"
    assert "key-reuse-across-protocols" not in keys(separate)


def test_optional_client_auth_is_flagged():
    assert "tls-client-auth-optional" in keys(
        "cfg := &tls.Config{ClientAuth: tls.RequestClientCert}\n", "go")
    assert "tls-client-auth-optional" not in keys(
        "cfg := &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}\n", "go")
    assert "tls-client-auth-optional" in keys("socket.setWantClientAuth(true);\n", "java")
    assert "tls-client-auth-optional" not in keys("socket.setNeedClientAuth(true);\n", "java")
    assert "tls-client-auth-optional" in keys("ctx.verify_mode = ssl.CERT_OPTIONAL\n")
    assert "tls-client-auth-optional" not in keys("ctx.verify_mode = ssl.CERT_REQUIRED\n")


def test_branch_on_secret_byte_is_flagged():
    code = (
        "def verify(key, mac):\n"
        "    for i in range(32):\n"
        "        if key[i] != mac[i]:\n"
        "            return False\n"
        "    return True\n"
    )
    assert "secret-dependent-branch" in keys(code)
    safe = "def verify(key, mac):\n    return hmac.compare_digest(key, mac)\n"
    assert "secret-dependent-branch" not in keys(safe)


def test_xor_encrypt_and_hash_mac_are_flagged():
    xor = (
        "def xor_encrypt(data, key):\n"
        "    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))\n"
    )
    assert "unsafe-custom-crypto" in keys(xor)
    hash_mac = (
        "def sign(key, msg):\n"
        "    return hashlib.sha256(key + msg).digest()\n"
    )
    assert "unsafe-custom-crypto" in keys(hash_mac)
    safe = (
        "def sign(key, msg):\n"
        "    return hmac.new(key, msg, hashlib.sha256).digest()\n"
    )
    assert "unsafe-custom-crypto" not in keys(safe)
    safe_enc = (
        "def encrypt(key, msg):\n"
        "    return AESGCM(key).encrypt(nonce, msg, None)\n"
    )
    assert "unsafe-custom-crypto" not in keys(safe_enc)


def test_reviewed_exception_suppresses_new_rule():
    assert "random-seeded-from-time" not in keys("x = random.seed(time.time())  # nosec\n")
    assert "random-seeded-from-time" in keys("x = random.seed(time.time())\n")


def test_prng_seeded_from_clock_is_flagged():
    assert "random-seeded-from-time" in keys("random.seed(time.time())\n")
    assert "random-seeded-from-time" not in keys("random.seed(42)\n")
    assert "random-seeded-from-time" in keys(
        "rand.Seed(time.Now().UnixNano())\n", "go")
    assert "random-seeded-from-time" in keys(
        "new Random(System.currentTimeMillis());\n", "java")
    assert "random-seeded-from-time" in keys("srand(time(NULL));\n", "c")


def test_rsa_exponent_other_than_65537_is_not_automatically_flagged():
    header = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    assert "rsa-public-exponent" not in keys(
        header + "rsa.generate_private_key(public_exponent=65539, key_size=2048)\n")
    assert "rsa-public-exponent" in keys(
        header + "rsa.generate_private_key(public_exponent=3, key_size=2048)\n")
    assert "rsa-public-exponent" in keys(
        header + "rsa.generate_private_key(public_exponent=65538, key_size=2048)\n")


def test_cbc_without_mac_checks_the_same_scope_only():
    two_functions = (
        "def authenticated():\n"
        "    tag = hmac.new(key, msg, hashlib.sha256).digest()\n"
        "def bare():\n"
        "    modes.CBC(iv)\n"
    )
    assert "cbc-without-mac" in keys(two_functions)
    same_function = (
        "def both():\n"
        "    tag = hmac.new(key, msg, hashlib.sha256).digest()\n"
        "    modes.CBC(iv)\n"
    )
    assert "cbc-without-mac" not in keys(same_function)
    assert "cbc-without-mac" in keys("x = 'hmac'\nmodes.CBC(iv)\n")


def test_key_reuse_requires_the_same_binding():
    same_name_different_functions = (
        "def sign_it(key):\n    sign(key, msg)\n"
        "def encrypt_it(key):\n    encrypt(key, data)\n"
    )
    assert "key-reuse-across-protocols" not in keys(same_name_different_functions)
    same_binding = (
        "def both():\n"
        "    key = os.urandom(32)\n"
        "    sign(key, msg)\n"
        "    encrypt(key, data)\n"
    )
    assert "key-reuse-across-protocols" in keys(same_binding)
    module_key = (
        "key = os.urandom(32)\n"
        "def sign_it():\n    sign(key, msg)\n"
        "def encrypt_it():\n    encrypt(key, data)\n"
    )
    assert "key-reuse-across-protocols" in keys(module_key)


def test_secret_branch_ignores_unrelated_identifiers_containing_secret_words():
    monkey = "def f(monkey, other):\n    if monkey[i] != other[i]:\n        return False\n"
    assert "secret-dependent-branch" not in keys(monkey)
    keyboard = "def f(keyboard, mask):\n    if keyboard & mask:\n        return False\n"
    assert "secret-dependent-branch" not in keys(keyboard)
    api_key = "def f(apiKey, tag):\n    if apiKey[i] != tag[i]:\n        return False\n"
    assert "secret-dependent-branch" in keys(api_key)


def test_suppression_scope_and_foreign_comments():
    suppressed = "package x\nfunc f() {\n\t_ = rand.Seed(time.Now().UnixNano()) //nolint:gosec\n}\n"
    assert "random-seeded-from-time" not in keys(suppressed, "go")
    lgtm_above = "package x\nfunc f() {\n\t// lgtm[go/pseudo-random]\n\t_ = rand.Seed(time.Now().UnixNano())\n}\n"
    assert "random-seeded-from-time" not in keys(lgtm_above, "go")
    foreign = "package x\nfunc f() {\n\t_ = rand.Seed(time.Now().UnixNano()) //nolint:errcheck\n}\n"
    assert "random-seeded-from-time" in keys(foreign, "go")
    malformed = "package x\nfunc f() {\n\t_ = rand.Seed(time.Now().UnixNano()) //nolint:gosecfoo\n}\n"
    assert "random-seeded-from-time" in keys(malformed, "go")
    after_line = "package x\nfunc f() {\n\t_ = rand.Seed(time.Now().UnixNano())\n\t//nolint:gosec\n}\n"
    assert "random-seeded-from-time" in keys(after_line, "go")
    malformed_py = "random.seed(time.time())  # nosec_comment\n"
    assert "random-seeded-from-time" in keys(malformed_py)
    out_of_scope = (
        "random.seed(time.time())  # nosec\n"
        + "x = 1\ny = 2\nz = 3\nw = 4\nv = 5\nu = 6\n"
        + "random.seed(time.time())\n"
    )
    assert keys(out_of_scope).count("random-seeded-from-time") == 1


def test_suppression_window_counts_five_lines_above_regardless_of_indent():
    col0 = (
        "# nosec: reviewed\n"
        "\n\n\n\n"
        "random.seed(time.time())\n"
    )
    indented = (
        "def f():\n"
        "    # nosec: reviewed\n"
        "\n\n\n\n"
        "    random.seed(time.time())\n"
    )
    assert "random-seeded-from-time" not in keys(col0)
    assert "random-seeded-from-time" not in keys(indented)
    too_far_col0 = (
        "# nosec: reviewed\n"
        "\n\n\n\n\n"
        "random.seed(time.time())\n"
    )
    too_far_indented = (
        "def f():\n"
        "    # nosec: reviewed\n"
        "\n\n\n\n\n"
        "    random.seed(time.time())\n"
    )
    assert "random-seeded-from-time" in keys(too_far_col0)
    assert "random-seeded-from-time" in keys(too_far_indented)


def test_key_reuse_note_marks_unconfirmed_suspicion_in_all_report_formats():
    import re
    import zlib

    from pqreadiness.models import CryptoAsset, ScanResult
    from pqreadiness.pdf import find_default_font, load_font, render
    from pqreadiness.pdf.fonts import encode_text
    from pqreadiness.report import to_html, to_markdown
    from pqreadiness.sarif import build_sarif
    from pqreadiness.score import score

    note = registry.ALGORITHMS["key-reuse-across-protocols"].note
    assert note.lower().startswith("unconfirmed suspicion")
    assert "static heuristic" in note.lower()
    result = ScanResult()
    result.add(CryptoAsset(registry.lookup("key-reuse-across-protocols"), "source",
                           "src/proto.py", line=3, evidence="sign(key) / encrypt(key)"))
    report = score(result, profile="bounty")
    md = to_markdown(result, report, target="chain")
    page = to_html(result, report, target="chain")
    sarif = build_sarif(result, target="chain")
    pdf = render(result, report, target="chain", font_path=None)
    content = b""
    for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            content += zlib.decompress(chunk)
        except zlib.error:
            continue
    face = load_font(find_default_font())
    sarif_rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert any("Unconfirmed suspicion" in rule["fullDescription"]["text"] for rule in sarif_rules)
    assert encode_text("Unconfirmed suspicion", face).encode() in content
    assert "Unconfirmed suspicion" in md
    assert "Unconfirmed suspicion" in page


def test_annotated_nosec_code_suppresses_rule_in_scope():
    code = (
        "import random, time\n"
        "def f():\n"
        "    random.seed(time.time())  # nosec B311\n"
    )
    assert "random-seeded-from-time" not in keys(code)
