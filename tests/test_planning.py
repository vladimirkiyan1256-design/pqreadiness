from pqreadiness import registry
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.planning import migration_steps


def _plan(result: ScanResult) -> list:
    return migration_steps(result.assets)


def _actions(steps) -> str:
    return " ".join(action for step in steps for action in step.actions)


def test_plan_for_zk_code_names_its_own_algorithms():
    result = ScanResult()
    result.add(CryptoAsset(registry.lookup("bn254"), "source", "a.rs", 1, "pairing"))
    result.add(CryptoAsset(registry.ec_info("P-256"), "source", "b.rs", 2, "SigningKey"))
    steps = _plan(result)
    text = _actions(steps)
    assert "BN254" in text and "P-256" in text
    assert "балансировщиков" not in text and "sshd" not in text
    assert all(step.wave != 1 for step in steps), "нет периметра — нет первой волны"


def test_plan_mentions_tls_only_when_tls_is_found():
    result = ScanResult()
    result.add(CryptoAsset(registry.lookup("tlsv1.0"), "tls", "api.example:443"))
    result.add(CryptoAsset(registry.ec_info("P-256"), "tls", "api.example:443"))
    steps = _plan(result)
    first = [s for s in steps if s.wave == 1][0]
    text = " ".join(first.actions)
    assert "TLS 1.0" in text
    assert "X25519MLKEM768" in text


def test_local_wave_skips_redesign_algorithms():
    result = ScanResult()
    result.add(CryptoAsset(registry.lookup("md5"), "source", "a.py", 3, "md5(x)"))
    result.add(CryptoAsset(registry.lookup("bn254"), "source", "b.rs", 4, "pairing"))
    steps = _plan(result)
    local = [s for s in steps if s.wave == 2][0]
    text = " ".join(local.actions)
    assert "MD5" in text and "BN254" not in text
    third = [s for s in steps if s.wave == 3][0]
    assert "BN254" in " ".join(third.actions)
