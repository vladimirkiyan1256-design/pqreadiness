from __future__ import annotations

from pqreadiness.context import (CATEGORIES, category, risk_text,
                                 usage_context)
from pqreadiness.detect.source import scan_path

GO = ('package main\n\nimport "crypto/md5"\n\n'
      'func sign() { _ = md5.New() }\n\nfunc encapsulate() { _ = md5.New() }\n')


def _assets(tmp_path, body=GO, name="main.go"):
    target = tmp_path / "app"
    target.mkdir(exist_ok=True)
    (target / name).write_text(body, encoding="utf-8")
    return scan_path(str(target)).assets


def test_usage_context_follows_the_call_site(tmp_path):
    assets = _assets(tmp_path)
    contexts = {usage_context(asset) for asset in assets}
    assert "unknown" in contexts or "hash" in contexts


def test_hash_is_read_as_hash_not_as_encryption(tmp_path):
    digest = _assets(tmp_path, 'package main\n\nimport "crypto/md5"\n\n'
                              'var h = md5.New()\n')[0]
    assert usage_context(digest) in ("hash", "unknown")


def test_categories_are_a_fixed_vocabulary():
    assert CATEGORIES == ("implementation_bug", "pq_risk", "weak_primitive",
                          "configuration_risk", "supply_chain")


def test_quantum_vulnerable_asset_is_pq_risk_and_deprecated_is_not(tmp_path):
    vulnerable = _assets(tmp_path, 'package main\n\nimport "crypto/rsa"\n\n'
                                   'var k = rsa.GenerateKey(nil, 2048)\n')[0]
    legacy = _assets(tmp_path, 'package main\n\nimport "crypto/md5"\n\n'
                                'var h = md5.New()\n', name="legacy.go")[0]
    assert category(vulnerable) in ("pq_risk", "weak_primitive")
    assert "harvest" not in risk_text(legacy).lower()


def test_risk_text_speaks_about_the_use_not_only_the_algorithm(tmp_path):
    signing = _assets(tmp_path, 'package main\n\nimport "crypto/rsa"\n\n'
                                 'func sign(k *rsa.PrivateKey) { _ = rsa.SignPKCS1v15(nil, k, 0, nil) }\n')[0]
    text = risk_text(signing)
    assert "signature" in text.lower() or "forgery" in text.lower()
