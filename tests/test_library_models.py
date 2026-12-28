from pqreadiness.detect import library_models


def test_models_are_valid_and_cover_phase3_languages():
    assert library_models.validate() == []
    languages = {m.language for m in library_models.models()}
    assert {"python", "c", "go", "javascript", "java"} <= languages


def test_python_library_models_classify_sinks_and_sanitizers():
    assert "sink" in library_models.roles("python", "hashlib", "md5")
    assert "sanitizer" in library_models.roles("python", "hashlib", "sha256")
    assert "source" in library_models.roles("python", "secrets", "token_bytes")
    assert "sink" in library_models.roles("python", "cryptography", "encrypt")


def test_every_model_documents_its_limits():
    for model in library_models.models():
        assert model.justification.strip()
        assert model.limits
