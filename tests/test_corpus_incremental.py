import gzip
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "scripts" / "build_crypto_corpus_v2.py"


def _builder():
    spec = importlib.util.spec_from_file_location("build_crypto_corpus_v2", BUILD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write(path, docs):
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        for doc in docs:
            handle.write(json.dumps(doc, ensure_ascii=False) + "\n")


def _read(path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def test_ids_rebuild_replaces_only_named_documents(tmp_path):
    """`--ids` не должен оставлять в корпусе только пересобранные документы."""
    builder = _builder()
    corpus = tmp_path / "corpus-v2.jsonl.gz"
    part = tmp_path / "corpus-v2.ids.jsonl.gz"
    _write(corpus, [
        {"id": "rfc-1", "kind": "rfc", "text": "старый"},
        {"id": "rfc-2", "kind": "rfc", "text": "нетронутый"},
    ])
    _write(part, [{"id": "rfc-1", "kind": "rfc", "text": "новый"}])

    merged, replaced = builder.merge_into_corpus(
        [{"id": "rfc-1", "kind": "rfc", "text": "новый"}], corpus, part
    )

    assert replaced == 2
    assert [(doc["id"], doc["text"]) for doc in merged] == [("rfc-1", "новый"), ("rfc-2", "нетронутый")]
    assert not part.exists(), "чекпоинт убирается после слияния"
    _write(corpus, merged)
    assert [doc["id"] for doc in _read(corpus)] == ["rfc-1", "rfc-2"]


def test_ids_rebuild_adds_a_new_document(tmp_path):
    builder = _builder()
    corpus = tmp_path / "corpus-v2.jsonl.gz"
    part = tmp_path / "corpus-v2.ids.jsonl.gz"
    _write(corpus, [{"id": "rfc-1", "kind": "rfc"}])
    merged, _ = builder.merge_into_corpus([{"id": "nist-fips-204", "kind": "standard"}], corpus, part)
    assert [doc["id"] for doc in merged] == ["rfc-1", "nist-fips-204"]


def test_source_cache_avoids_the_network(tmp_path, monkeypatch):
    """Повторный пересбор берёт исходник с диска, а не качает заново."""
    builder = _builder()
    monkeypatch.setattr(builder, "SOURCE_CACHE", tmp_path)
    monkeypatch.setattr(builder, "fetch", lambda url: (_ for _ in ()).throw(AssertionError("сеть не нужна")))
    url = "https://www.rfc-editor.org/rfc/rfc6151.xml"
    cached = tmp_path / builder.re.sub(r"[^A-Za-z0-9._-]+", "_", url)[-180:]
    cached.write_bytes(b"<rfc>cached</rfc>")

    _, body = builder.cached_fetch(url)
    assert body == b"<rfc>cached</rfc>"


def test_source_cache_fills_itself(tmp_path, monkeypatch):
    builder = _builder()
    monkeypatch.setattr(builder, "SOURCE_CACHE", tmp_path)
    monkeypatch.setattr(builder, "fetch", lambda url: ("", b"fresh"))
    url = "https://www.rfc-editor.org/rfc/rfc8446.txt"

    builder.cached_fetch(url)
    _, body = builder.cached_fetch(url)
    assert body == b"fresh"
    assert len(list(tmp_path.iterdir())) == 1


def test_formula_repair_refreshes_every_derived_field(tmp_path):
    """Правка формул меняет текст — chars, sha256 и счётчики обязаны ехать вместе."""
    builder = _builder()
    corpus = tmp_path / "corpus-v2.jsonl.gz"
    body = "Инструкция к хешу.\n\n$h = H(x)$\n\nКонец."
    sections = [{
        "title": "1 Введение",
        "blocks": [
            {"type": "para", "text": "Инструкция к хешу."},
            {"type": "formula", "latex": "$h = H(x)$"},
        ],
        "sections": [{
            "title": "1.1 Детали",
            "blocks": [{"type": "formula", "latex": "$c = E(k)$"}],
        }],
    }]
    _write(corpus, [{
        "id": "rfc-1", "kind": "rfc", "text": body, "sections": sections,
        "chars": 1, "sha256": "устаревший", "formulas": 1, "tables": 3,
    }])

    builder.repair_formulas(corpus)

    doc = _read(corpus)[0]
    assert doc["chars"] == len(body)
    assert doc["sha256"] == builder.hashlib.sha256(body.encode("utf-8")).hexdigest()
    assert doc["formulas"] == 2, "формула из подраздела тоже считается"
    assert doc["tables"] == 0
