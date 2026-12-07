import gzip
import importlib.util
import json
from pathlib import Path

import pytest

from pqreadiness import corpus
from pqreadiness.corpus import Citation, citations_for_algorithm, doc_label, format_citation

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "scripts" / "build_corpus_citations.py"
CORPUS = ROOT / "data" / "crypto-corpus" / "corpus-v2.jsonl.gz"
REAL_INDEX = ROOT / "data" / "crypto-corpus" / "citations-v2.json.gz"


def _real_index_path(tmp_path):
    """Индекс в репозитории; если его нет — собрать из корпуса тут же."""
    if REAL_INDEX.exists():
        return None
    payload = _builder().build(CORPUS)
    out = tmp_path / "citations-real.json.gz"
    with gzip.open(out, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False)
    corpus._load.cache_clear()
    return out


def _builder():
    spec = importlib.util.spec_from_file_location("build_corpus_citations", BUILD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _corpus_line(doc_id="rfc-6151", sections=None, kind="rfc", source="rfc-editor"):
    return json.dumps(
        {
            "id": doc_id,
            "title": "Updated Security Considerations for the MD5 Message-Digest",
            "url": "https://www.rfc-editor.org/rfc/rfc6151",
            "kind": kind,
            "source": source,
            "sections": sections
            or [
                {
                    "heading": "2.1 Collision Resistance",
                    "level": 3,
                    "blocks": [
                        {"type": "para", "text": "MD5 is no longer acceptable where collision resistance is required. "
                                                 "Applications must not use MD5 for digital signatures."}
                    ],
                },
                {
                    "heading": "6.2 Informative References",
                    "level": 2,
                    "blocks": [{"type": "para", "text": "MD5 reference list entry with a citation."}],
                },
                {
                    "heading": "3. Notes",
                    "level": 2,
                    "blocks": [
                        {"type": "table", "rows": [["Bits", "RSA", "ECDSA"], ["128", "3072", "256"]]},
                    ],
                },
            ],
        }
    )


@pytest.fixture()
def small_index(tmp_path):
    corpus_path = tmp_path / "corpus.jsonl.gz"
    with gzip.open(corpus_path, "wt", encoding="utf-8") as handle:
        handle.write(_corpus_line() + "\n")
        handle.write(_corpus_line(doc_id="rfc-6194", sections=[
            {
                "heading": "4 Conclusions",
                "level": 2,
                "blocks": [{"type": "para", "text": "SHA-1 provides less collision resistance than expected."}],
            }
        ]) + "\n")
    out = tmp_path / "citations.json.gz"
    builder = _builder()
    payload = builder.build(corpus_path)
    with gzip.open(out, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False)
    corpus._load.cache_clear()
    return out


def test_boilerplate_and_table_rows_are_not_citable():
    builder = _builder()
    references = builder.section_sentences(
        {"heading": "6.2 Informative References",
         "blocks": [{"type": "para", "text": "MD5 must not be used."}]}
    )
    assert references == []
    table = builder.section_sentences(
        {"heading": "3 Notes",
         "blocks": [{"type": "table", "rows": [["Bits", "RSA", "MD5"]]}]}
    )
    assert table == []


def test_doc_label_names_the_standard():
    assert doc_label("rfc-6151") == "RFC 6151"
    assert doc_label("nist-fips-203") == "FIPS 203"
    assert doc_label("nist-sp-800-131a-r2") == "SP 800-131a Rev.2"
    assert doc_label("nist-ir-8547") == "NIST IR 8547"


def test_citation_quotes_the_standard(small_index):
    found = citations_for_algorithm("MD5", limit=1, path=small_index)
    assert found, "цитата про MD5 должна найтись"
    citation = found[0]
    assert citation.doc_id == "rfc-6151"
    assert "MD5" in citation.quote
    assert citation.label() == "RFC 6151, § 2.1 Collision Resistance"
    assert citation.url.endswith("rfc6151")
    assert "§ 2.1 Collision Resistance" in format_citation(citation)


def test_references_section_never_wins(small_index):
    found = citations_for_algorithm("MD5", limit=2, path=small_index)
    assert all("References" not in item.section for item in found)


def test_short_algorithm_does_not_match_inside_longer_word(small_index):
    """«DSA» не должно цепляться за «ECDSA»: иначе находка DSA цитирует не то."""
    found = citations_for_algorithm("DSA", limit=2, path=small_index)
    assert all("ECDSA" not in item.quote for item in found)


def test_missing_index_disables_citations(tmp_path, small_index):
    corpus._load.cache_clear()
    assert corpus.available(tmp_path / "nope.json.gz") is False
    assert citations_for_algorithm("MD5", path=tmp_path / "nope.json.gz") == ()
    assert corpus.citations_for_algorithm("", path=small_index) == ()


def test_markdown_and_json_carry_the_citation(monkeypatch):
    from pqreadiness.agents.contracts import Finding
    from pqreadiness.llm import explain as explain_api
    from pqreadiness.llm import to_json, to_markdown

    explain_module = importlib.import_module("pqreadiness.llm.explain")

    item = Finding(
        algorithm="MD5",
        severity="critical",
        surface="source",
        location="server.go",
        line=4,
        replacement="SHA-256 or SHA-3",
        quantum_vulnerable=False,
        deprecated=True,
        evidence='"crypto/md5"',
    )
    citation = Citation(
        doc_id="rfc-6151",
        title="Updated Security Considerations for the MD5 Message-Digest",
        section="2.1 Collision Resistance",
        url="https://www.rfc-editor.org/rfc/rfc6151",
        quote="MD5 is no longer acceptable where collision resistance is required.",
    )
    monkeypatch.setattr(explain_module, "citations_of", lambda algorithm: (citation,))
    explanations, errors = explain_api([item])
    assert errors == []
    assert explanations[0].citations == (citation,)

    markdown = to_markdown(explanations, errors)
    assert "Первоисточник:" in markdown
    assert citation.quote in markdown
    assert "RFC 6151, § 2.1 Collision Resistance" in markdown

    payload = json.loads(to_json(explanations, errors))
    cited = payload["explanations"][0]["citations"][0]
    assert cited["doc"] == "rfc-6151"
    assert cited["url"] == citation.url
    assert cited["quote"] == citation.quote


def test_real_corpus_cites_rfc_8996_for_tls_1_0(tmp_path):
    corpus._load.cache_clear()
    found = citations_for_algorithm("TLS 1.0", limit=2, path=_real_index_path(tmp_path))
    assert found, "для TLS 1.0 должен найтись первоисточник"
    assert found[0].doc_id == "rfc-8996"
    assert "MUST NOT" in found[0].quote


def test_real_corpus_cites_a_standard_for_3des(tmp_path):
    corpus._load.cache_clear()
    found = citations_for_algorithm("3DES", limit=2, path=_real_index_path(tmp_path))
    assert found
    assert found[0].doc_id in {"nist-sp-800-67-r2", "nist-sp-800-131a-r2", "rfc-4772"}
    assert "des" in found[0].quote.lower()


def test_parenthetical_mention_does_not_make_the_quote(tmp_path):
    """Фраза о SHA-1 со «(… SHA-256 …)» в скобках — не цитата для SHA-256."""
    line = _corpus_line(sections=[
        {"heading": "2.3 Downgrade", "level": 2, "blocks": [
            {"type": "para", "text": "SHA-1 is still widely used, but it MUST NOT be used for new "
                                     "records (see the note on upgrading from the SHA-1 to SHA-256 algorithm)."},
        ]},
        {"heading": "4.1 Hash choice", "level": 2, "blocks": [
            {"type": "para", "text": "SHA-256 is widely used and MUST NOT be replaced by a "
                                     "shorter digest for new records."},
        ]},
    ])
    corpus_path = tmp_path / "corpus.jsonl.gz"
    with gzip.open(corpus_path, "wt", encoding="utf-8") as handle:
        handle.write(line + "\n")
    index_path = tmp_path / "index.json.gz"
    with gzip.open(index_path, "wt", encoding="utf-8") as handle:
        json.dump(_builder().build(corpus_path), handle, ensure_ascii=False)
    corpus._load.cache_clear()

    found = citations_for_algorithm("SHA-256", limit=1, path=index_path)

    assert found and "SHA-256" in found[0].quote
    assert "SHA-1 is still widely used" not in found[0].quote


def test_ed25519_quote_is_about_the_quantum_break_not_key_separation(tmp_path):
    """Ed25519 цитируется фразой о квантовом взломе (EdDSA), а не запретом ECDSA."""
    corpus._load.cache_clear()
    found = citations_for_algorithm("Ed25519", limit=2, path=_real_index_path(tmp_path))
    assert found
    assert found[0].doc_id == "rfc-9814"
    assert "break" in found[0].quote.lower()
    assert "MUST NOT be used with ECDSA" not in found[0].quote
