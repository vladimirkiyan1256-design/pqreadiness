import csv
import gzip
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_crypto_corpus_v2 as v2  # noqa: E402

RFC_XML = b"""<?xml version="1.0" encoding="utf-8"?>
<rfc ipr="trust200902" docName="draft-x-00">
  <front><title abbrev="Test">Deprecating TLS 1.0</title></front>
  <middle>
    <section anchor="s1" numbered="true">
      <name>Introduction</name>
      <t>This document deprecates <xref target="tls">TLS 1.0</xref>.</t>
      <ul>
        <li><t>first item</t></li>
        <li><t>second item</t></li>
      </ul>
      <artwork name="Handshake">ClientHello --&gt; ServerHello</artwork>
      <table>
        <name>Cipher suites</name>
        <thead><tr><th>Suite</th><th>Status</th></tr></thead>
        <tbody><tr><td>TLS_RSA_WITH_AES_128_CBC_SHA</td><td>deprecated</td></tr></tbody>
      </table>
      <section anchor="s1-1">
        <name>Terms</name>
        <t>A term.</t>
      </section>
    </section>
  </middle>
</rfc>
"""


def test_rfc_xml_structure_keeps_sections_lists_tables():
    parsed = v2.rfc_structure(RFC_XML)
    assert parsed is not None
    assert parsed["title"] == "Deprecating TLS 1.0"
    sections = parsed["sections"]
    assert [s["heading"] for s in sections] == ["Introduction", "Terms"]
    assert sections[1]["level"] == 2
    blocks = sections[0]["blocks"]
    assert blocks[0] == {"type": "para",
                         "text": "This document deprecates TLS 1.0."}
    assert blocks[1]["items"] == ["first item", "second item"]
    assert blocks[2]["type"] == "artwork" and "ClientHello" in blocks[2]["text"]
    assert blocks[3]["type"] == "table"
    assert blocks[3]["rows"][1][0] == "TLS_RSA_WITH_AES_128_CBC_SHA"


def test_rfc_xml_rejects_non_rfc_document():
    assert v2.rfc_structure(b"<html><body/></html>") is None
    assert v2.rfc_structure(b"not xml at all") is None


RFC_TXT = b"""Network Working Group                                         A. Author
Request for Comments: 9999                                         Example
Category: Standards Track                                    January 2024


Deprecating Old Ciphers

1.  Introduction

   This document deprecates old ciphers.  It explains why they are
   dangerous and what to use instead.

1.1.  Why

   The reasons are listed below:

   o  first reason
   o  second reason, which wraps
      onto the next line

   +-------------------+
   |   client  server  |
   +-------------------+

Author's Address

   A. Author

RFC 9999                  Standards Track                   [Page 3]
"""


def test_plain_text_structure_separates_prose_artwork_and_drops_page_furniture():
    parsed = v2.txt_structure(RFC_TXT)
    assert parsed is not None
    headings = [s["heading"] for s in parsed["sections"] if s["heading"]]
    assert headings[:2] == ["1 Introduction", "1.1 Why"]
    blocks = [b for s in parsed["sections"] for b in s["blocks"]]
    kinds = [b["type"] for b in blocks]
    assert "artwork" in kinds
    artwork = next(b for b in blocks if b["type"] == "artwork")
    assert "client  server" in artwork["text"]
    paragraphs = " ".join(b["text"] for b in blocks if b["type"] == "para")
    assert "deprecates old ciphers" in paragraphs
    assert "[Page 3]" not in paragraphs
    assert "RFC 9999" not in paragraphs
    lists = [b for b in blocks if b["type"] == "list"]
    assert lists and lists[0]["items"][0].startswith("first reason")


def test_plain_text_paragraph_before_a_list_is_kept():
    body = b"""Network Working Group                                         A. Author
Request for Comments: 9999                                         Example
Category: Standards Track                                    January 2024


Deprecating Old Ciphers

1.  Introduction

   The reasons are listed below:
   o  first reason
   o  second reason
"""
    parsed = v2.txt_structure(body)
    section = next(s for s in parsed["sections"] if s["heading"].startswith("1 Introduction"))
    assert [b["type"] for b in section["blocks"]] == ["para", "list"]
    assert "The reasons are listed below" in section["blocks"][0]["text"]
    assert section["blocks"][1]["items"][0] == "first reason"


def test_flatten_renders_headings_tables_and_formulas():
    sections = [
        {"level": 1, "heading": "Scope", "blocks": [
            {"type": "para", "text": "text"},
            {"type": "table", "name": "Sizes", "rows": [["AES-128", "128"]]},
            {"type": "formula", "latex": "c = m^e \\bmod n"},
        ]},
    ]
    flat = v2.flatten(sections)
    assert "# Scope" in flat
    assert "AES-128 | 128" in flat
    assert "m^e" in flat


def test_normalize_latex_repairs_docling_artifacts():
    assert v2.normalize_latex("s _ { 0 , c } ^ { ^ { \\prime } }") == "s _ { 0 , c } ^{ \\prime }"
    assert v2.normalize_latex("S _ { _ { A } }") == "S _{ A }"
    matrix = "f = \\left \\{ \\begin{matrix} 1 \\end{matrix}"
    assert v2.normalize_latex(matrix).endswith("\\right.")


def test_pdf_body_lands_in_the_configured_pdf_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("CRYPTO_PDF_CACHE", str(tmp_path / "pdf-cache"))
    monkeypatch.setattr(v2, "pdf_structure", lambda path: {"title": "", "sections": []})
    body = b"%PDF-1.7\n% fake\n"
    structure, format_ = v2.body_structure(body, "nist-sp-800-38d")
    assert format_ == "docling"
    assert structure == {"title": "", "sections": []}
    assert (tmp_path / "pdf-cache" / "nist-sp-800-38d.pdf").read_bytes() == body


def test_markdown_source_keeps_headings_and_link_targets():
    body = (
        b"OpenSSL CHANGES\n===============\n\nIntro paragraph.\n\n"
        b"### Changes between 3.5 and 3.6\n\n"
        b"See [dynamic module](https://csrc.nist.gov/example.pdf) and\n"
        b"[https://support.apple.com/103272](https://support.apple.com/103272).\n\n"
        b"#### Fixes\n\nPlain text.\n"
    )
    structure, format_ = v2.body_structure(body, "openssl-changes")
    if structure is None or format_ != "markdown":
        # markdown-it приходит с extra `corpus`; без него разбор остаётся текстовым
        assert format_ == "txt"
        return
    flat = v2.flatten(structure["sections"])
    headings = [s["heading"] for s in structure["sections"]]
    assert headings == ["OpenSSL CHANGES", "Changes between 3.5 and 3.6", "Fixes"]
    assert "Fixes" in flat
    assert "https://csrc.nist.gov/example.pdf" in flat
    assert flat.count("https://support.apple.com/103272") == 1


def test_plain_text_draft_is_not_mistaken_for_markdown():
    body = b"Network Working Group\nInternet-Draft\n\n1.  Introduction\n\nThe text #3 is not a heading.\n"
    structure, format_ = v2.body_structure(body, "draft-ietf-tls-mlkem")
    assert format_ == "txt"
    assert structure is not None


def test_formula_fixes_repair_replace_and_drop(tmp_path):
    corpus = tmp_path / "corpus-v2.jsonl.gz"
    doc = {
        "id": "demo",
        "text": "\\frac { bad } keep \\begin{array} {",
        "chars": 0,
        "sections": [{"heading": "1", "blocks": [
            {"type": "formula", "latex": "\\frac { bad }"},
            {"type": "para", "text": "keep"},
            {"type": "formula", "latex": "\\begin{array} {"},
        ]}],
    }
    with gzip.open(corpus, "wt", encoding="utf-8") as handle:
        handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
    (tmp_path / "formula-fixes.json").write_text(json.dumps([
        {"doc": "demo", "old": "\\frac { bad }", "action": "replace", "new": "\\frac { good }"},
        {"doc": "demo", "old": "\\begin{array} {", "action": "drop"},
    ]), encoding="utf-8")

    assert v2.repair_formulas(corpus) == 2
    with gzip.open(corpus, "rt", encoding="utf-8") as handle:
        fixed = json.loads(handle.readline())
    blocks = fixed["sections"][0]["blocks"]
    assert [b.get("latex") or b.get("text") for b in blocks] == ["\\frac { good }", "keep"]
    assert "\\frac { good } keep" in fixed["text"]
    assert fixed["chars"] == len(fixed["text"])


def test_formula_fixes_already_applied():
    fixes_path = Path(__file__).resolve().parents[1] / "data/crypto-corpus/formula-fixes.json"
    corpus_path = fixes_path.with_name("corpus-v2.jsonl.gz")
    fixes = json.loads(fixes_path.read_text(encoding="utf-8"))
    latex = {}
    with gzip.open(corpus_path, "rt", encoding="utf-8") as handle:
        for line in handle:
            doc = json.loads(line)
            latex[doc["id"]] = [b.get("latex", "").strip()
                                for s in doc["sections"] for b in s["blocks"]
                                if b["type"] == "formula"]
    pending = [f for f in fixes
               if any(t.startswith(f["old"]) for t in latex.get(f["doc"], []))]
    assert pending == [], f"правки не применены к корпусу: {pending}"


def test_text_fixes_already_applied():
    fixes_path = Path(__file__).resolve().parents[1] / "data/crypto-corpus/text-fixes.json"
    corpus_path = fixes_path.with_name("corpus-v2.jsonl.gz")
    fixes = json.loads(fixes_path.read_text(encoding="utf-8"))
    with gzip.open(corpus_path, "rt", encoding="utf-8") as handle:
        corpus = {doc["id"]: doc for doc in map(json.loads, handle) if doc.get("id")}
    for fix in fixes:
        doc = corpus[fix["doc"]]
        text = doc["text"]
        blocks = [v2.block_text(b) for s in doc["sections"] for b in s["blocks"]]
        if "broken" in fix:
            assert fix["broken"] not in text, f"{fix['doc']}: разбор всё ещё сломан"
            assert fix["text"] in text, f"{fix['doc']}: нет {fix['text'][:40]!r}"
            assert fix["text"] in blocks, f"{fix['doc']}: блок не в разделе"
            continue
        if "replace" in fix:
            pending = [pair[0] for pair in fix["replace"] if pair[0] != pair[1]
                       and pair[0] in text]
            assert pending == [], f"{fix['doc']}: правки не применены: {pending}"
            continue
        for block in fix["blocks"]:
            assert block["text"] in text, f"{fix['doc']}: нет {block['text'][:40]!r}"
            assert block["text"] in blocks, f"{fix['doc']}: блок не в разделе"
    garbage = [b for b in blocks if b.startswith(") 0 ( ")]
    assert garbage == [], f"nist-fips-180-4: разбор снова сломан: {garbage[:2]}"
    assert "befa{4}{fa}{4}" not in text


def test_apply_text_fixes_is_idempotent_and_loud_on_drift(tmp_path):
    fixes = [{
        "doc": "d", "after": "Значения:", "count": 2, "expect_last": ") 0 ( 1 H",
        "until": "Дальше:",
        "blocks": [{"type": "para", "text": "H_0 = 01\nH_1 = 02"}],
    }]
    fixes_path = tmp_path / "text-fixes.json"
    fixes_path.write_text(json.dumps(fixes, ensure_ascii=False), encoding="utf-8")
    doc = {
        "id": "d",
        "text": "Значения:\n\n) 0 ( 0 H = 01\n\n) 0 ( 1 H = 02\n\nДальше: текст",
        "sections": [{"blocks": [
            {"type": "para", "text": "Значения:"},
            {"type": "para", "text": ") 0 ( 0 H = 01"},
            {"type": "para", "text": ") 0 ( 1 H = 02"},
            {"type": "para", "text": "Дальше: текст"},
        ]}],
    }
    assert v2.apply_text_fixes([doc], fixes_path) == 1
    assert doc["text"].startswith("Значения:\n\nH_0 = 01\nH_1 = 02\n\nДальше:")
    assert [v2.block_text(b) for b in doc["sections"][0]["blocks"]] == [
        "Значения:", "H_0 = 01\nH_1 = 02", "Дальше: текст"]
    assert v2.apply_text_fixes([doc], fixes_path) == 0

    drifted = {"id": "d", "text": "Значения:\n\nчто-то другое\n\nДальше:",
               "sections": [{"blocks": [{"type": "para", "text": "Значения:"},
                                        {"type": "para", "text": "что-то другое"}]}]}
    try:
        v2.apply_text_fixes([drifted], fixes_path)
    except RuntimeError as error:
        assert "text-fixes: d" in str(error)
    else:
        raise AssertionError("изменившийся разбор должен падать, а не проходить молча")


def test_normalize_latex_keeps_valid_latex():
    for latex in (
        "\\times _ { T _ { q } }",
        "x _ { a _ { b } }",
        "K C \\_ 1 \\_ U ^ { \\prime }",
        "c = m^e \\bmod n",
    ):
        assert v2.normalize_latex(latex) == latex


def test_formula_audit_ignores_escaped_braces_and_nested_scripts():
    import audit_corpus_formulas as formulas

    assert formulas.problem("\\{ a , b \\}") is None
    assert formulas.problem("\\times _ { T _ { q } }") is None
    assert formulas.problem("V ^ { \\prime }") is None
    assert formulas.problem("\\underbrace { \\, \\ the message") == "несбалансированные скобки"
    assert formulas.problem("s ^ { ^ { \\prime } }") == "двойная степень или индекс"


def test_html_structure_reads_headings():
    body = b"<html><body><h1>Intro</h1><p>Hello</p><h2>Detail</h2><p>More</p></body></html>"
    parsed = v2.html_structure(body)
    assert parsed is not None
    assert [s["heading"] for s in parsed["sections"]] == ["Intro", "Detail"]


def test_xref_without_text_keeps_derived_content():
    body = b"""<rfc><front><title>t</title></front><middle>
      <section><name>Intro</name>
        <t>RFC 8314 <xref derivedContent="RFC 8314" target="rfc8314"/> defines the minimum.</t>
        <ul><li><t><xref derivedContent="OLD:" target="x"/></t></li></ul>
      </section></middle></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    blocks = parsed["sections"][0]["blocks"]
    assert "RFC 8314 defines the minimum" in blocks[0]["text"]
    assert blocks[1]["items"] == ["OLD:"]


def test_plain_text_heading_with_single_space():
    body = b"""Header line

1. Introduction

   Body text.

4.6.1. Variants

   More text.
"""
    parsed = v2.txt_structure(body)
    assert parsed is not None
    headings = [s["heading"] for s in parsed["sections"] if s["heading"]]
    assert headings == ["1 Introduction", "4.6.1 Variants"]


def test_plain_text_hex_dump_is_artwork_not_headings():
    body = b"""Header line

1.  Certificate

   An annotated hex dump follows.

0000 30 82 02 b7  695: SEQUENCE
0004 30 82 02 77  631: . SEQUENCE    tbscertificate
0008 a0 03          3: . . [0]
0010 02 01          1: . . . INTEGER 2
                     : 02
0016 30 09          9: . . SEQUENCE

2.  Next section

   Body text.

1000 04   62: . . . .  OCTET STRING, encapsulates {
1002 30   60: . . . . .  SEQUENCE {
"""
    parsed = v2.txt_structure(body)
    assert parsed is not None
    headings = [s["heading"] for s in parsed["sections"] if s["heading"]]
    assert headings == ["1 Certificate", "2 Next section"]
    artwork = [b["text"] for s in parsed["sections"] for b in s["blocks"]
               if b["type"] == "artwork"]
    assert len(artwork) == 2
    assert artwork[0].splitlines()[0] == "0000 30 82 02 b7  695: SEQUENCE"
    assert "0004 30 82 02 77" in artwork[0] and ": 02" in artwork[0]
    assert artwork[1].startswith("1000 04   62:")


def test_rfc_xml_keeps_abstract_sourcecode_blockquote_and_references():
    body = b"""<rfc><front><title>Doc</title>
      <abstract><t>Short abstract about TLS.</t></abstract></front>
      <middle><section><name>Body</name>
        <sourcecode type="json">{"kty":"RSA","n":"0vx"}</sourcecode>
        <blockquote><t>Quoted guidance about keys.</t></blockquote>
      </section></middle>
      <back><references><name>References</name>
        <reference><title>RFC 8446</title></reference>
      </references></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    heads = [s["heading"] for s in parsed["sections"]]
    assert "Abstract" in heads and "References" in heads
    text = v2.flatten(parsed["sections"])
    assert '"kty":"RSA"' in text
    assert "Quoted guidance about keys." in text
    assert "RFC 8446" in text


def test_reference_entries_keep_series_year_and_author_attributes():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>S</name>
      <t>x</t></section></middle><back><references><name>References</name>
      <reference anchor="RFC2119">
        <front><title>Key words for use in RFCs</title>
          <author fullname="S. Bradner"/><date year="1997" month="March"/></front>
        <seriesInfo name="RFC" value="2119"/>
        <seriesInfo name="DOI" value="10.17487/RFC2119"/>
      </reference></references></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    entry = next(s for s in parsed["sections"] if s["heading"] == "References")["blocks"][0]["items"][0]
    for token in ("RFC 2119", "1997", "S. Bradner", "10.17487/RFC2119"):
        assert token in entry


def test_reference_authors_keep_initials_and_surname_without_fullname():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>S</name>
      <t>x</t></section></middle><back><references><name>References</name>
      <reference anchor="WEAKDH">
        <front><title>Imperfect Forward Secrecy</title>
          <author initials="D." surname="Adrian"><organization/></author>
          <author initials="K." surname="Bhargavan"><organization/></author>
        </front></reference></references></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    entry = next(s for s in parsed["sections"] if s["heading"] == "References")["blocks"][0]["items"][0]
    assert "D. Adrian" in entry and "K. Bhargavan" in entry


def test_nested_reference_groups_are_kept():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>S</name><t>x</t></section></middle>
      <back><references><name>References</name>
        <references><name>Normative References</name>
          <reference anchor="A"><front><title>Alpha</title><date year="2020"/></front>
            <seriesInfo name="RFC" value="1111"/></reference>
        </references>
      </references></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    section = next(s for s in parsed["sections"] if s["heading"] == "References")
    text = v2.flatten([section])
    assert "Normative References" in text and "RFC 1111" in text and "Alpha" in text


def test_referencegroup_entries_are_kept():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>S</name><t>x</t></section></middle>
      <back><references><name>References</name>
        <referencegroup anchor="BCP195"><name>BCP 195</name>
          <reference anchor="R"><front><title>Alpha</title>
            <author initials="A." surname="Bee"/></front>
            <seriesInfo name="RFC" value="2222"/></reference>
        </referencegroup>
      </references></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    section = next(s for s in parsed["sections"] if s["heading"] == "References")
    text = v2.flatten([section])
    for token in ("BCP 195", "Alpha", "A. Bee", "RFC 2222"):
        assert token in text


def test_bare_artset_keeps_every_artwork():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>S</name>
      <t>Struct:</t>
      <artset>
        <artwork type="svg"><svg><text>uint16 field</text></svg></artwork>
        <artwork type="ascii-art">+--------+\n| opaque |\n+--------+</artwork>
      </artset></section></middle></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    text = v2.flatten(parsed["sections"])
    assert "uint16 field" in text and "opaque" in text


def test_contact_affiliation_and_name_reach_the_corpus():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>S</name><t>x</t></section></middle>
      <back><section><name>Authors' Addresses</name>
        <contact fullname="Zhi Guan"><organization>Peking University</organization>
          <address><email>guan@pku.edu.cn</email></address></contact>
      </section></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    section = next(s for s in parsed["sections"] if s["heading"] == "Authors' Addresses")
    text = v2.flatten([section])
    for token in ("Zhi Guan", "Peking University", "guan@pku.edu.cn"):
        assert token in text


def test_author_addresses_reach_the_corpus():
    body = b"""<rfc><front><title>t</title>
      <author fullname="Daniel Kahn Gillmor"><organization>Crypto Nerd</organization>
        <address><postal><street>123 Main Avenue</street><city>Seattle</city>
          <code>98101</code><country>US</country></postal>
          <email>dkg@example.org</email></address></author>
      </front><middle><section><name>S</name><t>x</t></section></middle></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    section = next(s for s in parsed["sections"] if s["heading"] == "Authors' Addresses")
    text = v2.flatten([section])
    for token in ("Daniel Kahn Gillmor", "Crypto Nerd", "123 Main Avenue",
                  "Seattle", "98101", "dkg@example.org"):
        assert token in text


def test_v2_lists_texttables_asides_and_figure_notes_are_kept():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>S</name>
      <list style="symbols"><t>alpha item</t><t>beta item</t></list>
      <texttable title="Suites"><preamble>Before the table.</preamble>
        <ttcol>Cipher</ttcol><ttcol>Status</ttcol>
        <c>TLS_RSA_WITH_RC4_128_SHA</c><c>deprecated</c>
        <c>TLS_AES_128_GCM_SHA256</c><c>current</c>
        <postamble>After the table.</postamble></texttable>
      <figure><preamble>Figure lead-in.</preamble>
        <artwork>key ----&gt; cert</artwork>
        <postamble>Figure follow-up.</postamble></figure>
      <aside><t>Implementation note.</t></aside>
      </section></middle></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    text = v2.flatten([next(s for s in parsed["sections"] if s["heading"] == "S")])
    for token in ("alpha item", "beta item", "TLS_RSA_WITH_RC4_128_SHA",
                  "TLS_AES_128_GCM_SHA256", "Before the table.", "After the table.",
                  "Figure lead-in.", "Figure follow-up.", "Implementation note."):
        assert token in text


def test_references_inside_a_body_section_are_kept():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>Updates</name>
      <t>Body text.</t>
      <references><name>Normative References</name>
        <reference anchor="RFC8314"><front><title>Cleartext Considered Obsolete</title>
          <date year="2018"/></front><seriesInfo name="RFC" value="8314"/></reference>
      </references></section></middle></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    text = v2.flatten(parsed["sections"])
    assert "Normative References" in text and "RFC 8314" in text
    assert "Cleartext Considered Obsolete" in text


def test_html_text_above_the_first_heading_is_kept():
    body = b"""<html><head><title>PQC page</title><style>body{color:red}</style></head>
      <body><p>Lede paragraph before any heading.</p>
      <h1>Standards</h1><p>FIPS 203 and FIPS 204.</p>
      <p>Footer note after the last heading.</p></body></html>"""
    parsed = v2.html_structure(body)
    assert parsed is not None
    sections = parsed["sections"]
    assert sections[0]["blocks"][0]["text"] == "Lede paragraph before any heading."
    text = v2.flatten(sections)
    assert "FIPS 203 and FIPS 204." in text
    assert "Footer note after the last heading." in text
    assert "color:red" not in text


def test_audit_compares_html_pages_by_visible_text():
    import audit_crypto_corpus as audit

    page = ('<html><head><style>.nav{display:none}</style>'
            '<script>var config={themeClass:"dark"};</script></head>'
            '<body><h1>PQC</h1><p>NIST published FIPS 203.</p></body></html>')
    text = audit.visible_html(page)
    assert "FIPS 203" in text
    assert "themeClass" not in text and "display:none" not in text
    plain = "already plain text"
    assert audit.visible_html(plain) == plain


def test_blockquote_carrying_its_own_text_is_kept():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>Updates</name>
      <t>OLD:</t>
      <blockquote>As soon as practicable, MSPs <bcp14>SHOULD</bcp14> transition to TLS 1.2.</blockquote>
      </section></middle></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    text = v2.flatten(parsed["sections"])
    assert "MSPs SHOULD transition to TLS 1.2." in text


def test_reference_url_from_the_target_attribute_is_kept():
    body = b"""<rfc><front><title>t</title></front><back><references><name>References</name>
      <reference anchor="GBT.32907-2016"
        target="http://www.gmbz.org.cn/upload/2018-04-04/1522788048733065051.pdf">
        <front><title>SM4 block cipher algorithm</title><date year="2017"/></front>
      </reference></references></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    text = v2.flatten(parsed["sections"])
    assert "1522788048733065051.pdf" in text


def test_audit_ignores_html_comments_entities_and_scripts():
    import audit_crypto_corpus as audit

    page = ("<html><body><p>Live text&nbsp;here</p>"
            "<!-- hidden note: NIST IR 8545 -->"
            "<script>var x = 'not content';</script></body></html>")
    text = audit.visible_html(page)
    assert "Live text" in text and "8545" not in text
    assert "&nbsp;" not in text and "not content" not in text


def test_contact_fullname_attribute_is_kept_in_paragraph():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>Acknowledgements</name>
      <t>The following individuals also contributed:
        <contact fullname="Aaron Parecki"/>, <contact fullname="Robert Sparks"/>.</t>
      </section></middle></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    text = v2.flatten(parsed["sections"])
    assert "Aaron Parecki" in text and "Robert Sparks" in text


def test_reference_month_attribute_is_kept():
    body = b"""<rfc><front><title>t</title></front><back><references><name>References</name>
      <reference anchor="W3C.DID"><front><title>Decentralized Identifiers</title>
        <date month="August" year="2021"/></front>
        <seriesInfo name="W3C" value="PR-did-core"/></reference>
      </references></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    assert "August 2021" in v2.flatten(parsed["sections"])


def test_rebuild_without_topic_lexicon_keeps_topics_from_corpus(monkeypatch):
    """Удалённая пересборка без collect_crypto_corpus.py не должна обнулять темы."""
    old = {"id": "rfc-9999", "kind": "rfc", "title": "t", "text": "x", "topics": ["rsa", "sha2"]}
    doc = {"id": "rfc-9999", "kind": "rfc", "title": "t", "text": "y"}
    monkeypatch.setattr(v2, "TOPICS_AVAILABLE", False)
    v2.assign_topics(doc, old)
    assert doc["topics"] == ["rsa", "sha2"]
    fresh = {"id": "rfc-9998", "kind": "rfc", "title": "t", "text": "y"}
    v2.assign_topics(fresh)
    assert fresh["topics"] == []


def test_nested_postal_lines_and_free_text_address_survive():
    body = b"""<rfc><front><title>t</title></front><middle><section><name>S</name><t>x</t></section></middle>
      <back><section><name>Authors' Addresses</name>
        <address><postal><street>1 Main St</street><city>Springfield</city>
          <postalLine>Attn: lab</postalLine><country>US</country></postal>
          <phone>+1 555</phone></address>
        <address><postal>Free text address line</postal></address>
      </section></back></rfc>"""
    parsed = v2.rfc_structure(body)
    assert parsed is not None
    section = next(s for s in parsed["sections"] if s["heading"] == "Authors' Addresses")
    text = v2.flatten([section])
    for token in ("1 Main St", "Attn: lab", "US", "Free text address line"):
        assert token in text


def test_repair_drops_empty_formula_blocks(tmp_path):
    """Docling выдаёт пустые `formula` на линейках и колонтитулах — такие блоки удаляются."""
    doc = {
        "id": "nist-sp-800-38a", "kind": "standard", "title": "t",
        "text": "ECB mode C = E_K(P) .",
        "sections": [{"level": 1, "heading": "", "blocks": [
            {"type": "para", "text": "ECB mode"},
            {"type": "formula", "latex": ""},
            {"type": "formula", "latex": "C = E_K(P)"},
            {"type": "formula", "latex": "   "},
        ]}],
    }
    path = tmp_path / "corpus-v2.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
    changed = v2.repair_formulas(path)
    assert changed == 2
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        after = json.loads(handle.readline())
    blocks = after["sections"][0]["blocks"]
    assert [b["type"] for b in blocks] == ["para", "formula"]
    assert blocks[1]["latex"] == "C = E_K(P)"
    assert after["formulas"] == 1
    assert not (tmp_path / "corpus-v2.jsonl.gz.tmp").exists()


def test_strip_furniture_keeps_a_long_pdf_paragraph():
    """Текст PDF без пустых строк — один абзац; шапка в его начале не должна его убивать."""
    import audit_crypto_corpus as audit

    body = ("All rights reserved. " + "This publication specifies how AES modes "
            "are used in practice and which parameters are acceptable. " * 20)
    assert audit.strip_furniture(body).startswith("All rights reserved.")
    boiler = "All rights reserved.\n\nStatus of this memo\n\nReal text here."
    assert "Real text here." in audit.strip_furniture(boiler)
    assert "Status of this memo" not in audit.strip_furniture(boiler)

    single = ("Table of Contents\n1.1 Scope .... 3\n" + "Body sentence about AES modes. " * 40)
    stripped = audit.strip_furniture(single)
    assert stripped.startswith("Body sentence about AES modes.")
    assert "Table of Contents" not in stripped and ".... 3" not in stripped


SEARCH_PAGE = """<html><body>
<div class="mb-4"><a title="2026/3166" class="paperlink" href="/2026/3166">2026/3166</a>
<strong>One for One: Key Recovery</strong></div>
<div class="mb-4"><a title="2026/3102" class="paperlink" href="/2026/3102">2026/3102</a>
<strong>Fault Attacks on &amp; RSA</strong></div></body></html>"""

PAPER_PAGE = """<html><head>
<meta name="citation_title" content="Nonce reuse in ECDSA">
<meta name="citation_author" content="Ada Lovelace">
<meta name="citation_author" content="Alan Turing">
<meta name="citation_date" content="2026-11-30">
</head><body>
<h5 class="mt-3">Abstract</h5>
<p style="white-space: pre-wrap;">Reusing the nonce lets an attacker recover the
private key from two signatures, over the same curve, with linear algebra.</p>
<dt>Primary Category</dt>
<dd>Attacks and cryptanalysis</dd>
<dd class="keywords"><a class="keyword" href="/search?q=ECDSA">ECDSA</a>
<a class="keyword" href="/search?q=nonce">nonce reuse</a></dd>
</body></html>"""


def test_eprint_search_page_gives_paper_ids_and_titles():
    """Страница поиска ePrint: из неё берутся номера статей и заголовки —
    без этого слой молча собирает ноль документов."""
    import collect_crypto_extra as extra

    assert extra.parse_search(SEARCH_PAGE) == [
        ("2026/3166", "One for One: Key Recovery"),
        ("2026/3102", "Fault Attacks on & RSA")]


def test_eprint_paper_becomes_a_corpus_document_with_authors():
    import collect_crypto_extra as extra

    paper = extra.parse_paper(PAPER_PAGE)
    assert paper["authors"] == ["Ada Lovelace", "Alan Turing"]
    assert paper["category"] == "Attacks and cryptanalysis"
    assert paper["keywords"] == ["ECDSA", "nonce reuse"]
    paper["id"] = "2026/3102"
    row = {"id": "eprint-2026-3102", "kind": "paper", "source": "iacr-eprint",
           "title": paper["title"], "url": "https://eprint.iacr.org/2026/3102",
           "authors": paper["authors"], "keywords": paper["keywords"]}
    doc = v2.document(row, extra.paper_html(paper), row["url"])
    assert doc["status"] == "ok"
    assert doc["kind"] == "paper" and doc["source"] == "iacr-eprint"
    assert "Reusing the nonce" in doc["text"]
    assert doc["authors"] == ["Ada Lovelace", "Alan Turing"]
    assert doc["keywords"] == ["ECDSA", "nonce reuse"]


def test_ghsa_document_names_severity_and_affected_ranges():
    import collect_crypto_extra as extra

    entry = {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2024-0001",
        "summary": "openssl: heap overflow while parsing a certificate",
        "severity": "high", "published_at": "2024-03-01T00:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
        "description": "A malformed certificate can make the parser write past the "
                       "end of the buffer, which an attacker can use to crash the "
                       "process or, in some builds, to run code.",
        "cvss": {"score": 7.5, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N"},
        "vulnerabilities": [{"package": {"ecosystem": "crates.io", "name": "openssl"},
                             "vulnerable_version_range": "< 0.10.56"}],
    }
    row = {"id": "ghsa-aaaa-bbbb-cccc", "kind": "advisory", "source": "github",
           "title": entry["summary"], "url": entry["html_url"]}
    doc = v2.document(row, extra.ghsa_document(entry), entry["html_url"])
    assert doc["kind"] == "advisory"
    assert "severity: high" in doc["text"]
    assert "CVE-2024-0001" in doc["text"]
    assert "crates.io/openssl < 0.10.56" in doc["text"]
    assert "heap overflow" in doc["text"]


def test_update_index_appends_new_rows_and_leaves_known_ones(tmp_path):
    """index.csv — оглавление сборки: докачанные документы должны попасть в него,
    а уже собранные строки — остаться как были."""
    import collect_crypto_extra as extra

    path = tmp_path / "index.csv"
    path.write_text("id,kind,source,title,url,chars,topics\n"
                    "rfc-8446,rfc,rfc-editor,TLS 1.3,https://example.org/8446,100,certificate\n",
                    encoding="utf-8")
    rows = [
        {"id": "eprint-2026-3102", "kind": "paper", "source": "iacr-eprint",
         "title": "Nonce reuse in ECDSA", "url": "https://eprint.iacr.org/2026/3102",
         "chars": 900, "topics": ["signature", "ecdsa"]},
        {"id": "rfc-8446", "kind": "rfc", "source": "rfc-editor",
         "title": "другое имя", "url": "https://example.org/8446", "chars": 1, "topics": []},
    ]
    assert extra.update_index(path, rows) == 1
    with path.open(newline="", encoding="utf-8") as handle:
        written = list(csv.DictReader(handle))
    assert [r["id"] for r in written] == ["rfc-8446", "eprint-2026-3102"]
    assert written[0]["title"] == "TLS 1.3"
    assert written[1]["topics"] == "signature,ecdsa"
    assert written[1]["chars"] == "900"



def test_machine_download_reads_past_the_truncated_file_api(monkeypatch):
    """Файловый API отдаёт не больше 256 КиБ: страница молча обрезалась до
    262 144 байт и в корпус попадал хвост без конца. Остаток дочитывается
    кусками через exec."""
    import base64
    import re

    import collect_crypto_extra as extra

    body = bytes(range(256)) * 3000  # 768 000 байт, больше лимита API
    served = body[:262_144]

    class Response:
        def __init__(self, payload):
            self.payload = payload

        def read(self):
            return self.payload

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout=None):
        envelope = {"contentBase64": base64.b64encode(served).decode()}
        return Response(json.dumps(envelope).encode())

    machine = extra.Machine(name="m", token="t")
    machine._id = "m"

    def fake_exec(cmd, timeout=300):
        if cmd.startswith("stat -c %s"):
            return f"{len(body)}\n"
        match = re.fullmatch(r"tail -c \+(\d+) \S+ \| head -c (\d+) \| base64 -w0", cmd)
        assert match, cmd
        start = int(match.group(1)) - 1
        count = int(match.group(2))
        return base64.b64encode(body[start:start + count]).decode()

    monkeypatch.setattr(machine, "exec", fake_exec)
    monkeypatch.setattr(extra.urllib.request, "urlopen", fake_urlopen)

    assert machine.download("/tmp/page.html") == body
