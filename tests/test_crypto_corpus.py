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


def test_html_structure_reads_headings():
    body = b"<html><body><h1>Intro</h1><p>Hello</p><h2>Detail</h2><p>More</p></body></html>"
    parsed = v2.html_structure(body)
    assert parsed is not None
    assert [s["heading"] for s in parsed["sections"]] == ["Intro", "Detail"]
