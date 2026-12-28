import re
import zlib

import pytest

from pqreadiness import registry
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.pdf import FontError, find_default_font, load_font, render
from pqreadiness.pdf.fonts import build_pdf, encode_text, wrap_text
from pqreadiness.pdf.fonts import ContentStream
from pqreadiness.score import score


@pytest.fixture(scope="module")
def font():
    path = find_default_font()
    assert path is not None, "no TrueType font with Cyrillic coverage installed"
    return load_font(path)


@pytest.fixture
def result() -> ScanResult:
    scan = ScanResult(scanned_files=1)
    scan.add(CryptoAsset(registry.lookup("md5"), "source", "a.py", 1, "hashlib.md5()"))
    scan.add(CryptoAsset(registry.parameterized("rsa", 2048, "RSA-2048"), "source", "b.py", 4, "RSA 2048"))
    return scan


def test_pdf_structure(result):
    pdf = render(result, score(result), target="demo", font_path=None)
    assert pdf.startswith(b"%PDF-1.7")
    assert pdf.rstrip().endswith(b"%%EOF")

    match = re.search(rb"startxref\s+(\d+)\s+%%EOF", pdf)
    assert match is not None
    offset = int(match.group(1))
    assert pdf[offset:offset + 4] == b"xref"


def test_xref_entries_point_at_objects(result):
    pdf = render(result, score(result), target="demo", font_path=None)
    objects = re.findall(rb"(?:^|\n)(\d+) 0 obj", pdf)
    match = re.search(rb"startxref\s+(\d+)\s+%%EOF", pdf)
    assert match is not None
    xref = pdf[int(match.group(1)):]
    header = re.match(rb"xref\s+0 (\d+)", xref)
    assert header is not None
    count = int(header.group(1))
    assert count == len(objects) + 1
    entries = re.findall(rb"(\d{10}) 00000 n", xref)
    assert len(entries) == len(objects)
    for number, entry in enumerate(entries, start=1):
        offset = int(entry)
        assert pdf[offset:].startswith(f"{number} 0 obj".encode())


def test_font_covers_cyrillic(font):
    for char in "Готовность к постквантовой миграции":
        assert ord(char) in font.cmap, char
    assert font.cmap[ord("A")] > 0


def test_encode_text_has_no_missing_glyphs(font):
    encoded = encode_text("Оценка 32.0 из 100", font)
    assert len(encoded) == 4 * len("Оценка 32.0 из 100")
    codes = [encoded[i:i + 4] for i in range(0, len(encoded), 4)]
    assert all(code != "0000" for code in codes)


def test_tounicode_maps_glyph_back_to_unicode(font):
    page = ContentStream()
    page.text("F1", 10.0, 50.0, 700.0, encode_text("Г", font))
    pdf = build_pdf([page], font, (595, 842), used_chars={ord("Г")})
    assert b"beginbfchar" in pdf
    assert f"<{font.cmap[ord('Г')]:04X}> <0413>".encode() in pdf


def test_embedding_roundtrips_through_zlib(font):
    page = ContentStream()
    page.text("F1", 10.0, 50.0, 700.0, encode_text("A", font))
    pdf = build_pdf([page], font, (595, 842), used_chars={ord("A")})
    match = re.search(rb"/Length1 (\d+)", pdf)
    assert match is not None
    assert int(match.group(1)) == len(font.data)


def test_wrap_text_respects_width(font):
    text = "Готовность к постквантовой миграции требует инвентаризации криптографии"
    lines = wrap_text(font, text, 9.0, 120.0)
    assert len(lines) > 1
    from pqreadiness.pdf.fonts import text_width
    assert all(text_width(font, line, 9.0) <= 120.0 for line in lines)
    assert " ".join(lines).split() == text.split()


def test_wrap_text_breaks_a_token_longer_than_the_column(font):
    from pqreadiness.pdf.fonts import text_width
    token = "https://example.org/" + "x" * 120
    lines = wrap_text(font, "см. " + token, 8.0, 200.0)
    assert len(lines) > 1
    assert all(text_width(font, line, 8.0) <= 200.0 for line in lines)
    assert "".join(lines).replace(" ", "") == "см." + token


def test_missing_font_table_raises_font_error(tmp_path):
    broken = tmp_path / "broken.ttf"
    broken.write_bytes(b"\x00\x01\x00\x00garbage")
    with pytest.raises(FontError):
        load_font(broken)


def test_render_reports_missing_font(tmp_path):
    with pytest.raises((FontError, FileNotFoundError)):
        render(ScanResult(), score(ScanResult()), target="x", font_path=tmp_path / "nope.ttf")


def test_grade_badge_box_covers_its_glyph(result):
    import re
    import zlib

    pdf = render(result, score(result), target="demo", font_path=None)
    content = b""
    for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            decoded = zlib.decompress(chunk)
        except zlib.error:
            continue
        if b"BT /F1 22.00 Tf" in decoded:
            content = decoded
            break
    rect = re.search(rb"([\d.]+) ([\d.]+) 40\.00 34\.00 re f", content)
    text = re.search(rb"BT /F1 22\.00 Tf ([\d.]+) ([\d.]+) Td", content)
    assert rect is not None and text is not None
    box_bottom, glyph_baseline = float(rect.group(2)), float(text.group(2))
    assert box_bottom < glyph_baseline < box_bottom + 34


def test_pdf_has_a_grades_page(result, font):
    """Отдельный лист с расшифровкой A–F: буквы в сводке должны быть объяснены."""
    import re
    import zlib

    report = score(result)
    pdf = render(result, report, target="demo", font_path=None)
    pages = pdf.count(b"/Type /Page")
    assert pages >= 2
    content = b""
    for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            content += zlib.decompress(chunk)
        except zlib.error:
            continue
    for text in ("Градации оценки", "Риск сегодня", "PQ-готовность",
                 "85–100", f"{report.grade} ({report.score} из 100)"):
        assert encode_text(text, font).encode() in content


def test_pdf_has_the_threat_model_section(result, font):
    """Модель угроз есть в PDF и исчезает из отчёта bug-bounty профиля."""
    import re
    import zlib

    def content_of(pdf: bytes) -> bytes:
        text = b""
        for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
            try:
                text += zlib.decompress(chunk)
            except zlib.error:
                continue
        return text

    content = content_of(render(result, score(result), target="demo", font_path=None))
    for text in ("Модель угроз", "Защищаемые активы", "Ограничения"):
        assert encode_text(text, font).encode() in content

    order = [content.find(encode_text(text, font).encode())
             for text in ("Модель угроз", "План миграции", "Проблемные места")]
    assert -1 not in order
    assert order == sorted(order), "модель угроз идёт до плана миграции, как в md и html"

    bounty = content_of(render(result, score(result, profile="bounty"), target="demo",
                               font_path=None))
    assert encode_text("Модель угроз", font).encode() not in bounty


def test_pdf_prints_the_standard_citation(result, font):
    """Рядом с находкой в PDF стоит та же цитата, что в markdown и html."""
    from pqreadiness.corpus import citation_for

    citation = citation_for("MD5")
    assert citation is not None, "без индекса цитат проверять нечего"

    pdf = render(result, score(result), target="demo", font_path=None)
    content = b""
    for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            content += zlib.decompress(chunk)
        except zlib.error:
            continue
    assert encode_text("Первоисточник: «", font).encode() in content
    assert encode_text(citation.label(), font).encode() in content


def test_long_table_row_moves_to_a_new_page_instead_of_the_footer(font):
    from pqreadiness.pdf.document import LINE, MARGIN, Document

    doc = Document(font)
    doc.y = MARGIN + 40
    doc.table_row("код", "src/proof.rs", "BN254", "high",
                  "No drop-in PQ replacement: " + "a pairing curve lives inside the scheme " * 40)

    assert len(doc.pages) == 2, "a 6-line row near the bottom must start a new page"
    assert not doc.pages[0].ops, "the row must not be split: cells on one page, replacement on the next"
    baselines = [float(op.split(" Td ")[0].split()[-1]) for op in doc.pages[1].ops if " Td " in op]
    assert baselines and min(baselines) >= MARGIN
    assert doc.y >= MARGIN + 24 - LINE


def test_pdf_carries_the_generated_test_results(result, font):
    """Результаты §7.5 попадают в PDF тем же текстом, что в md и html, и стоят между
    моделью угроз и планом миграции."""
    result.assets[0].validation = [{
        "id": "t-db9a793255d7", "file": "a.py", "line": 1,
        "hypothesis": "значение nonce/IV одинаково при двух вызовах",
        "outcome": "reproduced", "status": "confirmed",
    }]
    pdf = render(result, score(result), target="demo", font_path=None)
    content = b""
    for chunk in re.findall(rb"stream\r?\n(.*?)endstream", pdf, re.S):
        try:
            content += zlib.decompress(chunk)
        except zlib.error:
            continue
    for text in ("Проверяющие тесты", "t-db9a793255d7", "дефект воспроизведён"):
        assert encode_text(text, font).encode() in content
    order = [content.find(encode_text(text, font).encode())
             for text in ("Модель угроз", "Проверяющие тесты", "План миграции")]
    assert -1 not in order
    assert order == sorted(order)
