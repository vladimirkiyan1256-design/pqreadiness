from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from pathlib import Path


class FontError(RuntimeError):
    pass


@dataclass
class TableRecord:
    tag: str
    offset: int
    length: int


@dataclass
class TtfFont:
    data: bytes
    tables: dict[str, TableRecord]
    units_per_em: int
    ascent: int
    descent: int
    bbox: tuple[int, int, int, int]
    cmap: dict[int, int]
    advance_widths: dict[int, int]
    default_width: int
    cap_height: int

    @property
    def scale(self) -> float:
        return 1000.0 / self.units_per_em


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from(">H", data, offset)[0]


def _s16(data: bytes, offset: int) -> int:
    return struct.unpack_from(">h", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def _parse_tables(data: bytes) -> dict[str, TableRecord]:
    if len(data) < 12:
        raise FontError("font file is too short")
    tag = data[:4]
    if tag not in (b"\x00\x01\x00\x00", b"true", b"OTTO"):
        raise FontError("only TrueType outlines are supported")
    num_tables = _u16(data, 4)
    tables: dict[str, TableRecord] = {}
    for index in range(num_tables):
        base = 12 + index * 16
        name = data[base:base + 4].decode("latin-1")
        offset = _u32(data, base + 8)
        length = _u32(data, base + 12)
        if offset + length > len(data):
            raise FontError(f"table {name} exceeds file size")
        tables[name] = TableRecord(name, offset, length)
    return tables


def _cmap_format_4(data: bytes, base: int) -> dict[int, int]:
    seg_x2 = _u16(data, base + 6)
    segments = seg_x2 // 2
    end_base = base + 14
    start_base = end_base + seg_x2 + 2
    delta_base = start_base + seg_x2
    range_base = delta_base + seg_x2
    mapping: dict[int, int] = {}
    for index in range(segments):
        end = _u16(data, end_base + index * 2)
        start = _u16(data, start_base + index * 2)
        delta = _s16(data, delta_base + index * 2)
        range_offset = _u16(data, range_base + index * 2)
        if start == 0xFFFF:
            continue
        for code in range(start, min(end, 0xFFFE) + 1):
            if range_offset == 0:
                glyph = (code + delta) & 0xFFFF
            else:
                addr = range_base + index * 2 + range_offset + (code - start) * 2
                if addr + 2 > len(data):
                    continue
                glyph = _u16(data, addr)
                if glyph:
                    glyph = (glyph + delta) & 0xFFFF
            if glyph:
                mapping[code] = glyph
    return mapping


def _cmap_format_12(data: bytes, base: int) -> dict[int, int]:
    groups = _u32(data, base + 12)
    mapping: dict[int, int] = {}
    for index in range(groups):
        addr = base + 16 + index * 12
        start = _u32(data, addr)
        end = _u32(data, addr + 4)
        start_glyph = _u32(data, addr + 8)
        for code in range(start, min(end, 0xFFFF) + 1):
            mapping[code] = start_glyph + (code - start)
    return mapping


_CMAP_PARSERS = {4: _cmap_format_4, 12: _cmap_format_12}


def _parse_cmap(data: bytes, record: TableRecord) -> dict[int, int]:
    base = record.offset
    count = _u16(data, base + 2)
    subtables: list[int] = []
    for index in range(count):
        platform = _u16(data, base + 4 + index * 8)
        encoding = _u16(data, base + 6 + index * 8)
        offset = _u32(data, base + 8 + index * 8)
        if platform == 0 or (platform == 3 and encoding in (1, 10)):
            subtables.append(base + offset)
    if not subtables:
        raise FontError("no Unicode cmap subtable")
    subtables.sort(key=lambda sub: -_u16(data, sub))
    seen: list[int] = []
    for subtable in subtables:
        fmt = _u16(data, subtable)
        parser = _CMAP_PARSERS.get(fmt)
        if parser is None:
            seen.append(fmt)
            continue
        mapping = parser(data, subtable)
        if mapping:
            return mapping
        seen.append(fmt)
    raise FontError(f"unsupported cmap format {seen}")


def _parse_widths(data: bytes, hhea: TableRecord, hmtx: TableRecord, num_glyphs: int) -> tuple[dict[int, int], int]:
    num_hmetrics = _u16(data, hhea.offset + 34)
    widths: dict[int, int] = {}
    last = 0
    for index in range(min(num_hmetrics, num_glyphs)):
        last = _u16(data, hmtx.offset + index * 4)
        widths[index] = last
    return widths, last


def load_font(path: str | Path) -> TtfFont:
    data = Path(path).read_bytes()
    tables = _parse_tables(data)
    for required in ("head", "hhea", "maxp", "cmap", "hmtx"):
        if required not in tables:
            raise FontError(f"missing {required} table")
    head = tables["head"]
    units_per_em = _u16(data, head.offset + 18)
    bbox = (
        _s16(data, head.offset + 36),
        _s16(data, head.offset + 38),
        _s16(data, head.offset + 40),
        _s16(data, head.offset + 42),
    )
    hhea = tables["hhea"]
    ascent = _s16(data, hhea.offset + 4)
    descent = _s16(data, hhea.offset + 6)
    num_glyphs = _u16(data, tables["maxp"].offset + 4)
    cmap = _parse_cmap(data, tables["cmap"])
    widths, default_width = _parse_widths(data, hhea, tables["hmtx"], num_glyphs)
    return TtfFont(
        data=data,
        tables=tables,
        units_per_em=units_per_em,
        ascent=ascent,
        descent=descent,
        bbox=bbox,
        cmap=cmap,
        advance_widths=widths,
        default_width=default_width,
        cap_height=int(ascent * 0.72),
    )


def text_width(font: TtfFont, text: str, size: float) -> float:
    total = 0
    for char in text:
        glyph = font.cmap.get(ord(char), 0)
        total += font.advance_widths.get(glyph, font.default_width)
    return total * font.scale * size / 1000.0


def _hard_split(font: TtfFont, word: str, size: float, max_width: float) -> list[str]:
    """Break a word that is wider than the column into character chunks."""
    if text_width(font, word, size) <= max_width:
        return [word]
    chunks: list[str] = []
    current = ""
    for char in word:
        candidate = current + char
        if current and text_width(font, candidate, size) > max_width:
            chunks.append(current)
            current = char
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


def wrap_text(font: TtfFont, text: str, size: float, max_width: float) -> list[str]:
    words: list[str] = []
    for word in text.split():
        words.extend(_hard_split(font, word, size, max_width))
    if not words:
        return [""]
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        candidate = f"{current} {word}"
        if text_width(font, candidate, size) <= max_width:
            current = candidate
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


class ContentStream:
    def __init__(self) -> None:
        self.ops: list[str] = []

    def text(self, font_ref: str, size: float, x: float, y: float, hex_glyphs: str) -> None:
        self.ops.append(f"BT /{font_ref} {size:.2f} Tf {x:.2f} {y:.2f} Td <{hex_glyphs}> Tj ET")

    def rect(self, x: float, y: float, w: float, h: float, gray: float) -> None:
        self.ops.append(f"{gray:.3f} g {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def line(self, x1: float, y1: float, x2: float, y2: float, width: float = 0.5) -> None:
        self.ops.append(f"0 g {width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    def color(self, rgb: tuple[float, float, float]) -> None:
        self.ops.append(f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg")

    def fill_rect(self, x: float, y: float, w: float, h: float, rgb: tuple[float, float, float]) -> None:
        self.color(rgb)
        self.ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")
        self.ops.append("0 0 0 rg")

    def to_bytes(self) -> bytes:
        return "\n".join(self.ops).encode("latin-1", errors="replace")


def _hex(text: str) -> bytes:
    return text.encode("utf-16-be").hex().encode("ascii")


def build_pdf(pages: list[ContentStream], font: TtfFont, page_size: tuple[float, float],
              used_chars: set[int] | None = None) -> bytes:
    objects: list[bytes] = []

    def add(payload: bytes) -> int:
        objects.append(payload)
        return len(objects)

    width, height = page_size
    if used_chars is None:
        used_chars = set()
        for page in pages:
            for op in page.ops:
                for char in op:
                    used_chars.add(ord(char))
    codes = sorted(code for code in used_chars if code > 31 and code in font.cmap)
    glyph_ids = sorted({font.cmap[code] for code in codes})

    font_file = zlib.compress(font.data)
    font_file_ref = add(b"<< /Length %d /Length1 %d /Filter /FlateDecode >>\nstream\n"
                        % (len(font_file), len(font.data)) + font_file + b"\nendstream")
    descriptor_ref = add(
        ("<< /Type /FontDescriptor /FontName /Embedded /Flags 4 "
         f"/FontBBox [{font.bbox[0]} {font.bbox[1]} {font.bbox[2]} {font.bbox[3]}] "
         f"/ItalicAngle 0 /Ascent {font.ascent} /Descent {font.descent} "
         f"/CapHeight {font.cap_height} /StemV 80 /FontFile2 {font_file_ref} 0 R >>").encode()
    )

    w_entries = " ".join(
        f"{gid} [{font.advance_widths.get(gid, font.default_width) * font.scale:.0f}]"
        for gid in glyph_ids
    )
    widths_ref = add(f"[{w_entries}]".encode())

    descendants_ref = add(
        ("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Embedded "
         "/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
         f"/FontDescriptor {descriptor_ref} 0 R /W {widths_ref} 0 R "
         f"/DW {int(font.default_width * font.scale)} /CIDToGIDMap /Identity >>").encode()
    )

    entries = []
    for gid in glyph_ids:
        source = next((code for code in codes if font.cmap.get(code) == gid), None)
        entries.append(f"<{gid:04X}> <{source:04X}>" if source is not None else f"<{gid:04X}> <0000>")
    def blocks(entries: list[str], size: int = 100) -> str:
        parts = []
        for start in range(0, len(entries), size):
            chunk = entries[start:start + size]
            parts.append(f"{len(chunk)} beginbfchar\n" + "\n".join(chunk) + "\nendbfchar")
        return "\n".join(parts)

    cmap_body = (
        "/CIDInit /ProcSet findresource begin\n"
        "12 dict begin\nbegincmap\n"
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        "/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n"
        "1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n"
        + blocks(entries) + "\n"
        "endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend"
    )
    tounicode_ref = add(f"<< /Length {len(cmap_body)} >>\nstream\n{cmap_body}\nendstream".encode())

    font_ref = add(
        ("<< /Type /Font /Subtype /Type0 /BaseFont /Embedded-Identity-H /Encoding /Identity-H "
         f"/DescendantFonts [{descendants_ref} 0 R] /ToUnicode {tounicode_ref} 0 R >>").encode()
    )

    content_refs = []
    for page in pages:
        compressed = zlib.compress(page.to_bytes())
        content_refs.append(
            add(f"<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode()
                + compressed + b"\nendstream")
        )

    pages_index_ref = len(objects) + 1 + len(content_refs)
    page_refs = []
    for content_ref in content_refs:
        page_refs.append(add(
            ("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] "
             "/Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>"
             % (pages_index_ref, width, height, font_ref, content_ref)).encode()
        ))

    kids = " ".join(f"{ref} 0 R" for ref in page_refs)
    pages_ref = add(f"<< /Type /Pages /Count {len(page_refs)} /Kids [{kids}] >>".encode())
    if pages_ref != pages_index_ref:
        raise RuntimeError("page tree reference mismatch")
    catalog_ref = add(f"<< /Type /Catalog /Pages {pages_ref} 0 R >>".encode())

    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for index, payload in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode() + payload + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_ref} 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n").encode()
    return bytes(out)


def encode_text(text: str, font: TtfFont) -> str:
    """Map unicode text to Identity-H codes using the font's cmap."""
    return "".join(f"{font.cmap.get(ord(char), 0):04X}" for char in text)


FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/Library/Fonts/Arial.ttf",
)


def find_default_font() -> Path | None:
    for candidate in FONT_CANDIDATES:
        path = Path(candidate)
        if path.exists():
            return path
    return None
