from __future__ import annotations

from pathlib import Path

from ..models import ScanResult
from ..score import ScoreReport
from .document import render_pdf
from .fonts import FontError, TtfFont, find_default_font, load_font


def render(result: ScanResult, report: ScoreReport, *, target: str,
           font_path: str | Path | None = None, context: list | None = None,
           compliance: bool = False, scope=None, changes=None,
           timestamp: str | None = None, cards=None, sections=None) -> bytes:
    path = Path(font_path) if font_path else find_default_font()
    if path is None:
        raise FontError("no TrueType font with Cyrillic coverage found; pass --pdf-font")
    return render_pdf(result, report, target=target, font=load_font(path), context=context,
                      compliance=compliance, scope=scope, changes=changes,
                      timestamp=timestamp, cards=cards, sections=sections)


__all__ = ["FontError", "TtfFont", "find_default_font", "load_font", "render", "render_pdf"]
