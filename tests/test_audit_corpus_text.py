import gzip
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import audit_corpus_text as audit  # noqa: E402

REVERSED_CELLS = ") 0 ( 4 H = c3d2e1f0\n) 0 ( 3 H = a54ff53a5f1d36f1"
LATEX_SPACED = "H _ { 0 } ^ { ( 0 ) } \\ = \\ 6 7 \\, 4 \\, 5 \\, 2 \\, 3 \\, 0 \\, 1"
REVERSED_MATH = ("3. For t=0 to 79: { T a a b b ROTL c c d d e W K e d c b f a "
                 "ROTL T t t t = = == = + + + + = ) ( ) , , ( ) ( 30 5 }")
CLEAN_PSEUDOCODE = ("3. For t=0 to 79:\n{\nT = ROTL^5(a) + f_t(b,c,d) + e + K_t + W_t\n"
                    "e = d\nd = c\nc = ROTL^30(b)\nb = a\na = T\n}")


def test_reversed_table_cells_are_found():
    assert audit.problem(REVERSED_CELLS, "docling") == "обратный порядок ячеек таблицы"


def test_single_parenthesis_number_is_prose():
    assert audit.problem("DCCP Congestion Control Identifier (CCID) 2 ([RFC4341]) uses AIMD", None) is None


def test_latex_spacing_in_prose_needs_a_series():
    assert audit.problem(LATEX_SPACED, "docling") == "формульная разметка внутри текста"
    assert audit.problem("an election with 1\\,000 ballots runs in 22 minutes", None) is None


def test_reversed_math_only_for_pdf():
    assert audit.problem(REVERSED_MATH, "docling") == "уравнения в обратном порядке"
    assert audit.problem(REVERSED_MATH, "rfcplain") is None


def test_repaired_pseudocode_is_not_damage():
    assert audit.problem(CLEAN_PSEUDOCODE, "docling") is None


def test_reversed_math_without_doubled_letters_is_a_known_gap():
    """Known limitation, not a behaviour to rely on.

    The third rule keys on doubled one-letter variables, so a reversed
    equation whose variables are all distinct slips through. Loosening the
    operator threshold instead catches RFC hex dumps (rfc-2268, rfc-2991,
    rfc-3713) and re-flowed section titles, so the gap is documented rather
    than closed. If this test ever fails, the rule got stricter: check for
    new false positives on the live corpus before accepting that.
    """
    reversed_no_doubles = ("3. For t=0 to 79: { T a b ROTL c d e W K e d c b f a "
                           "ROTL T = = == = + + + + = 30 5 }")
    assert audit.problem(reversed_no_doubles, "docling") is None


def _corpus(path: Path, blocks: list[str], fmt: str = "docling") -> Path:
    doc = {"id": "d", "format": fmt, "text": "\n\n".join(blocks),
           "sections": [{"blocks": [{"type": "para", "text": b} for b in blocks]}]}
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
    return path


def test_audit_fails_on_new_damage_and_baseline_silences_it(tmp_path, capsys):
    corpus = _corpus(tmp_path / "corpus.jsonl.gz", ["Обычный абзац.", REVERSED_CELLS])
    baseline = tmp_path / "text-broken.json"
    assert audit.main(["--corpus", str(corpus), "--baseline", str(baseline)]) == 1
    assert "новых 1" in capsys.readouterr().out

    assert audit.main(["--corpus", str(corpus), "--baseline", str(baseline),
                       "--update-baseline"]) == 0
    assert json.loads(baseline.read_text(encoding="utf-8"))[0]["doc"] == "d"
    assert audit.main(["--corpus", str(corpus), "--baseline", str(baseline)]) == 0
    assert "новых 0" in capsys.readouterr().out


def test_clean_corpus_passes_without_baseline(tmp_path, capsys):
    corpus = _corpus(tmp_path / "corpus.jsonl.gz", ["Обычный абзац.", CLEAN_PSEUDOCODE])
    assert audit.main(["--corpus", str(corpus),
                       "--baseline", str(tmp_path / "absent.json")]) == 0
    assert "испорченных блоков: 0" in capsys.readouterr().out
