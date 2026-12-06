import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "audit_corpus_formulas.py"


def _audit():
    spec = importlib.util.spec_from_file_location("audit_corpus_formulas", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_valid_formulas_pass():
    problem = _audit().problem
    assert problem("z \\leftarrow x + y \\bmod 2^{w}") is None
    assert problem("f = f_0 + f_1 X + \\cdots + f_{255} X^{255} \\in R_q") is None


def test_broken_formulas_are_named():
    problem = _audit().problem
    assert problem("\\underbrace { \\, \\ the message \\, length") == "несбалансированные скобки"
    assert problem("x^^2") == "двойная степень или индекс"
    assert problem("") == "пустая"
    assert problem("\\begin{array} {") == "обрезана"
