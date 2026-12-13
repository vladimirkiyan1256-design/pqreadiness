from pathlib import Path

from pqreadiness import registry
from pqreadiness.cli import main
from pqreadiness.detect import source
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.score import score


def asset(key: str, location: str = "a.rs", line: int = 1, surface: str = "source") -> CryptoAsset:
    info = registry.lookup(key)
    assert info is not None, key
    return CryptoAsset(info, surface, location, line=line, evidence="x")


def test_large_source_file_is_chunked_not_skipped(tmp_path):
    # Generated field arithmetic lives in multi-megabyte files; the finding at the end of
    # one must still be reported, at its real line.
    project = tmp_path / "big"
    project.mkdir()
    head: list[str] = []
    filler = "pub fn step_{i}(x: u64) -> u64 {{ x.wrapping_add({i}) }}\n"
    for index in range(2_200_000 // len(filler.format(i=0)) + 1):
        head.append(filler.format(i=index))
    head.append("pub fn digest(data: &[u8]) -> Vec<u8> {\n")
    head.append("    use md5::Md5;\n")
    head.append("    let mut h = Md5::new();\n")
    head.append("    h.update(data);\n")
    head.append("    h.finalize().to_vec()\n")
    head.append("}\n")
    text = "".join(head)
    expected_line = text.splitlines().index("    use md5::Md5;") + 1
    path = project / "field.rs"
    path.write_text(text, encoding="utf-8")
    assert path.stat().st_size > source.MAX_FILE_BYTES

    result = source.scan_path(project)

    found = [a for a in result.assets if a.algorithm.key == "md5"]
    assert found, "MD5 inside a >2 MB file was skipped"
    assert found[0].line == expected_line
    assert not any("exceeds" in error for error in result.errors)


def test_late_chunk_keeps_the_file_header_imports(tmp_path):
    # `r.Read` at the end of a big file is crypto/rand because of the import at the top.
    # A chunk that starts mid-file carries no imports and used to guess math/rand.
    project = tmp_path / "header"
    project.mkdir()
    parts = ['package keys\n\nimport (\n\tr "crypto/rand"\n)\n\n']
    filler = "func step_{i}(x int) int {{ return x + {i} }}\n"
    for index in range(2_200_000 // len(filler.format(i=0)) + 1):
        parts.append(filler.format(i=index))
    parts.append("func fill(buf []byte) {\n\tr.Read(buf)\n}\n")
    path = project / "keys.go"
    path.write_text("".join(parts), encoding="utf-8")
    assert path.stat().st_size > source.MAX_FILE_BYTES

    result = source.scan_path(project)

    assert not [a for a in result.assets if a.algorithm.key == "weak-random-key"]
    assert result.chunked_files == ["keys.go"]


def test_report_states_chunked_files(tmp_path):
    project = tmp_path / "chunked"
    project.mkdir()
    body = "function step_{i}() {{ return {i}; }}\n"
    text = "".join(body.format(i=i) for i in range(2_200_000 // len(body.format(i=0)) + 1))
    text += "const h = crypto.createHash('md5');\n"
    (project / "bundle.js").write_text(text, encoding="utf-8")
    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out)]) == 0

    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "разобраны по фрагментам" in markdown
    assert "bundle.js" in markdown


def test_chunks_start_at_function_boundaries():
    text = "".join(f"pub fn step_{i}() {{}}\n" for i in range(40))
    chunks = source.split_chunks(text, chunk_bytes=200)
    assert len(chunks) > 1
    for first_line, chunk in chunks[1:]:
        assert chunk.startswith("pub fn "), chunk[:40]
        assert first_line > 1
    assert all(line for line, _ in chunks)


def test_web3_profile_reports_zk_curves_separately():
    result = ScanResult()
    result.add(asset("bn254", "src/lib.rs", 10))
    result.add(asset("bls12-381", "src/lib.rs", 20))

    enterprise = score(result)
    web3 = score(result, profile="web3")

    assert enterprise.profile == "enterprise"
    assert enterprise.zk_curve_count == 0
    assert web3.profile == "web3"
    assert web3.zk_curve_count == 2
    assert web3.zk_curve_penalties > 0
    assert web3.zk_pq_score < 100
    # The pairing curves are the proof system's arithmetic, not replaceable signatures.
    assert web3.pq_score == 100.0
    assert web3.pq_score > enterprise.pq_score
    assert web3.counts["high"] == 2


def test_web3_profile_still_penalises_replaceable_crypto():
    result = ScanResult()
    result.add(asset("bn254", "src/lib.rs", 10))
    result.add(CryptoAsset(registry.rsa_info(1024), "source", "src/lib.rs", line=20,
                           evidence="x"))

    web3 = score(result, profile="web3")

    assert web3.zk_curve_count == 1
    assert web3.pq_score < 100.0


def test_unknown_profile_is_rejected():
    import pytest
    with pytest.raises(ValueError):
        score(ScanResult(), profile="blockchain")


def test_scan_writes_profile_to_json_and_report(tmp_path):
    project = tmp_path / "zk"
    project.mkdir()
    (project / "curve.rs").write_text("let g = bn254::G1Projective::generator();\n",
                                       encoding="utf-8")
    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out), "--profile", "web3"]) == 0

    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "отдельная метрика" in markdown
    assert "BN254/BLS12-381" in markdown

    html = (out / "report.html").read_text(encoding="utf-8")
    assert "PQ для ZK" in html
