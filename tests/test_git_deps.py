import subprocess

from pqreadiness import deps, manifests, registry
from pqreadiness.cli import main
from pqreadiness.models import CryptoAsset, ScanResult
from pqreadiness.score import score

LOCK = """\
version = 3

[[package]]
name = "franklin-crypto"
version = "0.0.1"
source = "git+https://github.com/matter-labs/franklin-crypto?rev=1b3f56a0123456789abcdef0123456789abcdef0#1b3f56a0123456789abcdef0123456789abcdef0"

[[package]]
name = "snark-verifier"
version = "0.1.0"
source = "git+https://github.com/scroll-tech/snark-verifier#d6aaf66deadbeefdeadbeefdeadbeefdeadbeef"
"""

REGISTRY_LOCK = LOCK + """
[[package]]
name = "zerocopy"
version = "0.7.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa9"
"""


def test_cargo_lock_keeps_the_git_origin(tmp_path):
    path = tmp_path / "Cargo.lock"
    path.write_text(REGISTRY_LOCK, encoding="utf-8")
    found = {dep.name: dep for dep in manifests.scan_path(path)}

    assert found["zerocopy"].origin == ""
    assert found["franklin-crypto"].origin.startswith("git+https://github.com/matter-labs/")
    assert found["snark-verifier"].origin.endswith("#d6aaf66deadbeefdeadbeefdeadbeefdeadbeef")


def test_git_dependency_is_not_matched_by_version(tmp_path):
    path = tmp_path / "Cargo.lock"
    path.write_text(LOCK, encoding="utf-8")
    result = ScanResult()
    result.dependencies.extend(manifests.scan_path(path))

    check = deps.collect(result)

    git = [f for f in check.findings if f.source == "git"]
    assert {f.dependency for f in git} == {"franklin-crypto", "snark-verifier"}
    assert all(f.severity == "info" and f.ref_id.startswith("git@") for f in git)
    assert "не проверен" in git[0].title
    assert not [f for f in check.findings if f.source in {"cve", "osv"}]


def test_unverified_git_dependency_does_not_touch_the_score(tmp_path):
    path = tmp_path / "Cargo.lock"
    path.write_text(LOCK, encoding="utf-8")
    result = ScanResult()
    result.dependencies.extend(manifests.scan_path(path))
    result.add(CryptoAsset(registry.lookup("rsa"), "source", "src/lib.rs"))

    report = score(result, deps.collect(result).findings)

    assert report.dependency_unverified == 2
    assert report.dependency_total == 0
    assert report.dependency_penalties == 0.0


def test_report_says_the_source_is_unverified(tmp_path):
    project = tmp_path / "zk"
    project.mkdir()
    (project / "Cargo.lock").write_text(LOCK, encoding="utf-8")
    (project / "src").mkdir()
    (project / "src" / "lib.rs").write_text("let x = rsa::generate(1024).unwrap();\n",
                                            encoding="utf-8")
    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out)]) == 0

    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "Git-зависимость закреплена на коммите" in markdown
    assert "Git-зависимости: 2" in markdown


def test_git_dependencies_group_by_repository_and_commit():
    from pqreadiness.cli import _finding_contexts

    def finding(crate, version, url, sha):
        return deps.VersionFinding(
            ref_id=f"git@{sha}", dependency=crate, version=version, ecosystem="cargo",
            location="Cargo.lock", line=1, severity="info", cvss=None, kev=False,
            title=f"источник не проверен: git-зависимость {url}@{sha}",
            url=url, exact=False, source="git", scope="lock")

    fork = "https://github.com/matter-labs/franklin-crypto"
    other = "https://github.com/scroll-tech/snark-verifier"
    contexts = _finding_contexts([
        finding("franklin-crypto", "0.0.1", fork, "1b3f56a"),
        finding("boojum-cuda", "0.1.0", fork, "1b3f56a"),
        finding("snark-verifier", "0.1.0", other, "d6aaf66"),
    ])

    assert len(contexts) == 2
    grouped = [c for c in contexts if c.label.startswith(fork)][0]
    assert grouped.total == 2
    assert [ref.product for ref in grouped.refs] == ["franklin-crypto 0.0.1", "boojum-cuda 0.1.0"]


def test_verify_git_fetches_only_crypto_crates(tmp_path, monkeypatch):
    path = tmp_path / "Cargo.lock"
    path.write_text(LOCK + """
[[package]]
name = "serde"
version = "1.0.0"
source = "git+https://github.com/serde-rs/serde#aaaaaaabbbbbbbccccccccddddddddeeeeeeee"
""", encoding="utf-8")
    result = ScanResult()
    result.dependencies.extend(manifests.scan_path(path))
    asked = []

    def fake(origin, crate="", **kwargs):
        asked.append(crate)
        return "", ""

    monkeypatch.setattr(deps, "verify_git_origin", fake)
    deps.collect(result, verify_git=True)

    assert sorted(asked) == ["franklin-crypto", "snark-verifier"]


def test_git_meta_reads_url_and_rev():
    url, sha = deps.git_meta(
        "git+https://github.com/matter-labs/boojum-cuda?rev=0123456789abcdef0123456789abcdef01234567")
    assert url == "https://github.com/matter-labs/boojum-cuda"
    assert sha.startswith("0123456789")


def test_verify_git_origin_reads_the_manifest_version(tmp_path):
    repo = tmp_path / "fork"
    (repo / "snark-verifier").mkdir(parents=True)
    (repo / "snark-verifier" / "Cargo.toml").write_text(
        '[package]\nname = "snark-verifier"\nversion = "0.1.0-fork"\n', encoding="utf-8")
    run = dict(check=True, capture_output=True, text=True)
    subprocess.run(["git", "init", "-q", str(repo)], **run)
    subprocess.run(["git", "-C", str(repo), "add", "."], **run)
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "fork"], **run)
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                         **{k: v for k, v in run.items() if k != "check"}).stdout.strip()
    origin = f"git+file://{repo}#{sha}"

    verified_sha, version = deps.verify_git_origin(origin, "snark-verifier")

    assert verified_sha == sha
    assert version == "0.1.0-fork"
