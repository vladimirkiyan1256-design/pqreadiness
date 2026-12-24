import re

from pqreadiness import registry
from pqreadiness.findings import position_label, problem_groups, replacement_ru, why_ru
from pqreadiness.models import AlgorithmInfo, CryptoAsset, ScanResult
from pqreadiness.pdf import render
from pqreadiness.report import (ADVISORY_RU, VALIDATION_RU, _validation_verdict,
                                _versions_md, to_html, to_markdown)
from pqreadiness.score import score


def vulnerable() -> ScanResult:
    scan = ScanResult(scanned_files=2)
    scan.add(CryptoAsset(registry.lookup("md5"), "source", "app/auth.py", 12,
                         'hashlib.md5(password.encode()).hexdigest()'))
    scan.add(CryptoAsset(registry.parameterized("rsa", 1024, "RSA-1024"), "source",
                         "app/keys.py", 3, "key = RSA.generate(1024)"))
    scan.add(CryptoAsset(registry.lookup("aes-256"), "source", "app/cipher.py", 7,
                         "AESGCM(key).encrypt(nonce, data)"))
    return scan


def problem_section(text: str) -> str:
    start = text.index("## Проблемные места")
    return text[start:text.index("## Полный список активов")]


def test_markdown_points_at_file_line_and_snippet():
    text = to_markdown(vulnerable(), score(vulnerable()), target="demo")
    section = problem_section(text)
    assert "### app/auth.py" in section
    assert "строка 12" in section
    assert "hashlib.md5(password.encode()).hexdigest()" in section
    assert "Причина:" in section
    assert "Замена: SHA-256 or SHA-3" in section


def test_passport_names_version_and_counting_rules():
    result = vulnerable()
    md = to_markdown(result, score(result), target="demo")
    page = to_html(result, score(result), target="demo")
    for text in (md, page):
        assert "Паспорт прогона" in text
        assert "pqreadiness 0.1.0" in text
        assert "Тестовые файлы по умолчанию пропускаются" in text
        assert "Единица учёта" in text
        assert "затухает внутри одного компонента" in text
    assert "не git-репозиторий" in md


def test_dependency_matches_are_unverified_applicability():
    from pqreadiness.bankdata import Ref

    class Ctx:
        label = "Cargo.toml"
        where = "Cargo.toml"
        total = 1
        kev = 0
        scope = ""
        refs = [Ref(id="CVE-2021-0001", kind="cve", title="t", vendor="v", product="p",
                    severity="high", score=7.5, date="2021-01-01", kev=False, url="")]

    md = "\n".join(_versions_md([Ctx]))
    assert "применимость: неизвестна" in md
    assert "не заменяет оценку применимости" in md


def test_bounty_scope_disclaimer():
    from tests.test_bounty_profile import asset

    result = ScanResult()
    result.add(asset("bls-unchecked-point", location="src/verify.rs", line=10))
    md = to_markdown(result, score(result, profile="bounty"), target="chain")
    page = to_html(result, score(result, profile="bounty"), target="chain")
    for text in (md, page):
        assert "Область bounty-оценки" in text
        assert "уязвимости зависимостей" in text
        assert "Не входят языки и форматы" in text


def test_report_cites_the_standard_next_to_the_finding():
    result = vulnerable()
    markdown = problem_section(to_markdown(result, score(result), target="demo"))
    assert "Первоисточник:" in markdown
    assert "RFC 6151" in markdown
    assert "www.rfc-editor.org" in markdown

    page = to_html(result, score(result), target="demo")
    assert "class='source'" in page
    assert "Первоисточник: «" in page
    assert "RFC 6151" in page


def test_informational_assets_stay_out_of_problem_list():
    text = to_markdown(vulnerable(), score(vulnerable()), target="demo")
    assert "app/cipher.py" not in problem_section(text)
    assert "app/cipher.py" in text[text.index("## Полный список активов"):]


def test_rsa_1024_says_it_is_weak_today():
    info = registry.parameterized("rsa", 1024, "RSA-1024")
    found = CryptoAsset(info, "source", "keys.py", 3, "RSA.generate(1024)")
    assert "факторизуем" in why_ru(found)


def test_ecdh_256_is_not_called_weak():
    info = registry.ec_info("P-256")
    found = CryptoAsset(info, "source", "tls.py", 9, "ECDH(P-256)")
    assert "ослабленный" not in why_ru(found)


def test_signature_threat_is_forgery_not_decryption():
    info = registry.parameterized("rsa", 2048, "RSA-2048")
    found = CryptoAsset(info, "source", "sign.py", 4, "sign(key, msg)")
    reason = why_ru(found)
    assert "подделать подпись" in reason
    assert "трафик расшифруют" not in reason


def test_key_agreement_threat_keeps_harvest_now():
    info = registry.ec_info("P-256")
    found = CryptoAsset(info, "tls", "api.example:443", None, "ECDHE")
    reason = why_ru(found)
    assert "трафик расшифруют позже" in reason
    assert "подделать подпись" not in reason


def test_hash_threat_counts_grover_halving():
    info = AlgorithmInfo("k12", "KangarooTwelve", "hash", "hash", quantum_vulnerable=True)
    found = CryptoAsset(info, "source", "h.py", 2, "k12(msg)")
    reason = why_ru(found)
    assert "Гровера" in reason
    assert "трафик расшифруют" not in reason


def test_pairing_threat_is_not_a_signature():
    info = registry.lookup("bn254")
    assert info.family == "pairing"
    found = CryptoAsset(info, "source", "circuit.rs", 10, "G1Affine::generator()")
    reason = why_ru(found)
    assert "доказательства" in reason
    assert "доверенную установку" in reason
    assert "подделать подпись" not in reason


def test_binary_findings_point_at_byte_offset():
    info = registry.lookup("md5")
    assert position_label(CryptoAsset(info, "binary", "lib.so", 4096, "MD5_Init")) == "байт 4096"


def test_html_shows_escaped_code_and_reason():
    page = to_html(vulnerable(), score(vulnerable()), target="demo")
    assert "<pre><code>" in page
    assert "hashlib.md5(password.encode()).hexdigest()" in page
    assert "Причина:" not in page
    assert "Замена: SHA-256 or SHA-3" in page


def test_html_escapes_markup_inside_snippets():
    scan = ScanResult(scanned_files=1)
    scan.add(CryptoAsset(registry.lookup("md5"), "source", "view.php", 2,
                         'hash("<b>"); md5($x)'))
    page = to_html(scan, score(scan), target="demo")
    assert "&lt;b&gt;" in page
    assert "<b>" not in page.split("<pre>")[1]


def test_pdf_is_multipage_for_many_findings():
    scan = ScanResult(scanned_files=40)
    for line in range(1, 41):
        scan.add(CryptoAsset(registry.lookup("md5"), "source", f"module{line}.py", line,
                             f"hashlib.md5(chunk{line})"))
    pdf = render(scan, score(scan), target="demo", font_path=None)
    pages = int(re.search(rb"/Type /Pages /Count (\d+)", pdf).group(1))
    assert pages > 1


def test_full_inventory_can_include_informational_assets():
    groups, total = problem_groups(vulnerable(), include_info=True)
    assert total == 3
    assert any("app/cipher.py" == location for location, _ in groups)


def test_no_change_replacement_is_translated():
    aes = CryptoAsset(registry.lookup("aes-256"), "source", "a.c", 1, "AESGCM(key)")
    kem = CryptoAsset(registry.lookup("ml-kem"), "source", "k.c", 2, "MLKEM768()")
    assert replacement_ru(aes) == "менять не нужно"
    assert replacement_ru(kem) == "менять не нужно (FIPS 203)"


def test_pdf_full_inventory_with_code_spans_pages():
    scan = ScanResult(scanned_files=30)
    for line in range(1, 31):
        scan.add(CryptoAsset(registry.lookup("aes-256"), "source", f"mod{line}.py", line,
                             f"AESGCM(key{line}).encrypt(data)"))
    pdf = render(scan, score(scan), target="demo", font_path=None)
    pages = int(re.search(rb"/Type /Pages /Count (\d+)", pdf).group(1))
    assert pages > 1


def test_repeats_of_one_algorithm_in_a_file_collapse_to_one_row():
    from pqreadiness.findings import merged_groups, repeat_label

    scan = ScanResult(scanned_files=1)
    for line in range(36, 43):
        scan.add(CryptoAsset(registry.lookup("rsa"), "source", "bogo/src/main.rs", line,
                             "SignatureScheme::RSA_PKCS1_SHA256"))
    scan.add(CryptoAsset(registry.lookup("sha1"), "source", "bogo/src/main.rs", 90, "SHA1"))

    groups, total = merged_groups(scan)
    assert total == 2
    [(location, rows)] = groups
    assert location == "bogo/src/main.rs"
    assert len(rows) == 2
    assert repeat_label(rows[0][1]) == "строки 36–42 (7 вхождений)"
    assert "7 вхождений" in to_markdown(scan, score(scan), target=".")


def test_merged_rows_keep_separate_files_apart():
    from pqreadiness.findings import merged_groups

    scan = ScanResult(scanned_files=2)
    for name in ("a/crypto.rs", "b/crypto.rs"):
        scan.add(CryptoAsset(registry.lookup("rsa"), "source", name, 5, "rsa::RsaPrivateKey"))

    groups, total = merged_groups(scan)
    assert total == 2
    assert [location for location, _ in groups] == ["a/crypto.rs", "b/crypto.rs"]


def test_repeat_label_plural_forms():
    from pqreadiness.findings import repeat_label

    cases = {2: "вхождения", 3: "вхождения", 4: "вхождения",
             5: "вхождений", 11: "вхождений", 21: "вхождение"}
    for count, word in cases.items():
        label = repeat_label(list(range(1, count + 1)))
        assert label.endswith(f"({count} {word})")


def test_zero_dependency_findings_says_which_base_was_checked():
    from pqreadiness.manifests import Dependency

    base = "OSV, срез 2026-12-06: 8 экосистем, 292277 записей"
    scan = ScanResult(scanned_files=1,
                      dependencies=[Dependency("rustls", "0.23.5", "cargo",
                                               "Cargo.lock", 12)])
    report = score(scan, dependencies_checked=True, dependency_base=base)
    markdown = to_markdown(scan, report, target="demo")
    assert "уязвимых версий не найдено" in markdown
    assert base in markdown


def test_zero_dependencies_names_the_manifests_it_read():
    scan = ScanResult(scanned_files=1, manifest_files=["go.mod"])
    report = score(scan, dependencies_checked=True)

    markdown = to_markdown(scan, report, target="demo")

    assert "Зависимостей в манифестах: 0 (прочитано: go.mod)" in markdown


def test_no_manifests_means_no_dependency_line():
    scan = ScanResult(scanned_files=1)

    markdown = to_markdown(scan, score(scan, dependencies_checked=True), target="demo")

    assert "Зависимостей в манифестах" not in markdown


def test_strengths_section_lists_only_safe_algorithms_with_citation(tmp_path):
    """AES-256 попадает в «Сильные стороны» с цитатой; уязвимые алгоритмы — нет."""
    from pqreadiness.models import AlgorithmInfo, CryptoAsset, ScanResult
    from pqreadiness.report import strengths_rows, to_markdown
    from pqreadiness.score import ScoreReport

    def asset(label):
        return CryptoAsset(
            surface="source", location="a.py", line=1,
            algorithm=AlgorithmInfo(key=label.lower().replace("-", ""), label=label, family="symmetric", primitive="aead", severity="info"),
        )

    result = ScanResult(assets=[asset("AES-256"), asset("RSA-1024"), asset("MD5")])
    rows = strengths_rows(result)
    assert [label for label, _ in rows] == ["AES-256"]
    assert rows[0][1].doc_id == "rfc-6188"

    markdown = to_markdown(result, ScoreReport(score=0.0, grade="A"), target="x")
    assert "## Сильные стороны" in markdown
    assert "AES-256" in markdown
    assert "RSA-1024" not in markdown.split("## Сильные стороны")[1].split("##")[0]


def test_reachability_unknown_private_function_is_reported_as_such():
    from pqreadiness.models import CryptoAsset
    from pqreadiness.registry import ALGORITHMS
    from pqreadiness.report import reachability_ru

    asset = CryptoAsset(
        ALGORITHMS["mac-compare-non-constant"], "source", "lib.rs", 6,
        reachability="unknown",
        reach_unknown_reason="enclosing function internal_check is not exported")
    text = reachability_ru(asset)
    assert "приватной функции `internal_check`" in text


def test_pdf_passport_carries_the_counting_rules():
    from pqreadiness.pdf.document import _passport_pdf

    seen: list[str] = []

    class Recorder:
        def gap(self, _):
            pass

        def _room(self, _):
            pass

        def text(self, text, *args, **kwargs):
            seen.append(text)

    _passport_pdf(Recorder(), vulnerable(), score(vulnerable()), "demo", 400.0)

    joined = " ".join(seen)
    assert seen[0] == "Паспорт прогона"
    assert "Достижимость" in joined
    assert "неизвестна" in joined
    assert "Тестовые файлы по умолчанию пропускаются" in joined


def test_threat_model_names_assets_attacker_and_limits():
    result = vulnerable()
    report = score(result)
    qv = sum(1 for asset in result.assets if asset.algorithm.quantum_vulnerable)
    md = to_markdown(result, report, target="demo")
    page = to_html(result, report, target="demo")
    for text in (md, page):
        assert "Модель угроз" in text
        assert "Защищаемые активы" in text
        assert f"{len(result.assets)} актив(ов)" in text
        assert "Нарушитель не персонифицирован" in text
        assert f"HNDL): {qv} квантово-уязвимых" in text
        assert "Ограничения: вне области анализа" in text
        assert "не полноценный аудит" in text


def test_threat_model_reports_supply_chain_only_with_dependency_hits():
    from pqreadiness.report import _threat_model_md

    class Ctx:
        def __init__(self, total):
            self.total = total

    result = vulnerable()
    plain = "\n".join(_threat_model_md(result, score(result), []))
    assert "Цепочка поставки" not in plain

    hit = "\n".join(_threat_model_md(result, score(result), [Ctx(2), Ctx(1)]))
    assert "Цепочка поставки: 3 запис(ей)" in hit


def test_threat_model_reports_implementation_bugs_as_forgery_risk():
    from pqreadiness.report import _threat_model_md

    result = vulnerable()
    result.add(CryptoAsset(registry.lookup("bls-unchecked-point"), "source", "verify.c", 3,
                           "group.Check()"))
    text = "\n".join(_threat_model_md(result, score(result), []))
    assert "Подделка данных: 1 баг(ов)" in text


def test_bounty_report_hides_the_threat_model():
    result = vulnerable()
    report = score(result, profile="bounty")
    assert "Модель угроз" not in to_markdown(result, report, target="demo")
    assert "Модель угроз" not in to_html(result, report, target="demo")


def test_migration_plan_says_how_to_verify():
    scan = vulnerable()
    text = to_markdown(scan, score(scan), target="demo")
    assert "Как проверить, что проблема устранена" in text
    assert "--fail-on" in text


def test_grade_a_with_quantum_vulnerable_findings_is_explained():
    scan = ScanResult(scanned_files=1)
    scan.add(CryptoAsset(registry.parameterized("rsa", 4096, "RSA-4096"), "source",
                         "app/keys.py", 3, "key = RSA.generate(4096)"))
    sc = score(scan)
    assert sc.quantum_vulnerable > 0
    text = to_markdown(scan, sc, target="demo")
    assert "на эту букву не влияют" in text


def test_grade_explanation_absent_when_grade_below_a():
    scan = vulnerable()
    sc = score(scan)
    text = to_markdown(scan, sc, target="demo")
    if sc.grade != "A":
        assert "на эту букву не влияют" not in text


def test_html_migration_plan_says_how_to_verify():
    scan = vulnerable()
    page = to_html(scan, score(scan), target="demo")
    assert "Как проверить, что проблема устранена" in page
    assert "&lt;путь&gt;" in page
    assert "--fail-on C --fail-on-new high" in page


def test_untrusted_verdict_with_unknown_status_never_claims_confirmation():
    record = {"outcome": "reproduced", "observations_trusted": False,
              "observations_integrity": "untrusted-worker",
              "observations_verdict": "unknown-status"}
    text = _validation_verdict(record)
    assert text not in VALIDATION_RU.values()
    assert "дефект воспроизведён" not in text
    assert "не подтверждает" in text


def test_untrusted_verdict_without_observations_maps_reproduced_to_advisory():
    record = {"outcome": "reproduced", "observations_trusted": False,
              "observations_integrity": "untrusted-worker"}
    text = _validation_verdict(record)
    assert text == ADVISORY_RU["reproduced"]
    assert text not in VALIDATION_RU.values()
    assert "дефект воспроизведён" not in text


def test_untrusted_verdict_known_advisory_status_uses_advisory_text():
    record = {"outcome": "reproduced", "observations_trusted": False,
              "observations_integrity": "untrusted-worker",
              "observations_verdict": "not-reproduced"}
    text = _validation_verdict(record)
    assert text == ADVISORY_RU["not-reproduced"]
    assert text not in VALIDATION_RU.values()


def test_trusted_verdict_still_uses_validation_text():
    record = {"outcome": "reproduced", "observations_trusted": True,
              "observations_integrity": "attested",
              "observations_verdict": "reproduced"}
    assert _validation_verdict(record) == VALIDATION_RU["reproduced"]


def test_untrusted_verdict_with_list_status_returns_neutral_text():
    record = {"outcome": "reproduced", "observations_trusted": False,
              "observations_integrity": "untrusted-worker",
              "observations_verdict": ["reproduced"]}
    assert _validation_verdict(record) == "наблюдение без подтверждения (untrusted-worker): " \
        "результат не распознан; не подтверждает и не опровергает дефект"


def test_untrusted_verdict_with_dict_status_returns_neutral_text():
    record = {"outcome": {"status": "reproduced"}, "observations_trusted": False,
              "observations_integrity": "untrusted-worker"}
    assert _validation_verdict(record) == "наблюдение без подтверждения (untrusted-worker): " \
        "результат не распознан; не подтверждает и не опровергает дефект"


def test_trusted_verdict_with_non_string_status_returns_empty():
    for outcome in ({"status": "reproduced"}, ["reproduced"], 123, None):
        record = {"outcome": outcome, "observations_trusted": True,
                  "observations_integrity": "attested"}
        assert _validation_verdict(record) == ""


def test_failed_probe_without_payload_is_not_counted_as_advisory():
    from pqreadiness.models import AlgorithmInfo, CryptoAsset, ScanResult
    from pqreadiness.report import to_html, to_markdown
    from pqreadiness.score import score

    algorithm = AlgorithmInfo(key="aes-128-cbc", label="AES-128-CBC",
                              family="symmetric", primitive="block-cipher")
    asset = CryptoAsset(algorithm=algorithm, surface="source",
                        location="demo.py:5", line=5)
    asset.validation = [
        {"id": "t-1", "file": "demo.py", "line": 5, "hypothesis": "h",
         "outcome": "timeout", "status": "manual",
         "detail": "превышен лимит времени"},
        {"id": "t-2", "file": "demo.py", "line": 5, "hypothesis": "h",
         "outcome": "inconclusive", "status": "needs-manual-review",
         "observations_integrity": "untrusted-worker",
         "observations_trusted": False, "advisory": True,
         "observations_verdict": "reproduced",
         "detail": "наблюдение без подтверждения (untrusted-worker): сработало"},
    ]
    scan = ScanResult(scanned_files=1)
    scan.add(asset)
    scan.integration = {"planned": 2, "executed": 2, "advisory": 1}
    md = to_markdown(scan, score(scan), target="demo")
    page = to_html(scan, score(scan), target="demo")
    assert "наблюдений без подтверждения (untrusted-worker) 1" in md
    assert "наблюдений без подтверждения (untrusted-worker) 2" not in md
    assert md.count("превышен лимит времени") == 1
    assert "превышен лимит времени" in page
    assert "наблюдений без подтверждения (untrusted-worker) 1" not in page
