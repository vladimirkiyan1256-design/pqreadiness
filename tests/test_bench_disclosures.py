from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from bench_disclosures import (
    Disclosure, in_scope, keywords, load_records, matched)

TABLE = """\
| Affected Clients | UID | Bug | Type | Summary | Links | Security Advisory | Reported | Fixed Date | Published | CVSS | Severity | CVE | Bounty Hunter | Bounty Points | Bounty Reward (USD) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Prysm | CL-2021-32 | No length check in `AggregatePublicKeys` | BLS signature misuse | Attacker sends a short key. | | | 2021-06-01 | 2021-06-27 | | | High | | x | 0 | 0 |
| None | EL-2021-01 | Ecosystem tool bug | Dependency | npm package bug | | | | 2021-06-01 | | | | | | | |
| Go Ethereum | EL-2022-04 | DoS via malicious p2p message | DoS | Crashes the node. | | | 2022-05-01 | 2022-05-11 | | | High | CVE-2022-29177 | x | 0 | 0 |
"""


def table(tmp_path: Path) -> Path:
    path = tmp_path / "CL-2021.md"
    path.write_text(TABLE, encoding="utf-8")
    return path


def test_rows_are_read_through_the_header(tmp_path: Path):
    records = load_records(table(tmp_path))

    assert [record.uid for record in records] == ["CL-2021-32", "EL-2022-04"]
    assert records[0].fixed == "2021-06-27"
    assert records[1].cve == "CVE-2022-29177"


def test_scope_needs_crypto_without_logic_or_a_cve(tmp_path: Path):
    records = {record.uid: record for record in load_records(table(tmp_path))}

    assert in_scope(records["CL-2021-32"]) is True
    assert in_scope(records["EL-2022-04"]) is True


def test_keywords_are_symbols_not_prose():
    record = Disclosure("Prysm", "CL-2021-32", "No length check in `AggregatePublicKeys`",
                        "BLS signature misuse", "Attacker sends a short key.", "2021-06-27", "")

    words = keywords(record)

    assert "aggregatepublickeys" in words
    assert "length" not in words


def test_matching_hits_only_on_a_named_symbol():
    record = Disclosure("Prysm", "CL-2021-32", "No length check in `AggregatePublicKeys`",
                        "BLS", "", "", "")
    findings = {"rule": ("missing validation", "src/other.go")}

    assert matched(record, findings) == []
    assert matched(record, {"rule": ("calls AggregatePublicKeys", "x.go")}) == [
        "aggregatepublickeys"]
