"""Benchmark pqreadiness against ethereum/public-disclosures.

The disclosure repo publishes markdown tables of already-fixed bugs per client.
Each row is an expected finding: client, bug title, summary, fix date. The
benchmark answers two honest questions:

- scope share: how many disclosures are even about what pqreadiness looks at
  (cryptography, weak versions, config) rather than consensus-logic bugs;
- recall inside that scope: for a vulnerable checkout (the parent commit of
  the fix date), does any scan finding name the symbols the disclosure names?

It does not claim a bug-finding capability the scanner lacks; a zero recall on
logic bugs is the expected, informative result.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

CODE_SPAN_RE = re.compile(r"`([^`]+)`")
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_./-]{3,}")
STOPWORDS = {
    "this", "that", "with", "from", "have", "when", "then", "than", "into",
    "attack", "attacker", "bugs", "bug", "issue", "issues", "fixed", "fix",
    "report", "reported", "vulnerability", "vulnerabilities", "possible",
    "ethereum", "client", "clients", "allow", "allows", "using", "used",
    "make", "makes", "could", "would", "should", "there", "their", "where",
    "which", "while", "after", "before", "being", "been", "these", "those",
    "such", "some", "more", "most", "less", "very", "even", "only", "also",
    "test", "tests", "https", "http", "github", "com", "org", "www",
}
CRYPTO_WORDS = {
    "bls", "bls12", "bls12381", "kzg", "ecdsa", "ed25519", "secp", "curve",
    "signature", "signatures", "signing", "hash", "keccak", "sha", "merkle",
    "mnemonic", "bip39", "keystore", "crypto", "cryptographic", "cryptography",
    "devp2p", "rlpx", "noise", "handshake", "encryption", "decrypt", "aes",
    "nonce", "privkey", "private-key", "private_key", "pubkey", "public-key",
    "public_key", "slashing", "fraud-proof", "randomness", "vrf", "randao",
    "dependency", "dependencies", "library", "libraries", "openssl", "gmp",
}
LOGIC_WORDS = {
    "consensus", "fork", "fork-choice", "reorg", "reorgs", "evm", "opcode",
    "opcodes", "gas", "sstore", "reentrancy", "state", "block", "blocks",
    "transaction", "transactions", "mempool", "peer-to-peer", "sync", "syncing",
    "dos", "overflow", "underflow", "integer", "chain", "network", "p2p",
}


@dataclass
class Disclosure:
    client: str
    uid: str
    bug: str
    bug_type: str
    summary: str
    fixed: str
    cve: str
    crypto_hits: list[str] = field(default_factory=list)
    logic_hits: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return " ".join((self.bug, self.bug_type, self.summary))


def load_records(path: Path) -> list[Disclosure]:
    """Parse one disclosure table; the header line names the columns.

    The column layout differs between years (later tables drop Summary, move
    CVE), so every row is read through the header rather than by position.
    """
    records: list[Disclosure] = []
    header: dict[str, int] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip().startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if "UID" in cells and "Bug" in cells:
            header = {name.lower(): index for index, name in enumerate(cells)}
            continue
        if not header:
            continue

        def cell(name: str) -> str:
            index = header.get(name)
            return cells[index] if index is not None and index < len(cells) else ""

        uid = cell("uid")
        if not uid or set(uid) <= {"-"}:
            continue
        client = cell("affected clients")
        if not client or client.lower() == "none":
            continue
        words = {word.strip(".,;:()") for word in
                 " ".join((cell("bug"), cell("type"), cell("summary"))).lower().split()}
        records.append(Disclosure(
            client=client,
            uid=uid,
            bug=cell("bug"),
            bug_type=cell("type"),
            summary=cell("summary"),
            fixed=cell("fixed date"),
            cve=cell("cve"),
            crypto_hits=sorted(CRYPTO_WORDS & words),
            logic_hits=sorted(LOGIC_WORDS & words),
        ))
    return records


def _is_code_name(word: str) -> bool:
    """A token that reads as a symbol, not as English prose.

    Plain words ("missing", "validation") matched everything and produced
    accidental hits; only snake_case, camelCase and names with digits count.
    """
    return ("_" in word or "::" in word or "." in word
            or bool(re.search(r"[a-z][A-Z]", word)) or bool(re.search(r"\d", word)))


def keywords(record: Disclosure, *, minimum: int = 4) -> list[str]:
    """Identifiers a scanner report must name for this disclosure to count."""
    found: list[str] = []
    for span in CODE_SPAN_RE.findall(record.text):
        for part in re.split(r"[\s,()]+", span):
            if len(part) >= minimum and part.lower() not in STOPWORDS:
                found.append(part.lower())
    for word in re.split(r"[\s,;:()\[\]`]+", record.bug):
        if len(word) >= minimum and word.lower() not in STOPWORDS and _is_code_name(word):
            found.append(word.lower())
    return sorted(set(found))


def in_scope(record: Disclosure) -> bool:
    """True when the disclosure is about something pqreadiness can see."""
    if record.cve:
        return True
    return bool(record.crypto_hits) and not record.logic_hits


def resolve_commit(repo: str, before: str) -> str:
    """The last commit of ``repo`` strictly before ``before`` (YYYY-MM-DD)."""
    url = (f"https://api.github.com/repos/{repo}/commits"
           f"?until={before}T00:00:00Z&per_page=1")
    request = urllib.request.Request(url, headers={"User-Agent": "pqreadiness-bench"})
    with urllib.request.urlopen(request, timeout=60) as response:
        commits = json.load(response)
    if not commits:
        raise SystemExit(f"{repo}: no commits before {before}")
    return commits[0]["sha"]


def fetch_checkout(repo: str, sha: str, dest: Path) -> None:
    """Download the commit tarball; a full clone is far too big for one run."""
    url = f"https://github.com/{repo}/archive/{sha}.tar.gz"
    request = urllib.request.Request(url, headers={"User-Agent": "pqreadiness-bench"})
    with urllib.request.urlopen(request, timeout=300) as response:
        with tempfile.NamedTemporaryFile(suffix=".tar.gz") as blob:
            blob.write(response.read())
            blob.flush()
            with tarfile.open(blob.name) as archive:
                try:
                    archive.extractall(dest, filter="data")
                except TypeError:  # Python 3.11 has no extraction filter
                    archive.extractall(dest)


def _read_sarif(path: Path) -> dict:
    sarif = json.loads(path.read_text(encoding="utf-8"))
    return {
        finding["ruleId"]: (
            finding["message"]["text"],
            (finding.get("locations") or [{}])[0]
            .get("physicalLocation", {}).get("artifactLocation", {}).get("uri", ""),
        )
        for finding in sarif["runs"][0]["results"]
    }


def run_scan(target: Path, out: Path) -> dict:
    subprocess.run(
        [sys.executable, "-m", "pqreadiness", "scan", str(target), "--out", str(out)],
        check=True, cwd=Path(__file__).resolve().parent.parent,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=900)
    return _read_sarif(out / "sarif.json")


def matched(record: Disclosure, findings: dict) -> list[str]:
    """Keywords of the disclosure that appear in any finding or file path."""
    words = keywords(record)
    if not findings or not words:
        return []
    hits: set[str] = set()
    for text, uri in findings.values():
        haystack = f"{uri} {text}".lower()
        hits.update(word for word in words if word in haystack)
    return sorted(hits)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disclosures", required=True, type=Path)
    parser.add_argument("--repo", help="owner/name; enables live checkouts")
    parser.add_argument("--client", help="client name as written in the tables")
    parser.add_argument("--limit", type=int, default=0, help="only N in-scope rows")
    parser.add_argument("--workdir", type=Path, default=Path("/tmp/pdis-bench"))
    parser.add_argument("--json", type=Path, help="write the full result here")
    args = parser.parse_args(argv)

    tables = (sorted(args.disclosures.glob("*.md")) if args.disclosures.is_dir()
              else [args.disclosures])
    records = [record for table in tables for record in load_records(table)]
    if args.client:
        records = [record for record in records
                   if args.client.lower() in record.client.lower()]
    scoped = [record for record in records if in_scope(record)]
    print(f"раскрытий: {len(records)}, в зоне сканера: {len(scoped)} "
          f"({100 * len(scoped) // max(len(records), 1)}%)")

    results = []
    if args.repo:
        rows = scoped[:args.limit or None]
        for record in rows:
            if not record.fixed:
                print(f"{record.uid}: пропущено — в таблице нет даты фикса")
                results.append({"uid": record.uid, "skipped": "no fix date"})
                continue
            work = args.workdir / record.uid
            if not (work / "checkout").exists():
                sha = resolve_commit(args.repo, record.fixed)
                (work / "checkout").parent.mkdir(parents=True, exist_ok=True)
                fetch_checkout(args.repo, sha, work / "checkout")
            sarif_path = work / "out" / "sarif.json"
            if sarif_path.exists():
                findings = _read_sarif(sarif_path)
            else:
                findings = run_scan(next((work / "checkout").iterdir()), work / "out")
            hits = matched(record, findings)
            results.append({"uid": record.uid, "keywords": keywords(record),
                            "hits": hits, "found": bool(hits)})
            print(f"{record.uid}: {'НАЙДЕНО' if hits else 'не найдено'} "
                  f"по {', '.join(hits) or '—'}")
        live = [row for row in results if "found" in row]
        if live:
            share = sum(row["found"] for row in live)
            print(f"итог по живым прогонам: {share}/{len(live)} раскрытий найдено")

    if args.json:
        args.json.write_text(json.dumps(
            {"records": len(records), "in_scope": len(scoped), "results": results},
            ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
