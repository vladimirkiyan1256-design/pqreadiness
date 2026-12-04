from __future__ import annotations

import json
from dataclasses import dataclass

from .client import LLMClient, LLMError

SYSTEM_PROMPT = (
    "You review cryptography findings for a post-quantum migration. "
    "Answer with JSON only: an array of objects with keys key, summary, patch. "
    "summary explains the concrete risk in at most two sentences and may only use facts "
    "given in the input. patch is a short, concrete code change for the stated language. "
    "Never invent algorithms, APIs or files. If the input is insufficient, return an empty patch."
)

PATCH_HINTS = {
    "python": {
        "hash": "hashlib.sha256(data).digest()",
        "signature": "use cryptography.hazmat.primitives.asymmetric.ed25519 or ml_dsa",
        "ae": "cryptography.hazmat.primitives.ciphers.aead.AESGCM(key).encrypt(nonce, data, aad)",
        "protocol": "ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) with minimum_version = TLSv1_2",
    },
    "java": {
        "hash": 'MessageDigest.getInstance("SHA-256")',
        "signature": 'Signature.getInstance("ML-DSA") after the JCA provider is installed',
        "ae": 'Cipher.getInstance("AES/GCM/NoPadding")',
        "protocol": 'SSLContext.getInstance("TLSv1.3")',
    },
    "go": {
        "hash": "sha256.Sum256(data)",
        "signature": "crypto/ed25519 or a ML-DSA package; rsa/ecdsa are quantum-vulnerable",
        "ae": 'aes.NewCipher(key) with cipher.NewGCM(block)',
        "protocol": "&tls.Config{MinVersion: tls.VersionTLS12}",
    },
}

GENERIC_HINTS = {
    "hash": "switch to SHA-256 or SHA-3",
    "signature": "move to ML-DSA, or Ed25519 as a transitional step",
    "ae": "use AES-256-GCM; keep symmetric ciphers, replace only the mode if it is ECB",
    "protocol": "require TLS 1.2 minimum, TLS 1.3 preferred",
}


@dataclass(frozen=True)
class Explanation:
    key: str
    algorithm: str
    summary: str
    patch: str
    source: str


def language_of(location: str) -> str:
    suffix = location.rsplit(".", 1)[-1].lower() if "." in location else ""
    return {
        "py": "python",
        "java": "java",
        "kt": "java",
        "go": "go",
        "js": "python",
        "ts": "python",
        "rb": "python",
        "php": "python",
        "c": "go",
        "cc": "go",
        "cpp": "go",
        "h": "go",
    }.get(suffix, "")


def rule_explanation(finding) -> Explanation:
    family = _family(finding)
    replacement = finding.replacement or GENERIC_HINTS.get(family, "migrate to an approved algorithm")
    reasons: list[str] = []
    if finding.quantum_vulnerable:
        reasons.append("breaks under Shor's algorithm once a cryptographically relevant quantum computer exists")
    if finding.deprecated:
        reasons.append("is deprecated and no longer safe against classical attacks")
    if not reasons:
        reasons.append(f"has severity {finding.severity}")
    summary = f"{finding.algorithm} at {finding.location}"
    if finding.line:
        summary += f":{finding.line}"
    summary += " — " + "; ".join(reasons) + f". Replace with {replacement}."
    hint = PATCH_HINTS.get(language_of(finding.location), {}).get(family) or GENERIC_HINTS.get(family, "")
    patch = f"{hint} (was: {finding.evidence.strip() or finding.algorithm})" if hint else ""
    return Explanation(key=finding.key, algorithm=finding.algorithm, summary=summary,
                       patch=patch, source="rule")


def _family(finding) -> str:
    label = finding.algorithm.lower()
    if "ecb" in label:
        return "ae"
    if finding.surface == "tls" or "tls" in label or "ssl" in label:
        return "protocol"
    if any(word in label for word in ("md5", "sha", "hash", "blake")):
        return "hash"
    if any(word in label for word in ("aes", "des", "rc4", "chacha", "3des")):
        return "ae"
    return "signature"


def rule_explanations(findings) -> list[Explanation]:
    return [rule_explanation(finding) for finding in findings]


def llm_explanations(findings, client: LLMClient) -> tuple[list[Explanation], list[str]]:
    payload = [
        {
            "key": finding.key,
            "algorithm": finding.algorithm,
            "severity": finding.severity,
            "surface": finding.surface,
            "location": finding.location,
            "line": finding.line,
            "replacement": finding.replacement,
            "evidence": finding.evidence,
        }
        for finding in findings
    ]
    errors: list[str] = []
    try:
        raw = client.complete(SYSTEM_PROMPT, json.dumps(payload, ensure_ascii=False))
    except LLMError as exc:
        return [], [f"llm: {exc}"]
    try:
        items = json.loads(_strip_fence(raw))
    except json.JSONDecodeError:
        return [], ["llm: response is not JSON, falling back to rule-based explanations"]
    if not isinstance(items, list):
        return [], ["llm: response is not a list, falling back to rule-based explanations"]

    by_key = {finding.key: finding for finding in findings}
    explained: dict[str, Explanation] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "")
        finding = by_key.get(key)
        if finding is None or key in explained:
            continue
        summary = str(item.get("summary") or "").strip()
        patch = str(item.get("patch") or "").strip()
        if not summary:
            continue
        explained[key] = Explanation(key=key, algorithm=finding.algorithm,
                                     summary=summary, patch=patch, source=f"llm:{client.model}")
    missing = [key for key in by_key if key not in explained]
    if missing:
        errors.append(f"llm: {len(missing)} finding(s) not covered, filled from rules")
    return list(explained.values()), errors


def explain(findings, client: LLMClient | None = None) -> tuple[list[Explanation], list[str]]:
    findings = list(findings)
    if client is None:
        return rule_explanations(findings), []
    explained, errors = llm_explanations(findings, client)
    covered = {item.key for item in explained}
    for finding in findings:
        if finding.key not in covered:
            explained.append(rule_explanation(finding))
    return explained, errors


def to_markdown(explanations: list[Explanation], errors: list[str]) -> str:
    lines = ["# Объяснения находок", ""]
    if not explanations:
        lines.append("Находок нет — объяснять нечего.")
        return "\n".join(lines) + "\n"
    for item in explanations:
        lines.append(f"## {item.algorithm}")
        lines.append("")
        lines.append(item.summary)
        if item.patch:
            lines.append("")
            lines.append(f"Патч: `{item.patch}`")
        lines.append("")
        lines.append(f"Источник: {item.source}")
        lines.append("")
    if errors:
        lines.append("## Предупреждения")
        lines.append("")
        for error in errors:
            lines.append(f"- {error}")
        lines.append("")
    return "\n".join(lines)


def to_json(explanations: list[Explanation], errors: list[str]) -> str:
    return json.dumps({
        "explanations": [
            {"key": item.key, "algorithm": item.algorithm, "summary": item.summary,
             "patch": item.patch, "source": item.source}
            for item in explanations
        ],
        "errors": errors,
    }, indent=2, ensure_ascii=False)


def _strip_fence(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3]
    return text
