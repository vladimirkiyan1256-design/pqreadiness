"""Risk and exploitability assessment for cryptographic defects (§10).

This is a separate model from the repository score (``score.py``): it never
reads or changes PQ Readiness or Risk Today.  Each cryptographic defect class
has its own rubric (violated property, potential damage), so a padding oracle
and a missing domain separation are never compared on one shared numeric
scale: a finding gets a band and a point total inside its own class only.

Rules from §10.2:

* a potential weakness is never reported as confirmed — ``confirmed`` is true
  only when the Verification Engine recorded status ``confirmed``;
* LLM opinion, detector confidence and severity text never raise the band;
* an unconfirmed finding cannot reach the ``critical`` band;
* every factor that moved the result is listed with its input and points, so
  the assessment is reproducible and explainable (§10.3).
"""
from __future__ import annotations

import re
from typing import Any, Mapping

SCHEMA = "pqreadiness-risk/1"
MODEL = "crypto-defect-risk/1"

BANDS = ("low", "moderate", "high", "critical")
_BAND_LIMITS = ((3.0, "low"), (5.5, "moderate"), (7.5, "high"))

_CONFIRMED_STATUSES = {"confirmed"}
_REFUTED_STATUSES = {"rejected"}

# Per-class rubrics: what property is broken and what damage the class allows.
# ``property_weight`` and ``damage_weight`` are class-local, not comparable
# across classes across a single total.
_RUBRICS: dict[str, dict[str, Any]] = {
    "weak_rng": {
        "violated_property": "непредсказуемость случайных значений",
        "property_weight": 2.5, "damage_weight": 2.5,
        "remote": True,
    },
    "nonce_reuse": {
        "violated_property": "уникальность nonce/IV",
        "property_weight": 3.0, "damage_weight": 3.0,
        "remote": True,
    },
    "key_reuse": {
        "violated_property": "разделение ключей по назначению",
        "property_weight": 2.5, "damage_weight": 2.5,
        "remote": False,
    },
    "padding_oracle": {
        "violated_property": "стойкость режима шифрования к оракулу дополнения",
        "property_weight": 3.0, "damage_weight": 3.0,
        "remote": True,
    },
    "ecb_mode": {
        "violated_property": "сокрытие структуры открытого текста",
        "property_weight": 2.0, "damage_weight": 2.0,
        "remote": False,
    },
    "static_iv": {
        "violated_property": "уникальность и непредсказуемость IV",
        "property_weight": 2.5, "damage_weight": 2.5,
        "remote": True,
    },
    "weak_kdf": {
        "violated_property": "стойкость вывода ключа из пароля",
        "property_weight": 2.5, "damage_weight": 2.5,
        "remote": False,
    },
    "signature_verification": {
        "violated_property": "подлинность и целостность подписанных данных",
        "property_weight": 2.5, "damage_weight": 2.5,
        "remote": True,
    },
    "certificate_validation": {
        "violated_property": "проверка цепочки сертификатов",
        "property_weight": 3.0, "damage_weight": 3.0,
        "remote": True,
    },
    "tls_configuration": {
        "violated_property": "параметры защищённого соединения",
        "property_weight": 2.0, "damage_weight": 2.0,
        "remote": True,
    },
    "weak_primitive": {
        "violated_property": "стойкость используемого примитива",
        "property_weight": 1.0, "damage_weight": 1.0,
        "remote": False,
    },
    "dependency": {
        "violated_property": "отсутствие известных уязвимостей в зависимости",
        "property_weight": 1.5, "damage_weight": 1.5,
        "remote": True,
    },
    "attack_path": {
        "violated_property": "сочетание слабых мест образует путь атаки",
        "property_weight": 2.0, "damage_weight": 2.0,
        "remote": True,
    },
    "unknown": {
        "violated_property": "не определена",
        "property_weight": 0.5, "damage_weight": 0.5,
        "remote": False,
    },
}

_CLASS_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("padding_oracle", re.compile(r"(?i)padding.?oracle|pkcs.?1|padded|unpad")),
    ("nonce_reuse", re.compile(r"(?i)nonce.?reuse|reused.?nonce|nonce.?reus|"
                               r"repeated.?nonce|static.?iv|fixed.?iv")),
    ("weak_rng", re.compile(r"(?i)weak.?(?:rng|random|prng)|math\.random|"
                            r"predictable.?(?:random|nonce)|rand\(\)")),
    ("key_reuse", re.compile(r"(?i)key.?reuse|reused.?key|same.?key|shared.?key|"
                             r"static.?key|hardcoded.?key")),
    ("ecb_mode", re.compile(r"(?i)\becb\b")),
    ("weak_kdf", re.compile(
        r"(?i)"
        r"\b(?:weak|insecure|unsafe|broken|poor|inadequate|insufficient|low)\b"
        r"[^.\n]{0,40}\b(?:kdf|key.?derivation|pbkdf2?|scrypt|bcrypt|argon2?)\b"
        r"|\b(?:kdf|key.?derivation|pbkdf2?|scrypt|bcrypt|argon2?)\b"
        r"[^.\n]{0,40}\b(?:weak|insecure|unsafe|broken|poor|inadequate|"
        r"insufficient|misconfigur\w*)\b"
        r"|\b(?:short|weak|low[- ]entropy|small).{0,10}password\b"
        r"|\b(?:low|insufficient|too few)\s*(?:iteration|round)s?\b"
        r"|\b(?:1000|[1-9]\d{0,2})\s*(?:iterations?|rounds?)\b"
        r"|\b(?:iterations?|rounds?)\s*[:=]?\s*(?:1000|[1-9]\d{0,2})\b"
        r"|\bcost\s*[:=]?\s*(?:[1-9]|10)\b"
        r"|\bn\s*[:=]\s*(?:[1-9]\d{0,2}|1024)\b")),
    ("certificate_validation", re.compile(r"(?i)certificate.?valid|verify.?cert|"
                                          r"cert.?verify|no.?verify|insecure.?cert")),
    ("signature_verification", re.compile(r"(?i)signature.?verif|verify.?signature|"
                                          r"missing.?signature.?check")),
    ("tls_configuration", re.compile(r"(?i)tls.?config|ssl.?config|tls.?version|"
                                     r"protocol.?version|cipher.?suite")),
    ("dependency", re.compile(r"(?i)dependency|vulnerable.?(?:package|library)|"
                              r"\bcve-\d+")),
    ("weak_primitive", re.compile(r"(?i)md5|sha-?1|des\b|rc4|weak.?primitive")),
)

_REMOTE_HINTS = re.compile(r"(?i)\b(?:remote|network|unauthenticated|internet|"
                           r"over the wire|tls|http)\b")
_LOCAL_HINTS = re.compile(r"(?i)\b(?:local|physical|admin(?:istrator)?|"
                          r"authenticated|privileged)\b")


def _finding_inner(finding: Mapping[str, Any]) -> Mapping[str, Any]:
    inner = finding.get("finding")
    return inner if isinstance(inner, Mapping) else {}


def _text(finding: Mapping[str, Any]) -> str:
    inner = _finding_inner(finding)
    values = []
    for source in (finding, inner):
        for key in ("category", "rule_id", "title", "algorithm", "risk",
                    "impact", "description", "evidence"):
            value = source.get(key)
            if isinstance(value, str) and value:
                values.append(value)
    values.extend(str(item) for item in (finding.get("tags") or ()))
    return " ".join(values)


def defect_class(finding: Mapping[str, Any]) -> str:
    """Classify one finding into a single cryptographic defect class."""
    stated = str(finding.get("defect_class") or "").strip().lower()
    if stated in _RUBRICS:
        return stated
    text = _text(finding)
    for name, pattern in _CLASS_RULES:
        if pattern.search(text):
            return name
    return "unknown"


def rubric_for(klass: str) -> dict[str, Any]:
    """The class rubric for a defect class name (unknown classes fall back)."""
    return _RUBRICS.get(klass, _RUBRICS["unknown"])


def _trusted_status(finding: Mapping[str, Any]) -> str:
    """Recompute confirmed/rejected only from records the engine admits.

    Every candidate record goes through ``normalize_record``: a dynamic record
    is accepted only with valid harness provenance signed in this process, and
    static records never produce confirmed/rejected.  A forged block in input
    JSON fails the signature check and is ignored.
    """
    from . import verify
    from .verification import engine

    statuses: list[str] = []
    for source in (finding, _finding_inner(finding)):
        for key in ("tests", "records"):
            value = source.get(key)
            if not isinstance(value, (list, tuple)):
                continue
            for record in value:
                if not isinstance(record, Mapping):
                    continue
                normalized, _reason = engine.normalize_record(record)
                if normalized is None:
                    continue
                status = str(normalized.get("status") or "")
                if status in (verify.CONFIRMED, verify.REJECTED):
                    statuses.append(status)
    if not statuses:
        return ""
    return max(statuses, key=lambda value: verify._RANK.get(value, 0))


def _status(finding: Mapping[str, Any]) -> str:
    inner = _finding_inner(finding)
    declared = ""
    for value in (finding.get("verification_status"), inner.get("verification_status")):
        if isinstance(value, str) and value.strip():
            declared = value.strip().lower()
            break
    trusted = _trusted_status(finding)
    if trusted:
        return trusted
    if declared in _CONFIRMED_STATUSES or declared in _REFUTED_STATUSES:
        return "unverified"
    return declared


def _preconditions(finding: Mapping[str, Any]) -> list[str]:
    inner = _finding_inner(finding)
    out: list[str] = []
    for source in (finding, inner):
        for item in source.get("attack_preconditions") or ():
            text = str(item).strip()
            if text and text not in out:
                out.append(text)
    return out


def _location(finding: Mapping[str, Any]) -> tuple[str, int | None]:
    location = finding.get("location")
    if isinstance(location, Mapping):
        file = str(location.get("file") or "")
        line = location.get("line") or location.get("line_start")
    else:
        file = str(location or finding.get("file") or "")
        line = finding.get("line") or finding.get("line_start")
    return file, int(line) if isinstance(line, (int, float)) and line >= 1 else None


def assess(finding: Mapping[str, Any]) -> dict[str, Any]:
    """Assess one finding inside its defect class.  Never mutates input."""
    klass = defect_class(finding)
    rubric = _RUBRICS[klass]
    status = _status(finding)
    confirmed = status in _CONFIRMED_STATUSES
    refuted = status in _REFUTED_STATUSES
    factors: list[dict[str, Any]] = []

    def add(name: str, value: Any, points: float, reason: str) -> None:
        factors.append({"name": name, "value": value, "points": round(points, 2),
                        "reason": reason})

    add("defect_class", klass, 0.0,
        "класс дефекта определяет собственную шкалу; баллы не сравниваются между классами")
    add("violated_property", rubric["violated_property"], 0.0,
        f"нарушенное свойство класса {klass}")
    base = float(rubric["property_weight"]) + float(rubric["damage_weight"]) / 2.0
    add("potential_damage", rubric["damage_weight"], round(base, 2),
        "потенциальный ущерб класса, заданный рубрикой класса")

    # Verification status: only the engine's confirmed status counts as proven.
    if confirmed:
        add("verification_status", status, 1.5,
            "дефект подтверждён Verification Engine исполненной проверкой")
    elif refuted:
        add("verification_status", status, -3.0,
            "гипотеза опровергнута Verification Engine")
    else:
        add("verification_status", status or "unverified", 0.0,
            "дефект не подтверждён: потенциальная уязвимость не считается подтверждённой")

    surface = str(finding.get("surface") or _finding_inner(finding).get("surface")
                  or "").lower()
    remote = surface in ("tls", "certificate", "endpoint", "config", "cloud")
    preconds = _preconditions(finding)
    lowered = " ".join(preconds)
    if _REMOTE_HINTS.search(lowered):
        add("remote_exposure", "preconditions", 1.0,
            "предусловия указывают на удалённое воздействие")
    elif _LOCAL_HINTS.search(lowered):
        add("remote_exposure", "preconditions", -1.0,
            "предусловия требуют локального или привилегированного доступа")
    elif remote:
        add("remote_exposure", surface, 1.0,
            f"поверхность {surface} доступна удалённо")
    elif rubric.get("remote"):
        add("remote_exposure", "class", 0.5,
            "класс дефекта в принципе достижим удалённо")
    else:
        add("remote_exposure", "local", 0.0,
            "удалённое воздействие не следует из данных находки")

    reach = str(finding.get("reachability")
                or _finding_inner(finding).get("reachability") or "").lower()
    if reach == "reachable":
        add("reachability", reach, 1.0, "уязвимая функция достижима")
    elif reach == "unreachable":
        add("reachability", reach, -1.5, "уязвимая функция недостижима")
    else:
        add("reachability", reach or "unknown", 0.0,
            "достижимость не установлена и не повышается предположением")

    tainted = bool(finding.get("tainted") or _finding_inner(finding).get("tainted"))
    exploit = str(finding.get("exploitability")
                  or _finding_inner(finding).get("exploitability") or "").lower()
    if tainted:
        add("attacker_input_control", True, 1.0,
            "входные данные атакующего доходят до уязвимой операции (taint)")
    elif exploit == "likely":
        add("attacker_input_control", exploit, 1.0,
            "эксплуатируемость оценена как вероятная по достижимости и taint")
    elif exploit == "possible":
        add("attacker_input_control", exploit, 0.5,
            "эксплуатируемость возможна по достижимости")
    else:
        add("attacker_input_control", False, 0.0,
            "контроль атакующего над входными данными не доказан")

    defenses = []
    for source in (finding, _finding_inner(finding)):
        for key in ("defenses", "mitigations"):
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                defenses.append(value.strip())
            elif isinstance(value, (list, tuple)):
                defenses.extend(str(item).strip() for item in value if str(item).strip())
    if defenses:
        add("defenses", defenses, -1.0,
            "названы защитные механизмы: " + "; ".join(defenses))
    else:
        add("defenses", [], 0.0, "защитные механизмы не указаны")

    # LLM opinion and detector confidence are deliberately not read.
    add("llm_opinion", "ignored", 0.0,
        "мнение LLM не повышает оценку (§10.2)")

    raw = base + sum(item["points"] for item in factors)
    score = max(0.0, min(10.0, raw))
    band = "critical"
    for limit, name in _BAND_LIMITS:
        if score < limit:
            band = name
            break
    capped = ""
    if band == "critical" and not confirmed:
        band = "high"
        capped = "critical доступен только подтверждённому Verification Engine дефекту"
    if refuted:
        band = "low"
        score = min(score, 2.0)
        capped = "опровергнутая гипотеза не является риском"
    file, line = _location(finding)
    return {
        "schema": SCHEMA,
        "model": MODEL,
        "finding_id": str(finding.get("id") or ""),
        "defect_class": klass,
        "location": {"file": file, "line": line},
        "status": "confirmed" if confirmed else ("refuted" if refuted else "potential"),
        "confirmed": confirmed,
        "band": band,
        "score": round(score, 2),
        "score_scope": f"class:{klass}",
        "capped": capped,
        "class_rubric": {
            "violated_property": rubric["violated_property"],
            "property_weight": rubric["property_weight"],
            "damage_weight": rubric["damage_weight"],
        },
        "factors": factors,
        "explanation": [
            f"{item['name']}={item['value']} ({item['points']:+g}): {item['reason']}"
            for item in factors
        ],
        "changed_pq_readiness": False,
        "changed_risk_today": False,
    }


def assess_all(findings: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Assess findings separately per defect class (no cross-class total)."""
    assessments = [assess(finding) for finding in findings]
    by_class: dict[str, list[dict[str, Any]]] = {}
    for item in assessments:
        by_class.setdefault(item["defect_class"], []).append(item)
    summary = {
        klass: {
            "count": len(items),
            "bands": {
                band: sum(1 for item in items if item["band"] == band)
                for band in BANDS
            },
            "confirmed": sum(1 for item in items if item["confirmed"]),
        }
        for klass, items in sorted(by_class.items())
    }
    return {
        "schema": SCHEMA,
        "model": MODEL,
        "assessments": assessments,
        "by_class": summary,
        "note": "оценка считается отдельно внутри класса дефекта; общего "
                "межклассового score нет; PQ Readiness и Risk Today не изменяются",
    }
