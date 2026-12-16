# Покрытие bounty-детекторов (мастер-ТЗ §3.1)

Инвентаризация существующих детекторов на baseline
`45459215a08438380ffdebb6ae12640e24530e96` (`integration/proof-merge-v4`
после merge PR #42). Цифры реестра — `pqreadiness/registry.py`: 83 алгоритма,
36 bug-классов `BUG_KEYS`, 5 протоколов.

## Метод

1. Список правил взят из `registry.BUG_KEYS` (36 ключей), реализация — в
   `pqreadiness/detect/misuse.py`.
2. Прогнан полный набор `pytest -q` на baseline (1209 passed), включая
   `tests/test_misuse.py` (на baseline 182 теста; после добавления — 183).
   Добавлен тест
   `test_go_aggregate_verify_is_flagged_as_batch_verification`, закрывающий
   отсутствие прямого assertion на `batch-verification` в Go (перенесено из
   устаревшего PR #17).
3. Повторный скан `examples/demo-app` дал те же 4 находки и 16 записей по
   зависимостям, что и в `pqreadiness-out/`.

## Правила `BUG_KEYS` (36)

| Правило | Что находит | Класс §3.2 / §3.3 |
| --- | --- | --- |
| `aead-nonce-reuse` | повтор/предсказуемость nonce AEAD | A |
| `ecdsa-nonce-reuse` | один nonce в двух ECDSA-подписях | B |
| `ecdsa-nonce-weak` | ECDSA nonce из предсказуемого источника | B |
| `tls-verify-disabled` | отключена проверка сертификата | C |
| `sol-unchecked-ecrecover` | результат `ecrecover` не проверен | C |
| `sigverify-result-ignored` | результат проверки подписи проигнорирован | C |
| `sigverify-fail-open` | проверка подписи падает открыто | C |
| `verify-error-swallowed` | ошибка проверки проглочена пустым `except` | C |
| `bls-unchecked-point` | точка BLS без проверки подгруппы | D |
| `bls-unchecked-scalar` | BLS-скаляр без `Fr`-проверки | D |
| `bls-empty-aggregate` | агрегатная проверка без проверки пустого набора | D |
| `bls-infinity-point` | принята точка на бесконечности | D |
| `batch-verification` | пакетная проверка без анализа транскрипта | D |
| `hash-domain-separation` | хеш переиспользован без domain tag | E |
| `key-reuse-across-primitives` | один ключ для шифрования и MAC | E / G |
| `fiat-shamir-transcript-tag` | challenge Fiat–Shamir без domain tag | F |
| `fs-challenge-missing-statement` | challenge не покрывает statement | F |
| `pbkdf2-low-iterations` | мало итераций PBKDF2 | G |
| `weak-random-key` | ключ/nonce из некриптографического RNG | G |
| `static-iv` | фиксированный IV/nonce | G |
| `hkdf-missing-info` | HKDF без info/context | G |
| `jwt-alg-from-token` | `alg` берётся из заголовка токена | H |
| `jwt-kid-key-lookup` | `kid` попадает в путь/URL/запрос | H |
| `jwt-unverified-decode` | JWT декодирован без проверки подписи | H |
| `mac-compare-non-constant` | MAC/тег сравнён через `==`/`bytes.Equal` | I |
| `constant-time-compare` | секрет сравнивается `memcmp`/`strcmp` | I |
| `mac-verify-key-mismatch` | MAC проверяется ключом, которым не подписывали | I |
| `decrypt-before-verify` | расшифровка до проверки аутентификации | I |
| `shared-cipher-state` | изменяемое состояние шифра переиспользовано | I |
| `secret-logged` | секрет/приватный ключ пишется в лог | J |
| `secret-in-exception` | секрет в тексте исключения | J |
| `ecb-mode` | AES в режиме ECB | §3.3 |
| `rsa-no-padding` | RSA без padding (textbook RSA) | §3.3 |
| `rsa-pkcs1-encrypt` | шифрование RSA PKCS#1 v1.5 | §3.3 |
| `sol-ecrecover-malleable` | `ecrecover` без EIP-2 границы `s` | §3.3 |
| `sol-weak-randomness` | случайность из полей блокчейна | §3.3 |

## Соответствие классам §3.2

| Класс §3.2 | Состояние |
| --- | --- |
| A. AEAD Nonce Reuse | закрыт: `aead-nonce-reuse` |
| B. ECDSA Nonce Security | закрыт: `ecdsa-nonce-reuse`, `ecdsa-nonce-weak` |
| C. Signature Verification Bypass | закрыт: `tls-verify-disabled`, `sol-unchecked-ecrecover`, `sigverify-result-ignored`, `sigverify-fail-open`, `verify-error-swallowed` |
| D. BLS Validation | закрыт: `bls-*`, `batch-verification` |
| E. Domain Separation | закрыт: `hash-domain-separation`, `key-reuse-across-primitives` |
| F. Fiat–Shamir Soundness | закрыт: `fiat-shamir-transcript-tag`, `fs-challenge-missing-statement` |
| G. Key Derivation Misuse | закрыт: `pbkdf2-low-iterations`, `weak-random-key`, `static-iv`, `hkdf-missing-info` |
| H. JWT and Token Confusion | закрыт: `jwt-alg-from-token`, `jwt-kid-key-lookup`, `jwt-unverified-decode` |
| I. MAC and Authentication Logic | закрыт: `mac-compare-non-constant`, `constant-time-compare`, `mac-verify-key-mismatch`, `decrypt-before-verify`, `shared-cipher-state` |
| J. Secret Lifecycle | закрыт: `secret-logged`, `secret-in-exception` |

Покрытие классов A–J закрыто набором правил; оставшиеся пробелы относятся к
§3.3/§4.2 (padding oracle, CBC misuse, параметры и генерация RSA, invalid
point для ECDH/ECDSA, small subgroup, downgrade, серверные TLS-auth, unsafe
custom crypto) и описаны в `docs/detector-backlog.md`.

## Известные ограничения

* Детекция текстовая/по AST без полного потока данных: правила решают по
  своему контексту, `xmodule/flow.py` даёт только подтверждённые/гипотетические
  пути для поддерживаемых каналов.
* Отсутствие находки не доказывает отсутствие дефекта (так же записано в
  паспорте отчёта).
* Прямых тестов на каждое правило — не менее одного regression-теста в
  `tests/test_misuse.py`; для правил без собственного assertion добавлены
  точечные (`batch-verification` в Go).
