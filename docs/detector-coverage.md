# Покрытие bounty-детекторов (мастер-ТЗ §3.1)

Инвентаризация существующих детекторов: что реально срабатывает, на чём
основано, какие языки покрыты и чего в коде нет. Состояние — HEAD `49633f8`;
цифры реестра см. в `docs/component-inventory.md`.

## Метод

1. Каждое правило реестра (`registry.BUG_KEYS` — 15 правил) прогнано на
   минимальном фикстуре на своём языке: все 15 дали находку.
2. Сверены тесты: у каждого правила есть regression-тест в
   `tests/test_misuse.py` (100 тестов); у `batch-verification` до этого
   прогона теста не было — добавлен
   `test_go_aggregate_verify_asks_for_a_transcript_review`.
3. Проверено на собственном коде: `pqreadiness` не содержит находок
   misuse-класса (все 15 — только информационные SHA-1/SHA-256 в реестре).

## Детекторы (реализация в `pqreadiness/detect/misuse.py`)

| Правило | Дефект | Языки | Основание детекции | Тест |
| --- | --- | --- | --- | --- |
| `tls-verify-disabled` | отключена проверка цепочки | py, js, java, go, c, rs | API флагов (`verify=False`, `InsecureSkipVerify`, `rejectUnauthorized:false`) | 19 |
| `ecb-mode` | ECB вместо AEAD/CBC | py, js, java, go, c, rs | вызов режима + класс/файл-исключение для примитива | 20 |
| `static-iv` | постоянный IV | py, js, java, go, c, rs | литерал рядом с вызовом шифрования, учитывается HKDF-salt | 39 |
| `weak-random-key` | ключ из `math/rand`/`random` | py, js, java, go, c, cs, rs | таблица API + проверка импорта и получателя значения | 39 |
| `rsa-pkcs1-encrypt` | шифрование PKCS#1 v1.5 | py, js, java, go, c, cs, rs | вызов `encrypt` у `PKCS1_v1_5` и аналоги | 20 |
| `rsa-no-padding` | `RSA_NO_PADDING` / `NoPadding` | py, js, java, go, c, cs, rs | константа режима; `base32.NoPadding` не считается | 14 |
| `mac-compare-non-constant` | сравнение MAC через `==` | py, js, java, go, rs, cs | переменная с MAC-именем в сравнении | 26 |
| `constant-time-compare` | `memcmp`/`bcmp` по секрету | c, cpp | вызов сравнения, аргументы похожи на секрет | 8 |
| `pbkdf2-low-iterations` | мало итераций KDF | py, js, java, go, c, rs | позиционный аргумент итераций по языкам | 21 |
| `batch-verification` | пакетная проверка без анализа транскрипта | go, rs | `AggregateVerify*`, `verify_aggregate_kzg_proof` | 1 |
| `bls-unchecked-point` | точка BLS без проверки подгруппы | c, go, rs | `blst_p1_uncompress`, Go/`rs` аналоги + guard рядом | 24 |
| `bls-unchecked-scalar` | скаляр без `Fr`-проверки | c, go, rs | `blst_scalar_from_*` + guard | 24 |
| `sol-unchecked-ecrecover` | `ecrecover` без проверки результата | sol | результат не проверен на `address(0)`/сравнение | 7 |
| `sol-ecrecover-malleable` | нет низкой границы `s` | sol | `s <= 0x7FF…B20A0` рядом; `ECDSA.recover` не считается | 3 |
| `sol-weak-randomness` | случайность из блокчейн-полей | sol | `blockhash`/`timestamp` приведён к числу или взят по модулю | 7 |

Общие свойства всех правил: контекст (`context`), импорты и алиасы
учитываются; связь вызова с переменной проверяется (переприсваивание
ломает находку); ложные срабатывания гасятся guard-правилами (тестовые
пути, `CRYPTO_memcmp`, `ECDSA.recover`, `base32.NoPadding`); лимит
`MAX_FINDINGS = 3` на правило в файле.

## Соответствие новым классам §3.2

| Класс §3.2 | Состояние |
| --- | --- |
| A. AEAD Nonce Reuse | нет правила |
| B. ECDSA Nonce Security | нет правила |
| C. Signature Verification Bypass | частично: `tls-verify-disabled`, `sol-unchecked-ecrecover` |
| D. BLS Validation | закрыт: point, scalar, batch |
| E. Domain Separation | нет правила |
| F. Fiat–Shamir Soundness | нет правила |
| G. Key Derivation Misuse | частично: `pbkdf2-low-iterations`, `weak-random-key`, `static-iv` |
| H. JWT and Token Confusion | нет правила (JWT `alg` распознаётся как актив, но не как дефект) |
| I. MAC and Authentication Logic | частично: `mac-compare-non-constant`, `constant-time-compare`, `batch-verification` |
| J. Secret Lifecycle | нет правила |

Шесть классов отсутствуют полностью (A, B, E, F, H, J), три покрыты
частично. Это и есть объём §3.2; реализовывать по одному классу
на PR, начиная с AEAD Nonce Reuse (P0 в ТЗ).

## Известные ограничения

* Детекция текстовая/по AST без полного потока данных: §7.3 добавляет
  пути, но правило всё равно решает по своему контексту.
* Отсутствие находки не доказывает отсутствие дефекта (так же записано в
  паспорте отчёта).
* Go/Rust BLS-правила не знают о более высокоуровневых обёртках
  (`blst` bindings через cgo) — только по именам вызовов.
