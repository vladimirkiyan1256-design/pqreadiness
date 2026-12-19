# Backlog: дополнительные классы детекторов (§3.3)

§3.3 мастер-ТЗ требует не реализацию, а backlog: каждый класс ниже получает
техническое обоснование, сигналы для детектора и план тестовой базы. Сейчас в
реестре 102 записи (включая `bls12-381` и `bn254`); по каждому классу указано,
что уже покрыто и чего нет, — новый класс заводится только там, где покрытия
нет либо оно частичное.

Статус: все 15 классов реализованы в `pqreadiness/detect/backlog.py`, ключи
добавлены в `registry.ALGORITHMS`/`BUG_KEYS`, тесты — в
`tests/test_detector_backlog.py`.

Порядок — по приоритету ТЗ (P0 → P2), внутри — по цене реализации. Каждый
класс при реализации идёт отдельным PR по правилам §3.2: правило + запись в
реестре + тесты (флагируемые и тихие) + proof red + пересборка `pqreadiness-out/`.

## P0

### 1. Padding oracle conditions
- **Обоснование.** Ветвление или различающиеся ошибки после расшифровки блока
  дают оракул (CWE-209/CWE-696). Классика: CBC + PKCS#7 + «bad padding» в
  отдельной ветке.
- **Сигналы.** `except` с текстом про padding рядом с `decrypt(`, `unpad(` или
  `PKCS7`; разные коды ошибок для MAC и padding.
- **Что есть.** `ecb-mode`, `static-iv`, §7.4 «расшифровка до аутентификации».
  Padding-оракул как отдельный класс не покрыт.
- **Тестовая база.** Python (`cryptography`), Java (`Cipher` + `BadPaddingException`),
  Go; тихие случаи — AEAD и единая ошибка.

### 2. CBC mode misuse
- **Обоснование.** CBC без MAC, предсказуемый IV, ручное выравнивание (CWE-327).
- **Сигналы.** `AES.MODE_CBC` без HMAC рядом, IV из литерала или счётчика.
- **Что есть.** `static-iv` (частично), §7.4 «один ключ на шифр и MAC».
  Полное покрытие «CBC без MAC» — нет.
- **Тестовая база.** Python/Java/Go; тихий случай — CBC + Encrypt-then-MAC.

### 3. RSA padding and parameter misuse
- **Обоснование.** PKCS#1 v1.5 для шифрования, `RSA_NO_PADDING`, малый размер
  ключа, малый или чётный публичный показатель (CWE-780/CWE-326).
- **Что есть.** `rsa-no-padding`, `rsa-pkcs1-encrypt`, `rsa-key-too-small`,
  `rsa-public-exponent` — покрыто. Показатель `e` вне 65537 сам по себе
  уязвимостью не считается: флагуются только значения меньше 65537 и чётные.
- **Что осталось.** Ничего для этого класса.
- **Тестовая база.** Python, Java, Go; тихие — 2048/3072, e=65537 и e=65539.

### 4. RSA key generation defects
- **Обоснование.** Общий модуль между ключами, малая энтропия p/q, повторное
  использование простых (CWE-338/CWE-326).
- **Сигналы.** `RSA.generate(` с фиксированным seed, общий `p`/`q` в коде,
  генерация из `random` вместо `secrets`.
- **Что есть.** `weak-random-key` частично (источник случайности).
- **Тестовая база.** Python (`rsa`, `cryptography`); проверка на `getPrime`
  из `random`.

### 5. Weak elliptic curve validation
- **Обоснование.** Точка не проверена, кривая не из белого списка, своя кривая
  (CWE-327/CWE-347).
- **Что есть.** `ec-weak-curve`, `bls-unchecked-point` — частично; для ECDH/ECDSA
  отдельной проверки точки нет.
- **Тестовая база.** Python (`ecdsa`, `cryptography`), Go (`elliptic`).

### 6. Invalid point handling
- **Обоснование.** Приём точки без `from_encoded_point`/`IsOnCurve`
  (CWE-20 → invalid curve attack).
- **Сигналы.** `PublicKey`/`Point` из байтов без проверки на кривой.
- **Что есть.** `bls-unchecked-point` — только BLS.
- **Тестовая база.** Go (`elliptic.Unmarshal` без проверки), Python.

### 7. Small subgroup attacks
- **Обоснование.** Приём элемента без проверки порядка в подгруппе
  (CWE-325/CWE-347). Актуально для DH и EC.
- **Сигналы.** DH с `p` из конфига без `q`-проверки, точка без умножения на
  cofactor.
- **Что есть.** `dh` — как примитив, без проверки подгруппы.
- **Тестовая база.** Python (`pyca/cryptography` DH), Go.

## P1

### 8. Cryptographic downgrade
- **Обоснование.** Выбор алгоритма из удалённого предложения, fallback на слабое
  (CWE-757/CWE-326).
- **Сигналы.** `min_version` ниже TLS1.2, итог алгоритма из ответа сервера,
  `if not strong: use md5`.
- **Что есть.** `tls-verify-disabled` — про проверку сертификата, не про версию.
- **Тестовая база.** Python (`ssl.SSLContext`), Java (`SSLContext`), Go (`tls.Config`).

### 9. Protocol transcript confusion
- **Обоснование.** В хеш попадает не весь транскрипт либо разные стороны
  хешируют разное (CWE-115/CWE-347).
- **Что есть.** `fiat-shamir-transcript-tag`, `fs-challenge-missing-statement`,
  `hash-domain-separation` — покрывает FS; межпротокольный транскрипт — нет.
- **Тестовая база.** Python/Go; тихий случай — полный транскрипт с меткой.

### 10. Cross-protocol key reuse
- **Обоснование.** Один ключ на два протокола или на подпись и шифрование
  (CWE-323).
- **Что есть.** §7.4 «один ключ на шифр и MAC»; `hkdf-missing-info`.
  Кросс-протокольное повторное использование — нет.
- **Тестовая база.** Python/Go; тихий случай — отдельный ключ на протокол.

### 11. Certificate validation bypass
- **Обоснование.** Отключённая проверка, свой `verify_callback`, доверие любому
  сертификату (CWE-295).
- **Что есть.** `tls-verify-disabled` (Python/Node/Go/Java частично).
- **Что осталось.** Проверка только цепочки без имени хоста; `InsecureSkipVerify`
  в Go уже покрыт — расширить на Java/JS.
- **Тестовая база.** Java (`TrustManager` пустой), Node (`rejectUnauthorized:false`).

### 12. TLS authentication mistakes
- **Обоснование.** Клиентский сертификат не проверяется, PSK без идентичности, mutual TLS
  только на одной стороне (CWE-295).
- **Сигналы.** `verify_mode = CERT_NONE`, `clientAuth` не задан.
- **Что есть.** Пересекается с `tls-verify-disabled`; серверная сторона — нет.
- **Тестовая база.** Python `ssl`, Go `tls.Config` без `ClientAuth`.

### 13. Side-channel-sensitive control flow
- **Обоснование.** Сравнение секретов с ранним выходом, ветвление по байтам
  ключа (CWE-208).
- **Что есть.** `constant-time-compare`, `mac-compare-non-constant` — покрыто
  для сравнения; ветвление по секрету — нет.
- **Тестовая база.** Python/Go/Rust; тихий — `hmac.compare_digest`.

## P2

### 14. Unsafe custom cryptographic constructions
- **Обоснование.** Самодельные конструкции из примитивов без обоснования
  (CWE-327/CWE-1240).
- **Сигналы.** XOR «шифрование», `encrypt` = hash(key + msg), самодельный MAC.
- **Что есть.** Ничего систематического.
- **Тестовая база.** Python/JS; тихий — вызов стандартной библиотеки.
  Осторожно: класс эвристический, пороги настраиваются на живом корпусе.

### 15. Randomness and entropy failures
- **Обоснование.** `random` вместо `secrets`/`crypto.randomBytes`, seed из
  времени, предсказуемый nonce (CWE-338/CWE-330).
- **Что есть.** `weak-random-key`, `ecdsa-nonce-weak`, `sol-weak-randomness`.
  Покрытие частичное: нет «seed из времени» и «`random` для nonce».
- **Тестовая база.** Python/JS/Go/Java; тихие — `secrets`, `os.urandom`,
  `crypto/rand`.

## Как заводится класс

1. Правило в `pqreadiness/detect/misuse.py` (или `patterns.py`, если достаточно
   имени примитива) и запись в `pqreadiness/registry.py` с CWE и явными
   ограничениями в `note`.
2. Тесты в `tests/test_misuse.py`: флагируемые случаи на реальном API библиотеки,
   тихие — на корректном коде; proof red (без правила тест падает).
3. Пересборка `pqreadiness-out/` и `scripts/check_reports.py --write`; проверка
   отчёта на 390/1280 px и постранично в PDF.
4. Отдельный PR; стек продолжается поверх предыдущего, пока те не слиты.
