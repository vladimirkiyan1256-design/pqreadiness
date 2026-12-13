# Как pqreadiness классифицирует, оценивает и объясняет

Документ описывает три вещи по коду: правила распознавания криптографии,
расчёт оценки и инструкции, по которым строится отчёт. Каждая цитата ниже —
дословная строка из указанного файла и строки; номера проверены по дереву
при написании документа.

## 1. Классификация: как находится алгоритм

Обход дерева пропускает служебные каталоги, дальше решает расширение файла.

- `pqreadiness/detect/source.py:15` — «SKIP_DIRS = {»
- `pqreadiness/detect/source.py:21` — «CODE_EXTENSIONS = {» — 22 расширения, включая `sol` и `rs`
- `pqreadiness/detect/source.py:32` — «MAX_FILE_BYTES = 2_000_000»
- `pqreadiness/detect/source.py:40` — «_CHUNK_START = re.compile(» — файл больше 2 МБ не пропускается, а режется по началам функций: арифметика полей в risc0 и sp1 живёт в мегабайтных файлах
- `pqreadiness/detect/source.py:163` — «found = python_ast.scan_python(location, text)» — Python разбирается по AST
- `pqreadiness/detect/source.py:171` — «found = patterns.scan_text(location, text, extension)» — остальные языки — регулярные правила
- `pqreadiness/detect/source.py:172` — «found += misuse.scan_file(location, text, extension)» — баги реализации ищутся отдельно от выбора алгоритма

Правила. Каждое привязано к набору языков; совпадения в комментариях и строках
отсекаются, кроме маркеров происхождения («ported from»), чтобы порт не считался
использованием.

- `pqreadiness/detect/patterns.py:225` — «RULES: list[tuple[frozenset[str], re.Pattern[str], Resolver]] = [»
- `pqreadiness/detect/patterns.py:596` — «def scan_text(path: str, text: str, extension: str) -> list[tuple[AlgorithmInfo, int, str]]:»
- `pqreadiness/detect/patterns.py:606` — «if kind == "comment" and not lexer.is_provenance(masked.region(match.start())):»
- `pqreadiness/detect/patterns.py:19` — «_NAME_MAP = {» — 41 имя из строк и конфигов сводится к ключу реестра (`md4` → `md5`, `bn128` → `bn254`)

Справочник. У каждого алгоритма есть семейство, тяжесть, квантовая уязвимость,
устаревание и замена; параметр уточняет тяжесть.

- `pqreadiness/registry.py:35` — «ALGORITHMS: dict[str, AlgorithmInfo] = {» — 49 алгоритмов и 5 протоколов
- `pqreadiness/registry.py:353` — «def lookup(key: str) -> AlgorithmInfo | None:» — синонимы (`bls`, `alt_bn128`) сводятся к одной записи
- `pqreadiness/registry.py:368` — «def rsa_info(bits: int | None) -> AlgorithmInfo:» — ниже 2048 бит тяжесть поднимается до critical
- `pqreadiness/registry.py:409` — «BUG_KEYS = frozenset({» — 15 классов багов реализации
- `pqreadiness/detect/misuse.py:710` — «LANG_OF_EXT = {"go": "go", "rs": "rs", "py": "py", "sol": "sol",» — язык без записи здесь не получает ни одного класса багов

Для C дополнительно строится граф достижимости от публичного API, чтобы мёртвый
код не считался живой уязвимостью.

- `pqreadiness/detect/reach.py:326` — «def analyze(base: Path, files: list[str],»
- `pqreadiness/detect/reach.py:299` — «def classify(self, path: str, line: int | None) -> tuple[str, str, bool]:»

## 2. Scoring: баллы, буквы и штрафы

Штраф за находку зависит от тяжести и от поверхности, где она найдена.

- `pqreadiness/score.py:9` — «SEVERITY_PENALTY = {"critical": 22.0, "high": 12.0, "medium": 6.0, "low": 2.0, "info": 0.0}»
- `pqreadiness/score.py:12` — «SURFACE_WEIGHT = {"source": 1.0, "config": 1.1, "tls": 1.3, "certificate": 1.2}»
- `pqreadiness/score.py:13` — «MAX_ASSET_PENALTY = 30.0» — потолок на одну находку
- `pqreadiness/score.py:149` — «legacy = base * 1.4 if info.quantum_vulnerable and asset.surface in QUANTUM_EXPOSED_SURFACES \» — перехваченный трафик на периметре стоит дороже

Повторы одного алгоритма демпфируются, иначе триста слабых мест и пять дают
одинаковый ноль.

- `pqreadiness/score.py:14` — «REPEAT_FACTORS = (1.0, 0.5, 0.25)»
- `pqreadiness/score.py:15` — «REPEAT_FLOOR = 0.1»
- `pqreadiness/score.py:96` — «def damped_total(penalties: list[float]) -> float:»

Две оси: «сломано уже сегодня» и «квантово-уязвимо, но пока рабочее».

- `pqreadiness/score.py:84` — «def axis_for(asset: CryptoAsset) -> str:»
- `pqreadiness/score.py:16` — «AXIS_CAP = {"risk": 85.0, "pq": 75.0}»

Зависимости: баллы по тяжести CVE, CVE из KEV дороже в полтора раза, общий
потолок 24, у bounty-профиля ещё и множитель 0.4.

- `pqreadiness/score.py:10` — «DEP_PENALTY = {"critical": 9.0, "high": 6.0, "medium": 3.0, "low": 1.0, "info": 0.0}»
- `pqreadiness/score.py:11` — «DEP_CAP = 24.0»
- `pqreadiness/score.py:207` — «dep_total_penalty = min(damped_total(dep_penalties) * prof.dependency_scale,»

Балл и буква.

- `pqreadiness/score.py:216` — «final = round(max(0.0, 100.0 - totals["risk"] - dep_total_penalty), 1)»
- `pqreadiness/score.py:72` — «def grade_for(score: float) -> str:» — A от 85, B от 70, C от 55, D от 40, ниже — F

Буква режется по худшей причине, и причина печатается рядом с баллом.

- `pqreadiness/score.py:233` — «if risk_counts.get("critical") and "FDCBA".index(grade) > "FDCBA".index("D"):»
- `pqreadiness/score.py:236` — «elif risk_counts.get("high") and "FDCBA".index(grade) > "FDCBA".index("B"):»
- `pqreadiness/score.py:239` — «if dep_counts.get("critical") and "FDCBA".index(grade) > "FDCBA".index("D"):»

Профили меняют только веса поверхностей, но не то, что сломано сегодня.

- `pqreadiness/profiles.py:30` — «surface_weights={» — enterprise-pqc: tls 1.6, certificate 1.5, source 0.7
- `pqreadiness/profiles.py:45` — «surface_weights={» — web3: source 1.3, tls 0.8, кривые вынесены отдельной метрикой
- `pqreadiness/profiles.py:61` — «surface_weights={» — bounty: source 1.7, dependency 0.4
- `pqreadiness/score.py:218` — «zk_penalty_total = round(min(damped_total(zk_curve_penalties), AXIS_CAP["pq"]), 1) \» — PQ для ZK-примитивов считается своей осью
- `pqreadiness/score.py:224` — «migration_final = round(100.0 * migration_swap / migration_total, 1) \» — доля находок, закрываемых заменой на месте

## 3. Промпты и инструкции

Конвейер агентов детерминированный: стадии считают то же, что и обычный скан, и
LLM в нём не участвует. Рекомендации строятся правилами.

- `pqreadiness/agents/stages.py:23` — «class IntakeAgent(Agent):»
- `pqreadiness/agents/stages.py:85` — «class PlannerAgent(Agent):»
- `pqreadiness/agents/stages.py:101` — «class CriticAgent(Agent):»
- `pqreadiness/planning.py:96` — «title="Волна 1 — внешний периметр, 0–3 месяца",»
- `pqreadiness/planning.py:108` — «title="Волна 2 — код и конфигурация, 1–6 месяцев",»
- `pqreadiness/planning.py:127` — «title="Волна 3 — переработка схемы и корни доверия, 6–18 месяцев",»

Единственный промпт — для переписывания находок в объяснения. Он включается
флагом `--explanations` и только при наличии ключа.

- `pqreadiness/llm/explain.py:10` — «SYSTEM_PROMPT = (»
- `pqreadiness/llm/explain.py:13` — «"summary explains the concrete risk in at most two sentences and may only use facts "»
- `pqreadiness/llm/explain.py:15` — «"Never invent algorithms, APIs or files. If the input is insufficient, return an empty patch. "»
- `pqreadiness/llm/explain.py:19` — «"algorithm: prefer them over general knowledge and never contradict them."»
- `pqreadiness/llm/explain.py:153` — «raw = client.complete(SYSTEM_PROMPT, json.dumps(payload, ensure_ascii=False))»
- `pqreadiness/llm/explain.py:93` — «def rule_explanation(finding, history: tuple[str, ...] = ()) -> Explanation:» — без ключа или при плохом JSON текст собирается правилом
- `pqreadiness/cli.py:421` — «client = client_from_env() if getattr(args, "explain", False) else None»

Чтобы перепроверить цитаты после правок, достаточно найти в документе пару
`path:line` и сверить её с содержимым строки в коде — все пары собраны из
текущего дерева и проверены при написании.
