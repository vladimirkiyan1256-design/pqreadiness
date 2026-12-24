# LLM Discovery Engine (§5)

Код: `pqreadiness/llm/` — `client.py`, `context.py`, `hypothesis.py`,
`explain.py`, `discovery.py`, `pipeline.py`, `evals.py`.

## Назначение и границы

LLM — дополнительный аналитический механизм для ошибок реализации, которые
не покрыты правилами. Модель возвращает только неподтверждённые гипотезы
(`status: unverified`), они пишутся в `hypotheses.json` и никогда не попадают
в `scan.json`; продвинуть гипотезу в находку может только верификатор
(`pqreadiness verify`). Модель не исполняет код, не пишет файлы, не
назначает `confirmed`; внешний провайдер вызывается только по явному
согласию (`--llm-allow-external` / `--allow-external`), локальный endpoint
(localhost/127.0.0.1) — без него.

## Контекст и безопасность

`build_context` собирает ограниченный пакет: целевой участок, AST, соседей,
вызовы, data-flow, импорты, библиотеки, крипто-активы, находки, требования,
advisories. Секреты маскируются, код оборачивается маркерами
`<<<UNTRUSTED_PROJECT_DATA … END_UNTRUSTED_PROJECT_DATA>>>`; инъекции в
комментариях остаются данными и не меняют правила.

## Prompt-версии и трассировка

У каждого режима (`explain`, `deep`, `discovery`) своя версия промпта в
`PROMPT_VERSIONS`. Она и метрики вызова пишутся в каждую запись audit log:
`prompt_version`, `structured`, `attempts`, `duration_ms`, `prompt_tokens`,
`completion_tokens`, `estimated_tokens`, `status`, `error`. В audit нет
текста промпта, ответа и секретов — только хэш и размеры. В `hypotheses.json`
есть `prompt_versions`, `usage` (`calls`, `prompt_tokens`,
`completion_tokens`, `estimated_tokens`, `cost_usd`, `latency_ms`) и
`budget`.

## Structured output

Если у клиента есть `structured_output=True` и метод `complete_structured`,
запрос идёт с `response_format`:

- `discovery` — `json_schema` с обёрткой `{"hypotheses": [...]}` по схеме
  `HYPOTHESIS_SCHEMA` (служебные `$schema`/`title` снимаются);
- `explain` — `json_schema` с `{"explanations": [...]}`;
- `deep` — `json_object`.

Клиент без этого метода (например, локальная обёртка или тестовый fake)
работает через обычный `complete`; проверка ответа по репозиторию остаётся
обязательной в обоих случаях. Включение: `PQREADINESS_LLM_STRUCTURED_OUTPUT=1`.

## Лимиты, ретраи, таймауты

- `Budget(max_tokens, max_cost_usd, cost_per_1k_tokens, max_calls,
  prompt_cost_per_1k, completion_cost_per_1k, max_attempts, model_prices)`:
  токены — оценка на вызов; `max_calls` ограничивает логические вызовы
  (сайты/кейсы), `max_attempts` (0 — без лимита) — фактические HTTP-попытки
  вместе с ретраями; стоимость — суммарно за прогон через общий
  `UsageTracker` (`runs`, `calls`, `prompt_tokens`, `completion_tokens`,
  `cost_usd`, `latency_ms`, `model`, `prices`). Prompt- и completion-токены
  считаются по своим ценам: `prompt_cost_per_1k`/`completion_cost_per_1k`,
  таблица моделей `PQREADINESS_LLM_PRICES` (JSON
  `{"model": {"prompt_per_1k": …, "completion_per_1k": …}}`, совпадение по
  точному имени, затем по самому длинному префиксу), иначе общая ставка
  `cost_per_1k_tokens`. До вызова стоимость оценивается, после вызова
  пересчитывается по фактическим токенам из ответа endpoint (`usage`), и
  превышение `max_cost_usd` фиксируется в `errors` и audit
  (`status: budget-exceeded`); следующий вызов блокируется.
- CLI `scan --llm`: `--llm-max-calls N` (по умолчанию — по одному на сайт,
  не больше 8), `--llm-max-tokens N` (8000 на вызов),
  `--llm-max-cost-usd USD` (`0` — без лимита),
  `--llm-cost-per-1k-tokens USD`, `--llm-prompt-cost-per-1k-tokens USD`,
  `--llm-completion-cost-per-1k-tokens USD`, `--llm-max-attempts N`,
  `--llm-retries N` (по умолчанию 1, максимум 10).
- Ретраи: экспоненциальный backoff (0.5 s, ×2, не больше 8 s), `Retry-After`
  учитывается; HTTP 429/5xx и сетевой таймаут — повторяемые, HTTP 4xx и
  не-JSON ответ — нет (не повторяются).
- Таймаут запроса: `PQREADINESS_LLM_TIMEOUT` (секунды, по умолчанию 30).

## Eval-набор

Набор: `tests/fixtures/llm_eval/cases.json` и проект
`tests/fixtures/llm_eval/project/` — два реальных дефекта (MD5-KDF,
статический IV), безопасный код и ответ с выдуманной строкой/функцией
(проверяет, что валидатор отклоняет неподтверждённые утверждения).
Ответы модели записаны в кейсах, поэтому в CI прогон детерминированный
(replay-клиент, без сети): очередь ответов на ключ `(file, line)` позволяет
нескольким кейсам одной локации иметь свои ответы, а `--repeat` перематывает
очереди для каждого прогона. Исключение внутри кейса даёт `status: error`
(не «correct»), общий статус отчёта — `ok` / `partial` / `error`, при `error`
CLI возвращает 1.

```bash
pqreadiness llm-eval tests/fixtures/llm_eval/cases.json \
    --out llm-eval.json --markdown llm-eval.md \
    --repeat 2 --cost-per-1k-tokens 0.15
```

Метрики: accuracy по кейсам (нет FP и FN), precision, recall, F1 (1-к-1
сопоставление валидных гипотез с ожидаемыми `(file, line, class)`),
`valid_hypothesis_rate`, `unsupported_claim_rate` (доля отклонённых
валидатором), `evidence_location_accuracy`, `calls`, `latency_ms_total` /
`latency_ms_avg_per_case`, `prompt_tokens`/`completion_tokens`, `cost_usd`,
`repeatability` при `--repeat > 1`. Против живого провайдера: `--client env
--allow-external` (ключ в `PQREADINESS_LLM_API_KEY`).

Ограничения: набор маленький и синтетический; replay-метрики проверяют
конвейер и валидатор, а не качество модели; для оценки модели нужен прогон
с живым провайдером.

## CI

В `.github/workflows/crypto-readiness.yml` живые шаги `Run LLM discovery` и
`Upload LLM hypotheses` включаются только при ручном запуске
`workflow_dispatch` с `llm=true`; нужен секрет `PQREADINESS_LLM_API_KEY`, а
для внешнего endpoint — ещё и `llm-allow-external=true`. Обычный прогон тестов
всегда проверяет тот же конвейер офлайн через replay-набор `llm-eval`.
