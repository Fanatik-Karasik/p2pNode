# P2P Coursework

Защищённая оверлейная P2P-сеть: Kademlia DHT, TLS 1.3 mTLS, E2E-туннели
с автоперестроением после отказа релея.

## Requirements
- Windows 11, Python 3.12+
- Docker Desktop (WSL2 backend)

## Setup
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Tests
```powershell

python -m pytest -q
```
## Docker check
```powershell

docker info | Select-String "Server Version"
docker run --rm hello-world
```

## Спринт 1 — Транспорт и кадрирование

| Критерий ТЗ | Статус |
|---|---|
| Заголовок кадра 24 байта, поля по ТЗ |  `HEADER_STRUCT = !BBH16sI` |
| `MAX_FRAME_PAYLOAD = 65536` |  константа + проверка в `encode_frame` |
| Проверка `payload_length` **до** выделения буфера |  в `_try_extract_one` проверка идёт сразу после распаковки заголовка, до любых операций с payload |
| 100 кадров переменной длины, склейка и разделение |  `test_one_hundred_frames_variable_length` |
| Частичный заголовок / частичный payload |  два отдельных теста |
| Неизвестный тип не ломает декодер |  `test_unknown_type_does_not_break_decoder` |
| Неверная версия отклоняется |  `test_unsupported_version_rejected` |


## Спринт 2 — Identity и Kademlia-core

| Критерий ТЗ | Статус |
|---|---|
|NodeID = SHA-256(canonical_encode(pubkey)) | identity.compute_node_id (canonical = raw 32 байта) |
|Детерминированный NodeID, без регенерации при старте | Identity.load_or_create + test_persistence_roundtrip |
|Пересчёт и сверка NodeID при получении pubkey | verify_node_id в _add_contact и find_node |
|XOR-метрика | xor_distance, тесты симметрии и нуля |
|k-bucket с ёмкостью и LRU-порядком | KBucket на OrderedDict |
|Проверка least-recently-seen перед вытеснением |AddResult.FULL → _try_ping(oldest) |
|ALPHA = 3 | lookup_node берёт [:self.alpha] кандидатов параллельно |
|Bootstrap через известные адреса | bootstrap() + _bootstrap_ping |
|PING, FIND_NODE | обработчики + ping(), find_node() |
|Цель, отсутствующая у инициатора, найдена через промежуточный узел | test_lookup_for_absent_target_via_intermediate |


## Спринт 3 — DHT-записи и репликация

| Критерий ТЗ | Статус |
|---|---|
|NodeRecord { node_id, pubkey, addresses[], sequence_number, issued_at, expires_at, signature }	| record.py |
|Ключ SHA-256("node:" ‖ NodeID)	| record_key | 
|Проверка node_id↔pubkey, подписи, TTL, формата адреса, монотонности seq | validate_record |
|Откат версии отклоняется | DHTStorage.store → StoreResult.ROLLBACK |
|Невалидная подпись отклоняется	| test_tampered_address_invalidates_signature, test_invalid_signature_rejected_by_node |
|TTL 120–300 с (по умолчанию 180) | DEFAULT_RECORD_TTL = 180.0, MAX_TTL = 300.0 |
|Republish ≤ TTL/2 | _republish_loop: asyncio.sleep(ttl/2) |
|STORE на 3 ближайших к ключу, успех при ≥2 подтверждениях | put_record |
|FIND_VALUE итеративный с ALPHA=3 | _iterative_find_value |
|Запись найдена после отказа одного хранителя | test_find_value_survives_one_holder_down |


## Спринт 4 — Защита канала (TLS 1.3 mTLS)

| Критерий ТЗ | Статус |
|---|---|
|TLS 1.3 с mTLS	| make_server_context (CERT_REQUIRED) + клиентский cert |
|Отключён TLS 1.2 и раньше | minimum_version = maximum_version = TLSv1_3 + test_tls1_2_client_rejected |
|Отключён 0-RTT | OP_NO_TICKET + отсутствие early data в Python ssl |
|Проверка ключа/сертификата удалённой стороны | extract_peer_node_id + OpenSSL chain verification |
|Привязка ключа к ожидаемому NodeID | assert_peer_matches в _rpc_call, _bootstrap_ping, _verify_peer |
|session_id + message_id для дедупликации | ReplayCache на (peer_cert_node_id, request_id) |
|Подмена identity public key → отказ | test_payload_sender_spoof_rejected |
|Несоответствие NodeID ключу → отказ | verify_node_id + TLS-binding |
|Replay в текущей сессии → отказ | test_replay_rejected_within_session |
|Replay из завершённой сессии → отказ | Новый TLS handshake = новые ключи, новый session.id |
|Подмена подписи DHT-записи → отказ | test_tampered_address_invalidates_signature |
|Откат sequence_number → отказ | test_rollback_rejected |

## Спринт 5 — Туннели и E2E

| Критерий ТЗ | Статус |
|---|---|
|Туннель через ≥2 релея | build_tunnel, test_build_tunnel_two_relays |
|Все узлы пути в состоянии ACTIVE | там же |
|Реле не имеют E2E-сессий (не видят plaintext) | assert "session" not in r1._tunnels[tid] |
|E2E-ключи сходятся крест-накрест | там же |
|Данные доходят через туннель | test_send_via_tunnel_delivers |
|Монотонный seq, TUNNEL_ACK | test_multiple_messages_ordered |
|TUNNEL_CLOSE → DEAD | test_close_tunnel_marks_dead |
|Валидация path (no duplicates, no self, min length) | test_build_tunnel_rejects_* |
|Отказ реле → автоперестроение | test_tunnel_recovers_after_relay_failure |


## Спринт 6 — Bootstrap-схемы, оркестратор, Docker

### Bootstrap-схемы

| Схема | Что делает | Уровень |
|---|---|---|
| `star` | Все узлы подключаются к первым `seed_count` (по умолчанию 1) | упрощённый |
| `ring` | Узел `i` подключается к `(i−1) mod N` | упрощённый |
| `tree` | Узел `i` подключается к `((i−1) // fanout)` | продвинутый |
| `multi_seed` | Первые `seed_count` узлов — семена, остальные подключаются ко всем | продвинутый |

### Оркестратор и метрики

`src/p2p/experiment/orchestrator.py` поднимает N узлов с TLS 1.3 mTLS,
применяет bootstrap-план, выполняет `refresh`, ждёт операционной
сходимости (два последовательных раунда ≥95% успешных lookup и ≤10%
изменения числа контактов), собирает контрольные lookup'ы с метриками
и запускает сценарии отказов.

`src/p2p/experiment/metrics.py` определяет три структуры:

- `LookupMetrics` — для каждого lookup: инициатор, цель, был ли target
  absent-before, число RPC, итераций, таймаутов, длительность, список
  опрошенных узлов (раздел 10.2 ТЗ);
- `ConvergenceRound` — успешность и число контактов по раундам;
- `NetworkSnapshot` — снимок всех routing table с методом
  `nondegenerate_check()`, который возвращает вердикт по каждому из
  шести критериев раздела 6 ТЗ.

### Проверка невырожденности DHT

`NetworkSnapshot.nondegenerate_check()` возвращает словарь с полями:

| Поле | Что проверяет |
|---|---|
| `pct_below_n_minus_1` | Доля узлов с таблицей `< N−1` контактов (критерий ≥80%) |
| `nodes_below_n_minus_1` | Абсолютное число таких узлов |
| `absent_before_lookups` | Lookup'ов, где цель отсутствовала у инициатора (критерий ≥30) |
| `lookups_with_intermediate` | Из них — прошедших через промежуточный узел |
| `criteria_80pct_below_n_minus_1` | Итоговый вердикт по 80% |
| `criteria_30_absent_lookups` | Итоговый вердикт по 30 lookup'ам |
| `criteria_all_have_intermediate` | Все absent-before lookup'ы использовали ≥1 промежуточный узел |

Дополнительно `Orchestrator._check_bootstrap_offline()` останавливает
bootstrap-узел и проверяет, что ранее присоединившиеся узлы продолжают
выполнять `FIND_NODE`.

### Сценарии отказов

- `_test_holder_failure` — публикует запись владельца, находит хранителей,
  останавливает одного, читает запись с не-хранителя. Результат —
  `HolderFailureResult` с флагом `find_value_success`.
- `_test_relay_failure` — строит туннель, отправляет сообщение, убивает
  первое реле, вызывает `send_reliable`, проверяет, что новый путь не
  содержит мёртвый узел и данные доходят. Результат —
  `RelayFailureResult` с `recovery_success` и `delivery_verified`.

|Критерий ТЗ | Статус
|---|---|
|Bootstrap-схемы star и ring (упрощённый уровень) | bootstrap.star, bootstrap.ring|
|Bootstrap-схемы tree и multi_seed (продвинутый) | bootstrap.tree, bootstrap.multi_seed|
|Рекомендуемый масштаб N = 12–15, K_BUCKET_SIZE = 3 | N=12, k=3|
|Не менее 80% узлов имеют в таблице < N−1 контактов | 12/12 = 100%|
|Контрольный набор ≥30 lookup'ов с целью, отсутствующей у инициатора | 30/30 absent-before|
|Каждый absent-before lookup использует ≥1 промежуточный DHT-узел | 30/30 с промежуточным|
|После отключения bootstrap-узла lookup продолжает работать | bootstrap_offline_ok = true|
|Размеры таблиц, заполнение k-bucket, RPC и итерации сохраняются | NetworkSnapshot.bucket_fill, LookupMetrics|
|Отключение хранителя и повторный FIND_VALUE | holder_failure.find_value_success = true|
|Отключение активного релея и восстановление доставки | relay_failure.recovery_success = true|
|Операционная сходимость: два раунда ≥95% успешных lookup | converged = true за 1.5 с|
|Dockerfile + Compose для N=12 | 12 контейнеров Up (healthy)|
|Отдельный identity-ключ у каждого узла | 12 уникальных NodeID из /data/identity|
|Сырые CSV/JSON отдельно от графиков | result.json, summary.json, lookups.csv, convergence.csv|
|Параметры вынесены в CLI, не требуют правки кода | --n, --k, --alpha, --r, --scheme, --seed, --runs|
|Воспроизводимость: 5 независимых запусков на конфигурацию | --runs 5 + all_runs_summary.json|

## Спринт 7 — Статистическая обработка и материалы для записки

| Файл | Назначение |
|---|---|
| `scripts/run_all_schemes.py` | Пакетный прогон 4 схем × 5 прогонов с общим seed |
| `scripts/build_report.py` | Сводная таблица (JSON + Markdown) и 4 графика из сырых CSV |
| `requirements.txt` | Добавлен `matplotlib>=3.8` |

| Критерий ТЗ | Статус |
|---|---|
| Сравнение bootstrap-схем при неизменных остальных факторах | 4 схемы × 5 прогонов, только `--scheme` меняется |
| Не менее 5 независимых запусков на конфигурацию | `--runs 5` на схему, 20 прогонов всего |
| Не менее 30 контрольных lookup'ов на конфигурацию | 30 × 5 = 150 на схему |
| Одновременно изменяется только один исследуемый фактор | `--seed` фиксирован, меняется только схема |
| Приведение числа наблюдений, минимума, максимума, медианы, среднего | `compute_lookup_statistics` |
| p95 только при ≥20 наблюдениях; p99 не используется | 150 наблюдений на схему, p95 корректен; p99 отсутствует |
| Сырые результаты в CSV/JSON | `lookups.csv`, `convergence.csv`, `result.json`, `summary.json` |
| Графики строятся из CSV отдельным скриптом | `build_report.py` читает `lookups.csv`, не `result.json` |
| Критерий 80% по разделу 6 выполнен | 20/20 прогонов при `N=15` |
| Воспроизводимость: `--seed` в конфигурации прогона | во всех `result.json` |
| Указание версии кода, конфигурации, seed, времени старта | в `result.json` (поля `config`, `node_ids`, `convergence_rounds`) |

Пакетный прогон `python scripts/run_all_schemes.py --runs 5 --n 15 --k 3 --lookups 30 --output ./experiment_output_n15`.
Длительность 20 прогонов — 14 минут. Все 20/20 прогонов завершились успешно.

### Таблица  — сравнение bootstrap-схем

| Показатель | star | ring | tree | multi_seed |
|---|---:|---:|---:|---:|
| Сходимость | 5/5 | 5/5 | 5/5 | 5/5 |
| Время сходимости, с (median) | 1.77 | 1.29 | 1.87 | **0.74** |
| Узлов с таблицей `< N−1` | 100% | 100% | 100% | 100% |
| Успешных lookup, % | 100 | 100 | 100 | 100 |
| Bootstrap offline, OK | 5/5 | 5/5 | 5/5 | 5/5 |
| Holder recovery, OK | 5/5 | 5/5 | 5/5 | 5/5 |
| Holder recovery, мс (median) | **9.5** | 2020.3 | 19.0 | 2057.8 |
| Relay recovery, OK | 5/5 | 5/5 | 5/5 | 5/5 |
| Relay recovery, мс (median) | 5094.1 | 4093.3 | **4087.6** | 5073.4 |
| Длительность lookup, мс (median) | 48.5 | 44.3 | **38.9** | 47.9 |
| Длительность lookup, мс (p95) | 100.2 | 80.9 | **86.0** | 93.6 |
| RPC на lookup (mean) | 5.10 | 5.05 | **4.83** | 5.06 |
| Итераций на lookup (mean) | 2.03 | 2.03 | **1.92** | 2.03 |

### Графики

- `report/convergence.png` — время до операционной сходимости
  по схемам × прогонам;
- `report/lookup_duration.png` — box-plot длительности DHT-lookup,
  по 150 наблюдений на схему;
- `report/lookup_rpc.png` — среднее число RPC на lookup;
- `report/recovery.png` — box-plot holder-recovery и relay-recovery.

## Спринт 8
| Критерий ТЗ | Статус |
|---|---|


# Тест связи

## Автоматическое

```powershell
python scripts/demo.py
```

## Ручное

Терминал 1:
```powershell

python scripts/node_cli.py A --port 9001

Скопируйте NodeID: ... — он понадобится как receiver_hex или lookup target.
```
Терминал 2:
```powershell

python scripts/node_cli.py B --port 9002 --join 127.0.0.1:9001
```
Терминал 3:
```powershell

python scripts/node_cli.py C --port 9003 --join 127.0.0.1:9001
```
Дальше в консоли узла A:
```cmd

[A]> state
[A]> lookup <NodeID_B>
[A]> put
[A]> tunnel <NodeID_C>
[A]> send <tunnel_hex_из_предыдущего_вывода> hello!
```
В консоли узла C:
```cmd

[C]> state
[C]> recv <tunnel_hex>
```

## Тест expirement

```powershell
    python scripts/run_experiment.py --n 12 --scheme star --runs 5
    python scripts/run_experiment.py --n 12 --scheme ring --lookups 30
    python scripts/run_experiment.py --n 12 --skip-failures
```

### Экспорт

`src/p2p/experiment/export.py` создаёт в каталоге прогона:

| Файл | Содержимое |
|---|---|
| `result.json` | Полный результат со всеми полями |
| `summary.json` | Сводка для записки + `lookup_statistics` (min/max/median/mean, p95 при ≥20 наблюдениях) |
| `lookups.csv` | По строке на lookup: id, initiator, target, absent_before, rpc, iterations, duration_ms, contacted_nodes |
| `convergence.csv` | По строке на раунд сходимости |

Все файлы создаются **всегда**, даже пустые (только с заголовком) — это
требование воспроизводимости: `run_00/lookups.csv` существует всегда.

### CLI

`scripts/run_experiment.py` — запуск одного или нескольких прогонов:

```powershell
python scripts/run_experiment.py --n 12 --k 3 --scheme star --lookups 30 --runs 5 --output ./experiment_output
```