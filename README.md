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
# Структура проекта

src/p2p/
├── identity.py                 # Ed25519 identity, NodeID = SHA-256(pubkey)
├── transport/
│   └── frame.py                # 24-байтный заголовок, потоковый FrameDecoder
├── dht/
│   ├── contact.py              # Contact (node_id, pubkey, addresses)
│   ├── k_bucket.py             # KBucket (LRU, capacity=k)
│   ├── routing_table.py        # 256 бакетов, XOR-метрика
│   ├── xor.py                  # xor_distance, bucket_index
│   ├── record.py               # NodeRecord + Ed25519 подпись + validate
│   ├── storage.py              # DHTStorage (TTL, rollback защита)
│   ├── protocol.py             # MessagePack сериализация
│   └── node.py                 # Node: RPC, lookup, store, tunnels
├── security/
│   ├── certs.py                # CA, self-signed, CA-signed сертификаты
│   ├── tls.py                  # TLS 1.3 контексты, extract_peer_node_id
│   ├── replay.py               # ReplayCache (peer, request_id)
│   └── e2e.py                  # X25519 + HKDF + AES-256-GCM
└── tunnel/
    └── types.py                # TunnelState, TunnelHop, TunnelStats

tests/
├── test_frame.py               # 8 тестов
├── test_identity.py            # 5 тестов
├── test_xor.py                 # 4 теста
├── test_k_bucket.py            # 5 тестов
├── test_routing_table.py       # 4 теста
├── test_record.py              # 8 тестов
├── test_storage.py             # 7 тестов
├── test_security.py            # 10 тестов (TLS-контексты, replay)
├── test_e2e.py                 # 12 тестов (handshake, AEAD, replay)
├── test_integration_lookup.py  # 2 теста
├── test_integration_store.py   # 3 теста
├── test_integration_tls.py     # 7 тестов
├── test_integration_tunnel.py  # 9 тестов
└── helpers.py                  # start_tls_node, free_port, ensure_ca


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


## Спринт 6
| Критерий ТЗ | Статус |
|---|---|


## Спринт 7
| Критерий ТЗ | Статус |
|---|---|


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