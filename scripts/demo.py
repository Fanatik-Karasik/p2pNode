#!/usr/bin/env python3
"""demo.py — запускает 5 узлов P2P-сети в одном процессе и показывает:
1. Bootstrap + сходимость DHT
2. Итеративный lookup
3. STORE/FIND_VALUE с репликацией
4. Туннель A→B→C→D с E2E-шифрованием
5. Отказ релея C и автоперестроение

Запуск:
    python scripts/demo.py
"""

import asyncio
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from p2p.dht.node import Node
from p2p.dht.record import record_key
from p2p.identity import Identity
from p2p.security.certs import generate_ca, generate_signed_cert
from p2p.security.tls import make_client_context, make_server_context
from p2p.tunnel.types import TunnelState

HOST = "127.0.0.1"
BASE_PORT = 9000


def hr(title):
    print()
    print("=" * 72)
    print(f"  {title}")
    print("=" * 72)


def hx(node_id, n=8):
    return node_id.hex()[:n]


async def start_node(name, port, tmp_dir, ca_identity, ca_cert_path):
    identity = Identity.generate()
    cert_path, key_path = generate_signed_cert(
        identity, ca_identity.private_key, ca_cert_path, tmp_dir / name,
    )
    server_ctx = make_server_context(cert_path, key_path, ca_cert_path)
    client_ctx = make_client_context(cert_path, key_path, ca_cert_path)
    node = Node(identity, HOST, port, k=3, alpha=3)
    await node.start(server_ctx=server_ctx, client_ctx=client_ctx)
    return node


async def main():
    tmp_dir = Path(tempfile.mkdtemp(prefix="p2p-demo-"))
    print(f"Временный каталог CA/сертификатов: {tmp_dir}")

    names = ["A", "B", "C", "D", "E"]
    id_to_name = {}

    hr("1. Генерация CA стенда (Ed25519, self-signed)")
    ca_identity = Identity.generate()
    ca_cert_path, _ = generate_ca(ca_identity, tmp_dir / "ca")
    print(f"  CA сертификат: {ca_cert_path.name}")
    print(f"  CA NodeID:     {hx(ca_identity.node_id, 16)}")

    hr("2. Запуск 5 узлов с TLS 1.3 mTLS")
    nodes = {}
    for i, name in enumerate(names):
        node = await start_node(
            name, BASE_PORT + i, tmp_dir, ca_identity, ca_cert_path,
        )
        nodes[name] = node
        id_to_name[node.identity.node_id] = name
        print(f"  {name}: NodeID={hx(node.identity.node_id, 16)}  "
              f"port={node.port}")

    def name_of(nid):
        return id_to_name.get(nid, "?")

    try:
        hr("3. Bootstrap: B, C, D, E цепляются к A")
        a_addr = f"{HOST}:{nodes['A'].port}"
        for name in ["B", "C", "D", "E"]:
            await nodes[name].bootstrap([a_addr])
            print(f"  {name} → A")
        await asyncio.sleep(0.3)

        hr("4. Refresh: каждый узел делает self-lookup")
        for name in names:
            await nodes[name].refresh()
            print(f"  {name}: refresh OK")

        hr("5. Таблицы маршрутизации после сходимости")
        for name in names:
            node = nodes[name]
            total = node.routing_table.total_contacts()
            print(f"\n  {name} знает {total} узлов:")
            for i, bucket in enumerate(node.routing_table._buckets):
                contacts = bucket.get_contacts()
                if not contacts:
                    continue
                peers = ", ".join(name_of(c.node_id) for c in contacts)
                print(f"    bucket[{i:3d}] = [{peers}]")

        hr("6. Итеративный lookup: E ищет C")
        e = nodes["E"]
        c = nodes["C"]
        known_before = {
            x.node_id for b in e.routing_table._buckets
            for x in b.get_contacts()
        }
        print(f"  E знает ДО:    {sorted(name_of(n) for n in known_before)}")
        print(f"  Цель: C = {hx(c.identity.node_id, 16)}")
        t0 = time.monotonic()
        result = await e.lookup_node(c.identity.node_id)
        elapsed_ms = (time.monotonic() - t0) * 1000
        found = any(x.node_id == c.identity.node_id for x in result)
        print(f"  lookup занял {elapsed_ms:.1f} ms, "
              f"найдено {len(result)} ближайших")
        print(f"  Результат: {'C найден' if found else 'C НЕ найден'}")
        known_after = {
            x.node_id for b in e.routing_table._buckets
            for x in b.get_contacts()
        }
        print(f"  E знает ПОСЛЕ: {sorted(name_of(n) for n in known_after)}")

        hr("7. STORE: A публикует свою адресную запись (R=3)")
        a_node = nodes["A"]
        record = a_node.create_self_record(ttl=180)
        key = record_key(record)
        print(f"  Ключ записи: {hx(key, 16)}")
        print(f"  sequence_number: {record.sequence_number}")
        t0 = time.monotonic()
        ok = await a_node.put_record(record)
        elapsed_ms = (time.monotonic() - t0) * 1000
        print(f"  put_record: {'OK' if ok else 'FAIL'} ({elapsed_ms:.1f} ms)")
        holders = [
            name for name in names
            if nodes[name].storage.get(key, now=time.time()) is not None
        ]
        print(f"  Хранители ({len(holders)}): {holders}")

        hr("8. FIND_VALUE: D ищет запись A (D не хранитель)")
        d_node = nodes["D"]
        d_node.storage._records.pop(key, None)
        t0 = time.monotonic()
        found_record = await d_node.get_record(key)
        elapsed_ms = (time.monotonic() - t0) * 1000
        if found_record:
            print(f"  Найдено за {elapsed_ms:.1f} ms:")
            print(f"    NodeID:   {hx(found_record.node_id, 16)} "
                  f"({name_of(found_record.node_id)})")
            print(f"    адрес:    {found_record.addresses[0]}")
        else:
            print(f"  Запись НЕ найдена за {elapsed_ms:.1f} ms")

        hr("9. Построение туннеля A → B → C → D (2 релея)")
        b_node = nodes["B"]
        c_node = nodes["C"]
        path = [
            a_node.identity.node_id,
            b_node.identity.node_id,
            c_node.identity.node_id,
            d_node.identity.node_id,
        ]
        print(f"  Путь: {' → '.join(name_of(nid) for nid in path)}")
        t0 = time.monotonic()
        tunnel_id = await a_node.build_tunnel(d_node.identity.node_id, path=path)
        elapsed_ms = (time.monotonic() - t0) * 1000
        print(f"  tunnel_id: {hx(tunnel_id, 16)}")
        print(f"  Построение заняло {elapsed_ms:.1f} ms")
        print()
        print(f"  Состояния узлов в этом туннеле:")
        for name in names:
            state = nodes[name].get_tunnel_state(tunnel_id)
            if state is not None:
                role = nodes[name]._tunnels[tunnel_id]["role"]
                print(f"    {name} ({role:10s}): {state.value}")

        hr("10. Передача сообщения через туннель (E2E-шифрование)")
        plaintext = b"Hello through relays B and C!"
        print(f"  A отправляет: {plaintext!r}")
        t0 = time.monotonic()
        ok = await a_node.send_via_tunnel(tunnel_id, plaintext, timeout=5.0)
        elapsed_ms = (time.monotonic() - t0) * 1000
        print(f"  TUNNEL_ACK от D: {'получен' if ok else 'НЕ получен'} "
              f"({elapsed_ms:.1f} ms)")
        seq, received = await d_node.receive_from_tunnel(tunnel_id, timeout=5.0)
        print(f"  D получил: seq={seq}, plaintext={received!r}")

        print()
        print(f"  Проверка конфиденциальности от релеев:")
        for name in ["B", "C"]:
            relay = nodes[name]
            session = relay._tunnels[tunnel_id].get("session")
            if session is not None:
                print(f"    {name}: ❌ 'session' ЕСТЬ — реле видит ключи!")
            else:
                print(f"    {name}: ✓ 'session' нет — видит только ciphertext")

        hr("11. Отказ релея C")
        print(f"  Останавливаем узел C (второй релей)...")
        await c_node.stop()
        for _ in range(50):
            if a_node.get_tunnel_state(tunnel_id) == TunnelState.DEAD:
                break
            await asyncio.sleep(0.1)
        state = a_node.get_tunnel_state(tunnel_id)
        print(f"  Состояние туннеля у A: {state.value}")

        hr("12. Восстановление: send_reliable пересоберёт туннель")
        new_text = b"Recovered after relay failure"
        print(f"  A отправляет: {new_text!r}")
        t0 = time.monotonic()
        ok, new_tid = await asyncio.wait_for(
            a_node.send_reliable(tunnel_id, new_text, timeout=5.0),
            timeout=30.0,
        )
        elapsed_ms = (time.monotonic() - t0) * 1000
        print(f"  Успех: {ok} ({elapsed_ms:.1f} ms)")
        print(f"  tunnel_id сменился: {new_tid != tunnel_id}")
        if new_tid != tunnel_id:
            new_path = a_node._tunnels[new_tid]["path"]
            print(f"  Новый путь: "
                  f"{' → '.join(name_of(nid) for nid in new_path)}")
            if c_node.identity.node_id in new_path:
                print(f"  ❌ Мёртвый C всё ещё в пути")
            else:
                print(f"  ✓ Мёртвый C исключён из пути")
            seq, received = await d_node.receive_from_tunnel(
                new_tid, timeout=5.0,
            )
            print(f"  D получил через новый туннель: seq={seq}, {received!r}")

        hr("Демо завершено")

    finally:
        print("\nОстанавливаем все оставшиеся узлы...")
        for name in names:
            node = nodes.get(name)
            if node is not None:
                try:
                    await node.stop()
                except Exception:
                    pass


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nПрервано пользователем")