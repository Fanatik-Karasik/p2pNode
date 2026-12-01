#!/usr/bin/env python3
"""node_cli.py — запускает ОДИН узел в интерактивном режиме.

Запуск в разных терминалах:
    python scripts/node_cli.py A --port 9001
    python scripts/node_cli.py B --port 9002 --join 127.0.0.1:9001
    python scripts/node_cli.py C --port 9003 --join 127.0.0.1:9001

Команды в консоли — см. 'help'.
"""

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from p2p.dht.node import Node
from p2p.dht.record import record_key
from p2p.identity import Identity
from p2p.security.certs import generate_ca, generate_signed_cert
from p2p.security.tls import make_client_context, make_server_context


HELP = """\
Команды:
  join <host:port>           присоединиться к bootstrap-узлу
  state                      показать состояние узла
  lookup <node_id_hex>       итеративный поиск ближайших
  put                        опубликовать свою адресную запись
  get <key_hex>              найти запись по ключу
  tunnel <receiver_hex>      построить туннель к узлу
  send <tunnel_hex> <text>   отправить через туннель
  recv <tunnel_hex>          принять следующее сообщение
  quit                       выход
"""


def hx(b, n=16):
    return b.hex()[:n]


async def setup_node(name, port, state_dir):
    ca_dir = state_dir / "ca"
    ca_cert_path = ca_dir / "ca.crt"
    ca_key_path = ca_dir / "ca.key"
    if ca_cert_path.exists() and ca_key_path.exists():
        from cryptography.hazmat.primitives.serialization import (
            load_pem_private_key,
        )
        ca_key = load_pem_private_key(
            ca_key_path.read_bytes(), password=None,
        )
    else:
        ca_identity = Identity.generate()
        ca_cert_path, _ = generate_ca(ca_identity, ca_dir)
        ca_key = ca_identity.private_key

    identity = Identity.load_or_create(state_dir / name / "identity")
    cert_path, key_path = generate_signed_cert(
        identity, ca_key, ca_cert_path, state_dir / name / "certs",
    )
    server_ctx = make_server_context(cert_path, key_path, ca_cert_path)
    client_ctx = make_client_context(cert_path, key_path, ca_cert_path)
    node = Node(identity, "127.0.0.1", port, k=3, alpha=3)
    await node.start(server_ctx=server_ctx, client_ctx=client_ctx)
    return node


def show_state(node, name):
    print(f"\nУзел {name}: NodeID = {node.identity.node_id.hex()}")
    print(f"Порт: {node.port}")
    print(f"Контактов в таблице: {node.routing_table.total_contacts()}")
    for i, b in enumerate(node.routing_table._buckets):
        cs = b.get_contacts()
        if not cs:
            continue
        print(f"  bucket[{i:3d}]: " + ", ".join(hx(c.node_id) for c in cs))
    print(f"Записей в хранилище: {len(node.storage)}")
    for k in node.storage.keys():
        print(f"  key = {k.hex()}")
    print(f"Активных туннелей: {len(node._tunnels)}")
    for tid, t in node._tunnels.items():
        print(f"  {tid.hex()}: role={t['role']}, state={t['state'].value}")
    print()


async def handle(node, name, line):
    parts = line.split()
    if not parts:
        return True
    cmd = parts[0].lower()

    if cmd in ("help", "?"):
        print(HELP)
    elif cmd == "state":
        show_state(node, name)
    elif cmd == "join" and len(parts) == 2:
        await node.bootstrap([parts[1]])
        print(f"  bootstrap на {parts[1]} — готово")
    elif cmd == "lookup" and len(parts) == 2:
        try:
            target = bytes.fromhex(parts[1])
            assert len(target) == 32
        except Exception:
            print("  ошибка: нужен 32-байтный hex")
            return True
        result = await node.lookup_node(target)
        print(f"  Найдено {len(result)} ближайших:")
        for c in result:
            print(f"    {hx(c.node_id)} @ {c.addresses[0]}")
    elif cmd == "put":
        record = node.create_self_record()
        ok = await node.put_record(record)
        print(f"  put_record: {'OK' if ok else 'FAIL'}")
        print(f"  key = {record_key(record).hex()}")
    elif cmd == "get" and len(parts) == 2:
        try:
            key = bytes.fromhex(parts[1])
        except Exception:
            print("  ошибка: нужен hex")
            return True
        record = await node.get_record(key)
        if record:
            print(f"  Найдено: NodeID={hx(record.node_id)} "
                  f"адрес={record.addresses[0]}")
        else:
            print("  Не найдено")
    elif cmd == "tunnel" and len(parts) == 2:
        try:
            target = bytes.fromhex(parts[1])
            assert len(target) == 32
        except Exception:
            print("  ошибка: нужен 32-байтный hex")
            return True
        try:
            tid = await node.build_tunnel(target)
            print(f"  tunnel_id = {tid.hex()}")
        except Exception as exc:
            print(f"  ошибка построения: {exc}")
    elif cmd == "send" and len(parts) >= 3:
        try:
            tid = bytes.fromhex(parts[1])
        except Exception:
            print("  ошибка: нужен hex")
            return True
        text = " ".join(parts[2:]).encode()
        try:
            ok = await node.send_via_tunnel(tid, text, timeout=5.0)
            print(f"  отправлено: {'OK' if ok else 'FAIL'}")
        except Exception as exc:
            print(f"  ошибка: {exc}")
    elif cmd == "recv" and len(parts) == 2:
        try:
            tid = bytes.fromhex(parts[1])
        except Exception:
            print("  ошибка: нужен hex")
            return True
        try:
            seq, data = await node.receive_from_tunnel(tid, timeout=30.0)
            print(f"  получено: seq={seq}, {data!r}")
        except Exception as exc:
            print(f"  ошибка: {exc}")
    elif cmd in ("quit", "exit", "q"):
        return False
    else:
        print(f"  неизвестная команда: {cmd!r}, 'help' для списка")
    return True


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name", help="имя узла (для state directory)")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--join", default=None)
    parser.add_argument("--state-dir", default="./demo_state")
    args = parser.parse_args()

    state_dir = Path(args.state_dir).resolve()
    state_dir.mkdir(exist_ok=True)

    node = await setup_node(args.name, args.port, state_dir)
    print(f"Узел {args.name} запущен на порту {args.port}")
    print(f"NodeID: {node.identity.node_id.hex()}")
    print(HELP)

    if args.join:
        await node.bootstrap([args.join])
        print(f"Bootstrap на {args.join} выполнен.")

    loop = asyncio.get_running_loop()
    try:
        while True:
            try:
                line = await loop.run_in_executor(
                    None, input, f"[{args.name}]> ",
                )
            except (EOFError, KeyboardInterrupt):
                break
            if not await handle(node, args.name, line.strip()):
                break
    finally:
        await node.stop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass