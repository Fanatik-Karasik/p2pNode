import asyncio
import time

import pytest

from p2p.dht.node import Node
from p2p.dht.record import record_key
from p2p.identity import Identity


async def _start(port: int) -> Node:
    node = Node(
        Identity.generate(), "127.0.0.1", port,
        k=3, alpha=3, replication_factor=3,
    )
    await node.start()
    return node


async def test_store_replicates_and_finds_value():
    nodes = await asyncio.gather(*[_start(8201 + i) for i in range(5)])
    try:
        for n in nodes[1:]:
            await n.bootstrap(["127.0.0.1:8201"])
        for n in nodes:
            await n.refresh()

        owner = nodes[0]
        record = owner.create_self_record(ttl=180)
        key = record_key(record)

        assert await owner.put_record(record), "put_record returned False"

        holders = [
            n for n in nodes
            if n.storage.get(key, now=time.time()) is not None
        ]
        assert len(holders) >= 3, (
            f"expected ≥3 replicas (R=3), got {len(holders)}"
        )

        # Читаем с узла, у которого записи нет локально
        readers = [n for n in nodes if n not in holders]
        reader = readers[0] if readers else nodes[4]
        reader.storage._records.pop(key, None)

        found = await reader.get_record(key)
        assert found is not None
        assert found.node_id == owner.identity.node_id
    finally:
        await asyncio.gather(*(n.stop() for n in nodes))


async def test_find_value_survives_one_holder_down():
    nodes = await asyncio.gather(*[_start(8301 + i) for i in range(5)])
    victim: Node | None = None
    try:
        for n in nodes[1:]:
            await n.bootstrap(["127.0.0.1:8301"])
        for n in nodes:
            await n.refresh()

        owner = nodes[0]
        record = owner.create_self_record(ttl=180)
        key = record_key(record)
        assert await owner.put_record(record)

        holders = [
            n for n in nodes
            if n.storage.get(key, now=time.time()) is not None
        ]
        assert len(holders) >= 3

        # Жертва — хранитель, читатель — не хранитель
        victim = holders[0]
        reader_candidates = [n for n in nodes if n not in holders]
        reader = reader_candidates[0] if reader_candidates else nodes[4]

        await victim.stop()

        found = await reader.get_record(key)
        assert found is not None, "record lost after one holder went down"
        assert found.node_id == owner.identity.node_id
    finally:
        remaining = [n for n in nodes if n is not victim]
        await asyncio.gather(*(n.stop() for n in remaining))


async def test_invalid_signature_rejected_by_node():
    """Невалидная подпись должна отклоняться удалённым узлом."""
    from p2p.dht.protocol import (
        encode_store_request, decode_store_response,
    )
    from p2p.transport.frame import MessageType
    from p2p.dht.contact import Contact

    nodes = await asyncio.gather(*[_start(8401 + i) for i in range(2)])
    try:
        for n in nodes[1:]:
            await n.bootstrap(["127.0.0.1:8401"])

        attacker = Identity.generate()
        victim = nodes[1]

        # Формируем валидную запись, затем портим подпись
        record = nodes[0].create_self_record(ttl=180)
        record.signature = b"\x00" * 64

        payload = encode_store_request(nodes[0].contact, record)
        raw = await nodes[0]._rpc_call(
            victim.contact, MessageType.STORE_REQUEST, payload,
        )
        data = decode_store_response(raw)
        assert data["status"] == "invalid"
        assert data["message"] == "bad_signature"
    finally:
        await asyncio.gather(*(n.stop() for n in nodes))