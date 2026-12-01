import asyncio

from p2p.dht.node import Node
from p2p.identity import Identity


async def _start_node(port: int) -> Node:
    node = Node(Identity.generate(), "127.0.0.1", port, k=3, alpha=3)
    await node.start()
    return node


def _known_ids(node: Node) -> set[bytes]:
    return {
        c.node_id
        for bucket in node.routing_table._buckets
        for c in bucket.get_contacts()
    }


async def test_lookup_for_absent_target_via_intermediate():
    """A знает только B, C знает только B, но не A.

    A ищет C — цель отсутствует в таблице A; должна найтись через B.
    """
    a = await _start_node(8101)
    b = await _start_node(8102)
    c = await _start_node(8103)
    try:
        await a.bootstrap(["127.0.0.1:8102"])
        await c.bootstrap(["127.0.0.1:8102"])

        # Проверяем стартовое состояние
        assert b.identity.node_id in _known_ids(a)
        assert b.identity.node_id in _known_ids(c)
        assert a.identity.node_id in _known_ids(b)
        assert c.identity.node_id in _known_ids(b)

        # Контрольное условие спринта 2: цель отсутствует у инициатора
        assert c.identity.node_id not in _known_ids(a)

        # Итеративный lookup через B
        result = await a.lookup_node(c.identity.node_id)
        found = [c_ for c_ in result if c_.node_id == c.identity.node_id]
        assert found, "C not found via intermediate B"

        # После lookup A узнал C
        assert c.identity.node_id in _known_ids(a)
    finally:
        await a.stop()
        await b.stop()
        await c.stop()


async def test_self_lookup_finds_neighbors():
    a = await _start_node(8111)
    b = await _start_node(8112)
    c = await _start_node(8113)
    try:
        await a.bootstrap(["127.0.0.1:8112"])
        await c.bootstrap(["127.0.0.1:8112"])
        await a.refresh()  # self-lookup
        # после refresh A должен знать хотя бы B и кого-то ещё
        known = _known_ids(a)
        assert b.identity.node_id in known
        assert len(known) >= 2
    finally:
        await a.stop()
        await b.stop()
        await c.stop()