from pathlib import Path

import pytest

from p2p.identity import Identity
from p2p.tunnel.types import TunnelState

from .helpers import free_port, start_tls_node


async def _setup_4_nodes(tmp_path: Path):
    """I, R1, R2, Recv. Все bootstrapped к R1."""
    init = await start_tls_node(free_port(), tmp_path)
    r1 = await start_tls_node(free_port(), tmp_path)
    r2 = await start_tls_node(free_port(), tmp_path)
    recv = await start_tls_node(free_port(), tmp_path)

    r1_addr = f"127.0.0.1:{r1.port}"
    for n in (init, r2, recv):
        await n.bootstrap([r1_addr])
    for n in (init, r1, r2, recv):
        await n.refresh()

    return init, r1, r2, recv


async def _stop_all(*nodes):
    for n in nodes:
        try:
            await n.stop()
        except Exception:
            pass


async def test_build_tunnel_two_relays(tmp_path: Path):
    init, r1, r2, recv = await _setup_4_nodes(tmp_path)
    try:
        path = [init.identity.node_id, r1.identity.node_id,
                r2.identity.node_id, recv.identity.node_id]
        tunnel_id = await init.build_tunnel(recv.identity.node_id, path=path)

        assert init.get_tunnel_state(tunnel_id) == TunnelState.ACTIVE
        assert r1.get_tunnel_state(tunnel_id) == TunnelState.ACTIVE
        assert r2.get_tunnel_state(tunnel_id) == TunnelState.ACTIVE
        assert recv.get_tunnel_state(tunnel_id) == TunnelState.ACTIVE

        # Реле не имеет E2E-сессии
        assert "session" not in r1._tunnels[tunnel_id]
        assert "session" not in r2._tunnels[tunnel_id]

        # Инициатор и получатель — имеют
        assert init._tunnels[tunnel_id]["session"] is not None
        assert recv._tunnels[tunnel_id]["session"] is not None

        # Ключи направлений сходятся крест-накрест
        assert (init._tunnels[tunnel_id]["session"].send_key
                == recv._tunnels[tunnel_id]["session"].recv_key)

        await init.close_tunnel(tunnel_id)
    finally:
        await _stop_all(init, r1, r2, recv)


async def test_send_via_tunnel_delivers(tmp_path: Path):
    init, r1, r2, recv = await _setup_4_nodes(tmp_path)
    try:
        path = [init.identity.node_id, r1.identity.node_id,
                r2.identity.node_id, recv.identity.node_id]
        tunnel_id = await init.build_tunnel(recv.identity.node_id, path=path)

        plaintext = b"secret data through two relays"
        ok = await init.send_via_tunnel(tunnel_id, plaintext, timeout=5.0)
        assert ok, "initiator did not receive ACK"

        seq, received = await recv.receive_from_tunnel(
            tunnel_id, timeout=5.0,
        )
        assert received == plaintext
        assert seq == 0

        await init.close_tunnel(tunnel_id)
    finally:
        await _stop_all(init, r1, r2, recv)


async def test_multiple_messages_ordered(tmp_path: Path):
    init, r1, r2, recv = await _setup_4_nodes(tmp_path)
    try:
        path = [init.identity.node_id, r1.identity.node_id,
                r2.identity.node_id, recv.identity.node_id]
        tunnel_id = await init.build_tunnel(recv.identity.node_id, path=path)

        for i in range(3):
            ok = await init.send_via_tunnel(
                tunnel_id, f"msg-{i}".encode(), timeout=5.0,
            )
            assert ok

        seqs = []
        payloads = []
        for _ in range(3):
            seq, payload = await recv.receive_from_tunnel(
                tunnel_id, timeout=5.0,
            )
            seqs.append(seq)
            payloads.append(payload)

        assert seqs == [0, 1, 2]
        assert payloads == [b"msg-0", b"msg-1", b"msg-2"]

        await init.close_tunnel(tunnel_id)
    finally:
        await _stop_all(init, r1, r2, recv)


async def test_close_tunnel_marks_dead(tmp_path: Path):
    init, r1, r2, recv = await _setup_4_nodes(tmp_path)
    try:
        path = [init.identity.node_id, r1.identity.node_id,
                r2.identity.node_id, recv.identity.node_id]
        tunnel_id = await init.build_tunnel(recv.identity.node_id, path=path)
        await init.close_tunnel(tunnel_id)
        assert init.get_tunnel_state(tunnel_id) == TunnelState.DEAD
    finally:
        await _stop_all(init, r1, r2, recv)


async def test_build_tunnel_unknown_relay_fails(tmp_path: Path):
    init, r1, r2, recv = await _setup_4_nodes(tmp_path)
    try:
        bogus = Identity.generate()
        path = [init.identity.node_id, bogus.node_id,
                recv.identity.node_id]
        with pytest.raises(RuntimeError, match="don't know relay"):
            await init.build_tunnel(recv.identity.node_id, path=path)
    finally:
        await _stop_all(init, r1, r2, recv)


async def test_build_tunnel_rejects_self_as_relay(tmp_path: Path):
    init, r1, r2, recv = await _setup_4_nodes(tmp_path)
    try:
        path = [init.identity.node_id, r1.identity.node_id,
                init.identity.node_id, recv.identity.node_id]
        with pytest.raises(ValueError):
            await init.build_tunnel(recv.identity.node_id, path=path)
    finally:
        await _stop_all(init, r1, r2, recv)


async def test_build_tunnel_rejects_too_short_path(tmp_path: Path):
    init, r1, r2, recv = await _setup_4_nodes(tmp_path)
    try:
        path = [init.identity.node_id, recv.identity.node_id]
        with pytest.raises(ValueError, match="at least 1 relay"):
            await init.build_tunnel(recv.identity.node_id, path=path)
    finally:
        await _stop_all(init, r1, r2, recv)\

async def _setup_5_nodes(tmp_path: Path):
    """I, R1, R2, R3, Recv. Все bootstrapped к R1."""
    init = await start_tls_node(free_port(), tmp_path)
    r1 = await start_tls_node(free_port(), tmp_path)
    r2 = await start_tls_node(free_port(), tmp_path)
    r3 = await start_tls_node(free_port(), tmp_path)
    recv = await start_tls_node(free_port(), tmp_path)

    r1_addr = f"127.0.0.1:{r1.port}"
    for n in (init, r2, r3, recv):
        await n.bootstrap([r1_addr])
    for n in (init, r1, r2, r3, recv):
        await n.refresh()

    return init, r1, r2, r3, recv


async def test_send_reliable_happy_path_keeps_tunnel_id(tmp_path: Path):
    """Без отказа send_reliable не пересоздаёт туннель и не меняет ID."""
    init, r1, r2, r3, recv = await _setup_5_nodes(tmp_path)
    try:
        path = [init.identity.node_id, r1.identity.node_id,
                r2.identity.node_id, recv.identity.node_id]
        tid = await init.build_tunnel(recv.identity.node_id, path=path)

        ok, returned_id = await init.send_reliable(tid, b"hello", timeout=5.0)
        assert ok
        assert returned_id == tid, "no failure — id must not change"

        _, data = await recv.receive_from_tunnel(tid, timeout=5.0)
        assert data == b"hello"

        await init.close_tunnel(tid)
    finally:
        await _stop_all(init, r1, r2, r3, recv)


async def test_tunnel_recovers_after_relay_failure(tmp_path: Path):
    """Отказ релея → send_reliable автоматически строит новый туннель
    без упавшего узла."""
    import asyncio
    init, r1, r2, r3, recv = await _setup_5_nodes(tmp_path)
    try:
        path = [init.identity.node_id, r1.identity.node_id,
                r2.identity.node_id, recv.identity.node_id]
        tid = await init.build_tunnel(recv.identity.node_id, path=path)

        ok = await init.send_via_tunnel(tid, b"before", timeout=5.0)
        assert ok
        _, data_before = await recv.receive_from_tunnel(tid, timeout=5.0)
        assert data_before == b"before"

        # Убиваем R2 — теперь stop() отменяет его tunnel-задачи
        await r2.stop()
        # Даём TCP-EOF распространиться до init
        await asyncio.sleep(0.5)

        assert init.get_tunnel_state(tid) == TunnelState.DEAD, (
            f"expected DEAD, got {init.get_tunnel_state(tid)}"
        )

        # send_reliable должен перестроить туннель (ограничиваем 30 сек)
        ok, new_tid = await asyncio.wait_for(
            init.send_reliable(tid, b"after", timeout=5.0),
            timeout=30.0,
        )
        assert ok, "tunnel did not recover after relay failure"
        assert new_tid != tid, "recovery must create a new tunnel_id"

        new_path = init._tunnels[new_tid]["path"]
        assert r2.identity.node_id not in new_path, (
            f"dead relay {r2.identity.node_id.hex()[:8]} "
            f"is still in path: {[n.hex()[:8] for n in new_path]}"
        )
        assert new_path[0] == init.identity.node_id
        assert new_path[-1] == recv.identity.node_id
        assert len(new_path) >= 3

        _, data_after = await recv.receive_from_tunnel(
            new_tid, timeout=5.0,
        )
        assert data_after == b"after"

        await init.close_tunnel(new_tid)
    finally:
        await _stop_all(init, r1, r3, recv)  # r2 уже остановлен