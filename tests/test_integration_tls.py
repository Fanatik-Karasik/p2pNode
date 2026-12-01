import asyncio
import socket
import ssl
from pathlib import Path

import pytest

from p2p.dht.node import Node
from p2p.identity import Identity
from p2p.security.certs import generate_self_signed_cert
from p2p.security.tls import (
    make_client_context,
    make_server_context,
)
from p2p.security.certs import (
    generate_ca,
    generate_signed_cert,
)

# кэш CA на один pytest-сеанс
_CA_CACHE: dict[str, tuple] = {}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _start_tls_node(port: int, tmp_path: Path) -> Node:
    identity = Identity.generate()
    cert_dir = tmp_path / identity.node_id.hex()
    cert_path, key_path = generate_self_signed_cert(identity, cert_dir)
    server_ctx = make_server_context(cert_path, key_path)
    client_ctx = make_client_context(cert_path, key_path)
    node = Node(identity, "127.0.0.1", port, k=3, alpha=3)
    await node.start(server_ctx=server_ctx, client_ctx=client_ctx)
    return node


async def test_tls_ping_roundtrip(tmp_path: Path):
    a = await _start_tls_node(_free_port(), tmp_path)
    b = await _start_tls_node(_free_port(), tmp_path)
    try:
        await a.bootstrap([f"127.0.0.1:{b.port}"])
        # A знает B, PING прошёл по TLS
        known = {
            c.node_id
            for bucket in a.routing_table._buckets
            for c in bucket.get_contacts()
        }
        assert b.identity.node_id in known
    finally:
        await a.stop()
        await b.stop()


async def test_tls_lookup_works(tmp_path: Path):
    a = await _start_tls_node(_free_port(), tmp_path)
    b = await _start_tls_node(_free_port(), tmp_path)
    c = await _start_tls_node(_free_port(), tmp_path)
    try:
        await a.bootstrap([f"127.0.0.1:{b.port}"])
        await c.bootstrap([f"127.0.0.1:{b.port}"])
        result = await a.lookup_node(c.identity.node_id)
        assert any(x.node_id == c.identity.node_id for x in result)
    finally:
        for n in (a, b, c):
            await n.stop()


async def test_tls_store_find_value(tmp_path: Path):
    nodes = [await _start_tls_node(_free_port(), tmp_path) for _ in range(4)]
    try:
        for n in nodes[1:]:
            await n.bootstrap([f"127.0.0.1:{nodes[0].port}"])
        for n in nodes:
            await n.refresh()
        record = nodes[0].create_self_record(ttl=180)
        assert await nodes[0].put_record(record)
        from p2p.dht.record import record_key
        key = record_key(record)
        reader = nodes[3]
        reader.storage._records.pop(key, None)
        found = await reader.get_record(key)
        assert found is not None
        assert found.node_id == nodes[0].identity.node_id
    finally:
        for n in nodes:
            await n.stop()


async def test_tls_rejects_wrong_peer_cert(tmp_path: Path):
    """Клиент ожидает NodeID сервера B, но подключается к серверу C —
    assert_peer_matches должен отказать ещё до отправки кадра."""
    b = await _start_tls_node(_free_port(), tmp_path)
    c = await _start_tls_node(_free_port(), tmp_path)
    a = await _start_tls_node(_free_port(), tmp_path)
    try:
        # Клонируем Contact B, но адрес подменяем на порт C
        from p2p.dht.contact import Contact
        fake_b = Contact(
            node_id=b.identity.node_id,
            public_key=b.identity.public_key_bytes,
            addresses=[f"127.0.0.1:{c.port}"],
        )
        with pytest.raises(ValueError, match="mismatch"):
            await a.ping(fake_b)
    finally:
        for n in (a, b, c):
            await n.stop()


async def test_tls1_2_client_rejected(tmp_path: Path):
    """Клиент с maximum_version=TLSv1_2 не сможет установить соединение
    с TLS 1.3-only сервером."""
    b = await _start_tls_node(_free_port(), tmp_path)
    identity = Identity.generate()
    cert_dir = tmp_path / "legacy"
    cert_path, key_path = generate_self_signed_cert(identity, cert_dir)

    legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    legacy_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    legacy_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    legacy_ctx.check_hostname = False
    legacy_ctx.verify_mode = ssl.CERT_NONE
    legacy_ctx.load_cert_chain(str(cert_path), str(key_path))

    try:
        with pytest.raises((ssl.SSLError, ConnectionError)):
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", b.port, ssl=legacy_ctx,
                server_hostname="p2p-peer",
            )
            writer.close()
    finally:
        await b.stop()


async def test_no_client_cert_rejected_by_server(tmp_path: Path):
    """Клиент без сертификата: сервер (CERT_REQUIRED) не должен
    позволить клиенту получить прикладной ответ."""
    b = await _start_tls_node(_free_port(), tmp_path)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        # load_cert_chain НЕ вызываем — клиент без сертификата

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    "127.0.0.1", b.port, ssl=ctx,
                    server_hostname="p2p-peer",
                ),
                timeout=2.0,
            )
        except (ssl.SSLError, ConnectionError, OSError):
            return  # handshake отвергнут — правильное поведение

        # Если open_connection вернулся: сервер обязан закрыть
        # соединение при первом I/O — данных быть не должно.
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            assert data == b"", (
                f"server accepted client without certificate and sent "
                f"{len(data)} bytes"
            )
        except ssl.SSLError:
            pass  # тоже корректный отказ
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
    finally:
        await b.stop()


async def test_replay_rejected_within_session(tmp_path: Path):
    """Посылаем PING с одним и тем же request_id дважды — второй раз
    должен прийти ERROR 'replay detected'."""
    from p2p.dht.protocol import encode_ping_request
    from p2p.transport.frame import (
        FrameDecoder, MessageType, encode_frame,
    )

    b = await _start_tls_node(_free_port(), tmp_path)
    a = await _start_tls_node(_free_port(), tmp_path)
    try:
        ssl_ctx = a._client_ctx
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", b.port, ssl=ssl_ctx, server_hostname="p2p-peer",
        )
        from p2p.security.tls import assert_peer_matches
        assert_peer_matches(
            writer.get_extra_info("ssl_object"), b.identity.node_id,
        )

        rid = b"fixed-rid-012345"
        ping_payload = encode_ping_request(a.contact)
        raw = encode_frame(
            MessageType.PING, ping_payload, request_id=rid,
        )
        writer.write(raw)
        await writer.drain()

        # --- ожидание PONG ---
        decoder = FrameDecoder()
        first_response = None
        while first_response is None:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=3.0)
            if not chunk:
                raise ConnectionError(
                    "server closed connection before sending PONG "
                    "(TLS handshake likely failed — see diag_tls.py)"
                )
            for frame in decoder.feed(chunk):
                if frame.request_id == rid:
                    first_response = frame
                    break
        assert first_response.type == MessageType.PONG

        # Повторяем тот же request_id
        writer.write(raw)
        await writer.drain()

        # --- ожидание ERROR после replay ---
        second = None
        while second is None:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=3.0)
            if not chunk:
                raise ConnectionError(
                    "server closed connection before sending replay ERROR"
                )
            for frame in decoder.feed(chunk):
                if frame.request_id == rid:
                    second = frame
                    break
        assert second.type == MessageType.ERROR
        assert b"replay" in second.payload

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    finally:
        await a.stop()
        await b.stop()


async def test_payload_sender_spoof_rejected(tmp_path: Path):
    """Клиент с валидным cert от A пробует заявить sender как B —
    сервер обязан отклонить по привязке peer_cert_node_id."""
    from p2p.dht.contact import Contact
    from p2p.dht.protocol import encode_ping_request
    from p2p.transport.frame import (
        FrameDecoder, MessageType, encode_frame,
    )

    b = await _start_tls_node(_free_port(), tmp_path)
    a = await _start_tls_node(_free_port(), tmp_path)
    try:
        spoofed = Contact(
            node_id=b.identity.node_id,       # чужой NodeID
            public_key=b.identity.public_key_bytes,
            addresses=[f"127.0.0.1:{a.port}"],
        )

        reader, writer = await asyncio.open_connection(
            "127.0.0.1", b.port, ssl=a._client_ctx,
            server_hostname="p2p-peer",
        )
        rid = b"spoof-rid-01234x"
        writer.write(encode_frame(
            MessageType.PING,
            encode_ping_request(spoofed),
            request_id=rid,
        ))
        await writer.drain()

        # --- ожидание ERROR ---
        decoder = FrameDecoder()
        response = None
        while response is None:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=3.0)
            if not chunk:
                raise ConnectionError(
                    "server closed connection before sending ERROR "
                    "(TLS handshake likely failed — see diag_tls.py)"
                )
            for frame in decoder.feed(chunk):
                if frame.request_id == rid:
                    response = frame
                    break
        assert response.type == MessageType.ERROR
        assert b"claimed NodeID" in response.payload

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    finally:
        await a.stop()
        await b.stop()

def _ensure_ca(tmp_path: Path):
    if "ca" not in _CA_CACHE:
        ca_identity = Identity.generate()
        ca_cert, _ = generate_ca(ca_identity, tmp_path / "ca")
        _CA_CACHE["ca"] = (ca_identity, ca_cert)
    return _CA_CACHE["ca"]


async def _start_tls_node(port: int, tmp_path: Path) -> Node:
    ca_identity, ca_cert = _ensure_ca(tmp_path)
    identity = Identity.generate()
    cert_path, key_path = generate_signed_cert(
        identity,
        ca_identity.private_key,
        ca_cert,
        tmp_path / identity.node_id.hex(),
    )
    server_ctx = make_server_context(cert_path, key_path, ca_cert)
    client_ctx = make_client_context(cert_path, key_path, ca_cert)
    node = Node(identity, "127.0.0.1", port, k=3, alpha=3)
    await node.start(server_ctx=server_ctx, client_ctx=client_ctx)
    return node