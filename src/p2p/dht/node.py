from __future__ import annotations

import asyncio
import logging
import os
import time

from ..identity import Identity, verify_node_id
from ..security.e2e import (
    E2EError,
    finish_handshake,
    respond_handshake,
    start_handshake,
)
from ..security.replay import ReplayCache
from ..security.tls import assert_peer_matches, extract_peer_node_id
from ..transport.frame import (
    Frame,
    FrameDecoder,
    FrameError,
    MessageType,
    encode_frame,
)
from ..tunnel.types import TunnelState
from .contact import Contact
from .k_bucket import AddResult
from .protocol import (
    decode_find_node_request,
    decode_find_node_response,
    decode_find_value_request,
    decode_find_value_response,
    decode_ping_request,
    decode_ping_response,
    decode_store_request,
    decode_store_response,
    decode_tunnel_ack,
    decode_tunnel_build,
    decode_tunnel_build_fail,
    decode_tunnel_build_ok,
    decode_tunnel_data,
    encode_find_node_request,
    encode_find_node_response,
    encode_find_value_request,
    encode_find_value_response_found,
    encode_find_value_response_not_found,
    encode_ping_request,
    encode_ping_response,
    encode_store_request,
    encode_store_response,
    encode_tunnel_ack,
    encode_tunnel_build,
    encode_tunnel_build_fail,
    encode_tunnel_build_ok,
    encode_tunnel_data,
)
from .record import (
    NodeRecord,
    record_key,
    sign_record,
    validate_record,
)
from .routing_table import RoutingTable
from .storage import DHTStorage, StoreResult
from .xor import xor_distance

log = logging.getLogger(__name__)

RPC_TIMEOUT = 5.0
EVICTION_PING_TIMEOUT = 2.0
DEFAULT_RECORD_TTL = 180.0
TUNNEL_BUILD_TIMEOUT = 15.0
TUNNEL_ACK_TIMEOUT = 5.0

class Node:
    def __init__(
        self,
        identity: Identity,
        host: str,
        port: int,
        k: int = 3,
        alpha: int = 3,
        replication_factor: int = 3,
    ):
        self.identity = identity
        self.host = host
        self.port = port
        self.k = k
        self.alpha = alpha
        self.replication_factor = replication_factor
        self.routing_table = RoutingTable(identity.node_id, k)
        self.storage = DHTStorage()

        self._server: asyncio.AbstractServer | None = None
        self._handlers = {
            MessageType.PING: self._handle_ping,
            MessageType.FIND_NODE_REQUEST: self._handle_find_node,
            MessageType.STORE_REQUEST: self._handle_store,
            MessageType.FIND_VALUE_REQUEST: self._handle_find_value,
        }
        self._response_types = {
            MessageType.PING: MessageType.PONG,
            MessageType.FIND_NODE_REQUEST: MessageType.FIND_NODE_RESPONSE,
            MessageType.STORE_REQUEST: MessageType.STORE_RESPONSE,
            MessageType.FIND_VALUE_REQUEST: MessageType.FIND_VALUE_RESPONSE,
        }
        self._republish_task: asyncio.Task | None = None
        self._last_seq_ms: int = 0

        self._replay_cache = ReplayCache()
        self._server_ctx = None
        self._client_ctx = None

        # Tunnel state, keyed by tunnel_id
        # Each entry: {state, role, path, session, writer, reader, decoder,
        #              send_seq, pending_acks, received_queue, prev_writer,
        #              next_writer, relay_task}
        self._tunnels: dict[bytes, dict] = {}

    @property
    def contact(self) -> Contact:
        return Contact.from_identity(self.identity, f"{self.host}:{self.port}")

    async def start(
        self,
        server_ctx: ssl.SSLContext | None = None,
        client_ctx: ssl.SSLContext | None = None,
    ) -> None:
        self._server_ctx = server_ctx
        self._client_ctx = client_ctx
        self._server = await asyncio.start_server(
            self._handle_connection, self.host, self.port, ssl=server_ctx,
        )
        log.info(
            "node %s listening on %s:%d (tls=%s)",
            self.identity.node_id.hex()[:8], self.host, self.port,
            "on" if server_ctx else "off",
        )

    async def stop(self) -> None:
        # 1. Отменяем все tunnel-задачи и закрываем writer'ы
        tasks_to_await: list[asyncio.Task] = []
        for tid, t in list(self._tunnels.items()):
            for key in ("relay_task", "receiver_task", "initiator_task"):
                task = t.get(key)
                if task is not None and not task.done():
                    task.cancel()
                    tasks_to_await.append(task)
            for key in ("prev_writer", "next_writer", "writer"):
                w = t.get(key)
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass

        # 2. Ждём отмены задач с верхней границей по времени
        if tasks_to_await:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks_to_await, return_exceptions=True),
                    timeout=2.0,
                )
            except (asyncio.TimeoutError, Exception):
                pass

        self._tunnels.clear()

        # 3. Останавливаем republish
        if self._republish_task is not None:
            self._republish_task.cancel()
            try:
                await self._republish_task
            except asyncio.CancelledError:
                pass
            self._republish_task = None

        # 4. Останавливаем сервер (с защитой от зависания wait_closed)
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
            self._server = None

    # ---- серверная сторона ----

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer_cert_node_id: bytes | None = None
        if self._server_ctx is not None:
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is None:
                log.warning("TLS expected but ssl_object missing")
                writer.close()
                return
            try:
                peer_cert_node_id = extract_peer_node_id(ssl_obj)
            except ValueError as exc:
                log.warning("rejecting peer: %s", exc)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return

        decoder = FrameDecoder()
        handed_off = False
        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    return
                for frame in decoder.feed(chunk):
                    dedup_peer = peer_cert_node_id if peer_cert_node_id else b""
                    if not self._replay_cache.check_and_add(dedup_peer, frame.request_id):
                        log.warning(
                            "replay detected from %s, request_id=%s",
                            dedup_peer.hex()[:8], frame.request_id.hex()[:8],
                        )
                        writer.write(encode_frame(
                            MessageType.ERROR, b"replay detected",
                            request_id=frame.request_id,
                        ))
                        await writer.drain()
                        continue

                    if frame.type == MessageType.TUNNEL_BUILD:
                        handed_off = await self._on_tunnel_build(
                            frame, reader, writer, decoder, peer_cert_node_id,
                        )
                        if handed_off:
                            return
                        continue

                    response = await self._dispatch(frame, peer_cert_node_id)
                    if response is not None:
                        writer.write(response)
                        await writer.drain()
        except (ConnectionError, FrameError) as exc:
            log.debug("connection dropped: %s", exc)
        finally:
            if not handed_off:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass


    async def _dispatch(
        self, frame: Frame, peer_cert_node_id: bytes | None,
    ) -> bytes | None:
        handler = self._handlers.get(frame.type)
        if handler is None:
            return encode_frame(
                MessageType.ERROR,
                b"unknown message type",
                request_id=frame.request_id,
            )
        try:
            response_payload = await handler(frame.payload, peer_cert_node_id)
            response_type = self._response_types[frame.type]
            return encode_frame(
                response_type, response_payload, request_id=frame.request_id,
            )
        except Exception as exc:
            log.warning("handler error type=%s: %s", frame.type, exc)
            return encode_frame(
                MessageType.ERROR,
                str(exc).encode()[:512],
                request_id=frame.request_id,
            )
            

    def _verify_peer(
        self, sender: Contact, peer_cert_node_id: bytes | None,
    ) -> None:
        """Привязка заявленного NodeID к сертификату peer."""
        if peer_cert_node_id is None:
            return  # TLS отключён (тесты нижних спринтов)
        if sender.node_id != peer_cert_node_id:
            raise ValueError(
                f"claimed NodeID {sender.node_id.hex()[:16]} != cert "
                f"NodeID {peer_cert_node_id.hex()[:16]}"
            )

    async def _handle_ping(
        self, payload: bytes, peer_cert_node_id: bytes | None,
    ) -> bytes:
        sender = decode_ping_request(payload)
        self._verify_peer(sender, peer_cert_node_id)
        await self._add_contact(sender)
        return encode_ping_response(self.contact)

    async def _handle_find_node(
        self, payload: bytes, peer_cert_node_id: bytes | None,
    ) -> bytes:
        sender, target = decode_find_node_request(payload)
        self._verify_peer(sender, peer_cert_node_id)
        await self._add_contact(sender)
        closest = self.routing_table.closest(target, self.k)
        return encode_find_node_response(self.contact, closest)

    async def _handle_store(
        self, payload: bytes, peer_cert_node_id: bytes | None,
    ) -> bytes:
        sender, record = decode_store_request(payload)
        self._verify_peer(sender, peer_cert_node_id)
        await self._add_contact(sender)
        now = time.time()
        error = validate_record(record, now)
        if error is not None:
            return encode_store_response("invalid", error)
        result = self.storage.store(record, now=now)
        if result in (StoreResult.OK, StoreResult.DUPLICATE):
            return encode_store_response("OK")
        return encode_store_response(result.value)

    async def _handle_find_value(
        self, payload: bytes, peer_cert_node_id: bytes | None,
    ) -> bytes:
        sender, key = decode_find_value_request(payload)
        self._verify_peer(sender, peer_cert_node_id)
        await self._add_contact(sender)
        record = self.storage.get(key, now=time.time())
        if record is not None:
            return encode_find_value_response_found(self.contact, record)
        closest = self.routing_table.closest(key, self.k)
        return encode_find_value_response_not_found(self.contact, closest)

    async def _add_contact(self, contact: Contact) -> None:
        if not verify_node_id(contact.public_key, contact.node_id):
            raise ValueError(
                f"invalid NodeID for contact {contact.node_id.hex()[:8]}"
            )
        if contact.node_id == self.identity.node_id:
            return
        result = self.routing_table.add_contact(contact)
        if result is AddResult.FULL:
            bucket = self.routing_table.bucket_for(contact.node_id)
            oldest = bucket.oldest()
            if oldest is None:
                return
            alive = await self._try_ping(oldest)
            self.routing_table.handle_full_bucket(contact, oldest_alive=alive)

    async def _try_ping(self, contact: Contact) -> bool:
        try:
            await self._rpc_call(
                contact,
                MessageType.PING,
                encode_ping_request(self.contact),
                timeout=EVICTION_PING_TIMEOUT,
            )
            return True
        except Exception:
            return False

    # ---- клиентская сторона ----

    async def _rpc_call(
        self,
        contact: Contact,
        msg_type: int,
        payload: bytes,
        timeout: float = RPC_TIMEOUT,
    ) -> bytes:
        addr = contact.primary_address()
        host, port_str = addr.rsplit(":", 1)
        port = int(port_str)

        ssl_arg = self._client_ctx
        server_hostname = "p2p-peer" if ssl_arg is not None else None

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host, port, ssl=ssl_arg, server_hostname=server_hostname,
            ),
            timeout=timeout,
        )
        try:
            if ssl_arg is not None:
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is None:
                    raise ConnectionError("TLS expected but no ssl_object")
                assert_peer_matches(ssl_obj, contact.node_id)

            request_id = os.urandom(16)
            writer.write(
                encode_frame(msg_type, payload, request_id=request_id)
            )
            await writer.drain()

            decoder = FrameDecoder()
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError(f"rpc timeout to {addr}")
                chunk = await asyncio.wait_for(
                    reader.read(4096), timeout=remaining
                )
                if not chunk:
                    raise ConnectionError(f"connection closed by {addr}")
                for frame in decoder.feed(chunk):
                    if frame.request_id != request_id:
                        continue
                    if frame.type == MessageType.ERROR:
                        raise RuntimeError(
                            f"remote error: "
                            f"{frame.payload.decode('utf-8', 'replace')}"
                        )
                    return frame.payload
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def ping(self, contact: Contact) -> Contact:
        payload = await self._rpc_call(
            contact, MessageType.PING, encode_ping_request(self.contact)
        )
        responder = decode_ping_response(payload)
        await self._add_contact(responder)
        return responder

    async def find_node(
        self, contact: Contact, target: bytes
    ) -> list[Contact]:
        payload = await self._rpc_call(
            contact,
            MessageType.FIND_NODE_REQUEST,
            encode_find_node_request(self.contact, target),
        )
        responder, contacts = decode_find_node_response(payload)
        await self._add_contact(responder)
        return [
            c for c in contacts if verify_node_id(c.public_key, c.node_id)
        ]

    async def bootstrap(self, addresses: list[str]) -> None:
        """Подключиться к известным узлам.

        Не делает self-lookup: это отдельная операция refresh(),
        чтобы клиент мог сам решать, когда исследовать окрестность.
        """
        for addr in addresses:
            try:
                host, port_str = addr.rsplit(":", 1)
                await self._bootstrap_ping(host, int(port_str))
            except Exception as exc:
                log.warning("bootstrap to %s failed: %s", addr, exc)

    async def refresh(self) -> None:
        """Периодическая операция: self-lookup для поиска соседей."""
        if self.routing_table.total_contacts() > 0:
            await self.lookup_node(self.identity.node_id)

    async def _bootstrap_ping(self, host: str, port: int) -> None:
        ssl_arg = self._client_ctx
        server_hostname = "p2p-peer" if ssl_arg is not None else None

        reader, writer = await asyncio.open_connection(
            host, port, ssl=ssl_arg, server_hostname=server_hostname,
        )
        try:
            ssl_obj = None
            if ssl_arg is not None:
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is None:
                    raise ConnectionError("TLS expected but no ssl_object")

            request_id = os.urandom(16)
            writer.write(
                encode_frame(
                    MessageType.PING,
                    encode_ping_request(self.contact),
                    request_id=request_id,
                )
            )
            await writer.drain()

            decoder = FrameDecoder()
            while True:
                chunk = await asyncio.wait_for(
                    reader.read(4096), timeout=RPC_TIMEOUT
                )
                if not chunk:
                    raise ConnectionError("closed during bootstrap")
                for frame in decoder.feed(chunk):
                    if (
                        frame.request_id == request_id
                        and frame.type == MessageType.PONG
                    ):
                        responder = decode_ping_response(frame.payload)
                        # Проверяем: cert peer привязан к NodeID, который
                        # ответчик заявил в PONG.
                        if ssl_obj is not None:
                            assert_peer_matches(
                                ssl_obj, responder.node_id,
                            )
                        await self._add_contact(responder)
                        return
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def lookup_node(
        self, target: bytes, with_metrics: bool = False,
    ):
        """Итеративный Kademlia-lookup с ALPHA параллельных RPC.

        Если with_metrics=True, возвращает (shortlist, LookupMetrics).
        """
        metrics = None
        if with_metrics:
            import uuid as _uuid
            from ..experiment.metrics import LookupMetrics
            target_absent = target not in {
                c.node_id
                for b in self.routing_table._buckets
                for c in b.get_contacts()
            }
            metrics = LookupMetrics(
                lookup_id=str(_uuid.uuid4()),
                initiator_node_id=self.identity.node_id,
                target_node_id=target,
                target_absent_before=target_absent,
                started_at=time.monotonic(),
            )

        shortlist = self.routing_table.closest(target, self.k)
        seen: set[bytes] = {c.node_id for c in shortlist}
        contacted: set[bytes] = set()
        found_target = any(c.node_id == target for c in shortlist)

        while True:
            candidates = [
                c for c in shortlist if c.node_id not in contacted
            ][: self.alpha]
            if not candidates:
                break

            if metrics is not None:
                metrics.iterations += 1

            results = await asyncio.gather(
                *(self.find_node(c, target) for c in candidates),
                return_exceptions=True,
            )

            for cand, res in zip(candidates, results):
                contacted.add(cand.node_id)
                if metrics is not None:
                    metrics.rpc_count += 1
                    metrics.contacted_nodes.append(cand.node_id)
                    if cand.node_id == target:
                        found_target = True
                if isinstance(res, Exception):
                    if metrics is not None:
                        if isinstance(res, asyncio.TimeoutError):
                            metrics.timeouts += 1
                        else:
                            metrics.errors += 1
                    log.debug(
                        "lookup rpc to %s failed: %s",
                        cand.node_id.hex()[:8], res,
                    )
                    continue
                for new_contact in res:
                    if new_contact.node_id == target:
                        found_target = True
                    if (
                        new_contact.node_id not in seen
                        and new_contact.node_id != self.identity.node_id
                    ):
                        seen.add(new_contact.node_id)
                        shortlist.append(new_contact)

            shortlist.sort(key=lambda c: xor_distance(target, c.node_id))
            shortlist = shortlist[: self.k]

        if metrics is not None:
            metrics.found = found_target or any(
                c.node_id == target for c in shortlist
            )
            metrics.finished_at = time.monotonic()
            metrics.duration_ms = (
                metrics.finished_at - metrics.started_at
            ) * 1000
            return shortlist, metrics
        return shortlist
    
    async def put_record(
        self, record: NodeRecord, timeout: float = RPC_TIMEOUT,
    ) -> bool:
        """STORE на R ближайших к ключу узлов.

        STORE считается успешным при ≥2 подтверждениях из R (TZ 10.3).
        Возвращает True при успехе, False если кворум не набран.
        """
        key = record_key(record)
        candidates = await self.lookup_node(key)

        own_id = self.identity.node_id
        own_distance = xor_distance(key, own_id)
        include_self = (
            len(candidates) < self.replication_factor
            or (
                candidates
                and own_distance < xor_distance(key, candidates[-1].node_id)
            )
        )
        if include_self:
            self_contact = Contact(
                node_id=own_id,
                public_key=self.identity.public_key_bytes,
                addresses=[f"{self.host}:{self.port}"],
            )
            candidates = list(candidates) + [self_contact]

        candidates.sort(key=lambda c: xor_distance(key, c.node_id))
        candidates = candidates[: self.replication_factor]

        ok = 0
        for contact in candidates:
            if contact.node_id == own_id:
                result = self.storage.store(record, now=time.time())
                if result in (StoreResult.OK, StoreResult.DUPLICATE):
                    ok += 1
                continue
            try:
                payload = encode_store_request(self.contact, record)
                response = await self._rpc_call(
                    contact, MessageType.STORE_REQUEST, payload, timeout=timeout,
                )
                data = decode_store_response(response)
                if data.get("status") == "OK":
                    ok += 1
            except Exception as exc:
                log.debug(
                    "STORE to %s failed: %s",
                    contact.node_id.hex()[:8], exc,
                )

        return ok >= 2

    async def get_record(self, key: bytes) -> NodeRecord | None:
        now = time.time()
        local = self.storage.get(key, now=now)
        if local is not None:
            return local
        return await self._iterative_find_value(key)

    async def _iterative_find_value(self, key: bytes) -> NodeRecord | None:
        shortlist = self.routing_table.closest(key, self.k)
        seen: set[bytes] = {c.node_id for c in shortlist}
        contacted: set[bytes] = set()

        while True:
            batch = [
                c for c in shortlist if c.node_id not in contacted
            ][: self.alpha]
            if not batch:
                break

            results = await asyncio.gather(
                *(self._find_value_rpc(c, key) for c in batch),
                return_exceptions=True,
            )

            for cand, res in zip(batch, results):
                contacted.add(cand.node_id)
                if isinstance(res, Exception):
                    log.debug(
                        "FIND_VALUE to %s failed: %s",
                        cand.node_id.hex()[:8], res,
                    )
                    continue
                if res["found"]:
                    record = res["record"]
                    if (
                        record is not None
                        and validate_record(record, time.time()) is None
                    ):
                        self.storage.store(record)
                        return record
                for nc in res["contacts"]:
                    if (
                        nc.node_id not in seen
                        and nc.node_id != self.identity.node_id
                    ):
                        seen.add(nc.node_id)
                        shortlist.append(nc)

            shortlist.sort(key=lambda c: xor_distance(key, c.node_id))
            shortlist = shortlist[: self.k]

        return None

    async def _find_value_rpc(self, contact: Contact, key: bytes) -> dict:
        payload = await self._rpc_call(
            contact,
            MessageType.FIND_VALUE_REQUEST,
            encode_find_value_request(self.contact, key),
        )
        data = decode_find_value_response(payload)
        await self._add_contact(data["sender"])
        valid_contacts = [
            c for c in data["contacts"]
            if verify_node_id(c.public_key, c.node_id)
        ]
        return {
            "found": data["found"],
            "record": data["record"],
            "contacts": valid_contacts,
        }
    
    def _next_sequence(self) -> int:
        """Монотонный sequence_number: миллисекундный timestamp с защитой
        от коллизий в пределах одного процесса. Не требует персистентности
        (в отличие от счётчика): после перезапуска новое значение заведомо
        больше старого при корректных часах."""
        candidate = int(time.time() * 1000)
        if candidate <= self._last_seq_ms:
            candidate = self._last_seq_ms + 1
        self._last_seq_ms = candidate
        return candidate

    def create_self_record(self, ttl: float = DEFAULT_RECORD_TTL) -> NodeRecord:
        now = time.time()
        record = NodeRecord(
            node_id=self.identity.node_id,
            identity_public_key=self.identity.public_key_bytes,
            addresses=[f"{self.host}:{self.port}"],
            sequence_number=self._next_sequence(),
            issued_at=now,
            expires_at=now + ttl,
            signature=b"",
        )
        sign_record(record, self.identity.private_key)
        return record

    async def start_republish(self, ttl: float = DEFAULT_RECORD_TTL) -> None:
        if self._republish_task is not None:
            return
        self._republish_task = asyncio.create_task(self._republish_loop(ttl))

    async def stop_republish(self) -> None:
        if self._republish_task is None:
            return
        self._republish_task.cancel()
        try:
            await self._republish_task
        except asyncio.CancelledError:
            pass
        self._republish_task = None

    async def _republish_loop(self, ttl: float) -> None:
        while True:
            try:
                record = self.create_self_record(ttl)
                await self.put_record(record)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("republish failed: %s", exc)
            await asyncio.sleep(ttl / 2)

        # ---- TUNNEL ----

    async def _on_tunnel_build(
        self, frame: Frame,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        decoder: FrameDecoder,
        peer_cert_node_id: bytes | None,
    ) -> bool:
        """Возвращает True, если соединение передано фоновой задаче
        (relay pipe или receiver loop). False — ошибка, writer свободен."""
        try:
            tunnel_id, path, current_index, e2e_wire = decode_tunnel_build(frame.payload)
        except Exception as exc:
            writer.write(encode_frame(
                MessageType.ERROR, f"bad TUNNEL_BUILD: {exc}".encode()[:512],
                request_id=frame.request_id,
            ))
            await writer.drain()
            return False

        try:
            if not (0 < current_index < len(path)):
                raise ValueError(f"current_index {current_index} out of range")
            if path[current_index] != self.identity.node_id:
                raise ValueError("path[current_index] does not match own node_id")
            if len(set(path)) != len(path):
                raise ValueError("path contains duplicate node_ids")
        except ValueError as exc:
            writer.write(encode_frame(
                MessageType.TUNNEL_BUILD_FAIL,
                encode_tunnel_build_fail(tunnel_id, str(exc)),
                request_id=frame.request_id,
            ))
            await writer.drain()
            return False

        if current_index == len(path) - 1:
            return await self._as_receiver_tunnel_build(
                frame, reader, writer, decoder, tunnel_id, path, e2e_wire,
                peer_cert_node_id,
            )
        return await self._as_relay_tunnel_build(
            frame, reader, writer, decoder, tunnel_id, path, current_index,
            e2e_wire, peer_cert_node_id,
        )

    async def _as_relay_tunnel_build(
        self, frame, prev_reader, prev_writer, prev_decoder,
        tunnel_id, path, current_index, e2e_wire, peer_cert_node_id,
    ) -> bool:
        expected_prev = path[current_index - 1]
        if peer_cert_node_id is not None and peer_cert_node_id != expected_prev:
            prev_writer.write(encode_frame(
                MessageType.TUNNEL_BUILD_FAIL,
                encode_tunnel_build_fail(
                    tunnel_id, "prev peer cert does not match path",
                ),
                request_id=frame.request_id,
            ))
            await prev_writer.drain()
            return False

        next_node_id = path[current_index + 1]
        next_contact = await self._get_or_lookup_contact(next_node_id)
        if next_contact is None:
            prev_writer.write(encode_frame(
                MessageType.TUNNEL_BUILD_FAIL,
                encode_tunnel_build_fail(
                    tunnel_id,
                    f"unknown next hop {next_node_id.hex()[:8]}",
                ),
                request_id=frame.request_id,
            ))
            await prev_writer.drain()
            return False

        try:
            next_reader, next_writer = await self._open_tunnel_connection(next_contact)
        except Exception as exc:
            prev_writer.write(encode_frame(
                MessageType.TUNNEL_BUILD_FAIL,
                encode_tunnel_build_fail(tunnel_id, f"connect to next: {exc}"),
                request_id=frame.request_id,
            ))
            await prev_writer.drain()
            return False

        new_rid = os.urandom(16)
        try:
            next_writer.write(encode_frame(
                MessageType.TUNNEL_BUILD,
                encode_tunnel_build(
                    tunnel_id, path, current_index + 1, e2e_wire,
                ),
                request_id=new_rid,
            ))
            await next_writer.drain()
        except Exception as exc:
            next_writer.close()
            prev_writer.write(encode_frame(
                MessageType.TUNNEL_BUILD_FAIL,
                encode_tunnel_build_fail(tunnel_id, f"send build: {exc}"),
                request_id=frame.request_id,
            ))
            await prev_writer.drain()
            return False

        # Wait for TUNNEL_BUILD_OK or TUNNEL_BUILD_FAIL from next hop
        next_decoder = FrameDecoder()
        build_ok_payload = None
        try:
            while build_ok_payload is None:
                chunk = await asyncio.wait_for(
                    next_reader.read(4096), timeout=TUNNEL_BUILD_TIMEOUT,
                )
                if not chunk:
                    raise ConnectionError("next hop closed during build")
                for f in next_decoder.feed(chunk):
                    if f.request_id != new_rid:
                        continue
                    if f.type == MessageType.TUNNEL_BUILD_OK:
                        build_ok_payload = f.payload
                    elif f.type == MessageType.TUNNEL_BUILD_FAIL:
                        _, reason = decode_tunnel_build_fail(f.payload)
                        next_writer.close()
                        prev_writer.write(encode_frame(
                            MessageType.TUNNEL_BUILD_FAIL,
                            encode_tunnel_build_fail(
                                tunnel_id, f"downstream: {reason}",
                            ),
                            request_id=frame.request_id,
                        ))
                        await prev_writer.drain()
                        return False
                    break
        except Exception as exc:
            next_writer.close()
            prev_writer.write(encode_frame(
                MessageType.TUNNEL_BUILD_FAIL,
                encode_tunnel_build_fail(tunnel_id, f"build wait: {exc}"),
                request_id=frame.request_id,
            ))
            await prev_writer.drain()
            return False

        # Forward BUILD_OK upstream
        prev_writer.write(encode_frame(
            MessageType.TUNNEL_BUILD_OK, build_ok_payload,
            request_id=frame.request_id,
        ))
        await prev_writer.drain()

        # Register relay
        self._tunnels[tunnel_id] = {
            "state": TunnelState.ACTIVE,
            "role": "relay",
            "path": path,
            "current_index": current_index,
            "prev_writer": prev_writer,
            "next_writer": next_writer,
            "relay_task": None,
        }

        task = asyncio.create_task(self._forward_bidirectional(
            tunnel_id, prev_reader, prev_decoder, prev_writer,
            next_reader, next_decoder, next_writer,
        ))
        self._tunnels[tunnel_id]["relay_task"] = task
        return True

    async def _as_receiver_tunnel_build(
        self, frame, reader, writer, decoder,
        tunnel_id, path, e2e_wire, peer_cert_node_id,
    ) -> bool:
        expected_prev = path[-2]
        if peer_cert_node_id is not None and peer_cert_node_id != expected_prev:
            writer.write(encode_frame(
                MessageType.TUNNEL_BUILD_FAIL,
                encode_tunnel_build_fail(
                    tunnel_id, "prev peer cert does not match path",
                ),
                request_id=frame.request_id,
            ))
            await writer.drain()
            return False

        initiator_node_id = path[0]
        try:
            session, e2e_receiver_wire = respond_handshake(
                self.identity.private_key,
                self.identity.node_id,
                self.identity.public_key_bytes,
                initiator_node_id,
                e2e_wire,
            )
        except E2EError as exc:
            writer.write(encode_frame(
                MessageType.TUNNEL_BUILD_FAIL,
                encode_tunnel_build_fail(tunnel_id, f"E2E: {exc}"),
                request_id=frame.request_id,
            ))
            await writer.drain()
            return False

        writer.write(encode_frame(
            MessageType.TUNNEL_BUILD_OK,
            encode_tunnel_build_ok(tunnel_id, e2e_receiver_wire),
            request_id=frame.request_id,
        ))
        await writer.drain()

        self._tunnels[tunnel_id] = {
            "state": TunnelState.ACTIVE,
            "role": "receiver",
            "path": path,
            "session": session,
            "prev_writer": writer,
            "reader": reader,
            "decoder": decoder,
            "received_queue": asyncio.Queue(),
        }

        task = asyncio.create_task(self._receiver_loop(tunnel_id))
        self._tunnels[tunnel_id]["receiver_task"] = task
        return True

    async def _forward_bidirectional(
        self, tunnel_id,
        prev_reader, prev_decoder, prev_writer,
        next_reader, next_decoder, next_writer,
    ) -> None:
        """Ретранслятор: слепо пересылает кадры между prev и next."""

        async def pipe(read_reader, read_decoder, write_writer):
            try:
                while True:
                    chunk = await read_reader.read(4096)
                    if not chunk:
                        return
                    for frame in read_decoder.feed(chunk):
                        # Новая request_id на каждом хопе, чтобы не
                        # конфликтовать с replay-cache выше по цепочке.
                        new_frame = encode_frame(
                            frame.type, frame.payload,
                            request_id=os.urandom(16), flags=frame.flags,
                        )
                        write_writer.write(new_frame)
                        await write_writer.drain()
            except (ConnectionError, FrameError, asyncio.CancelledError):
                pass
            finally:
                try:
                    write_writer.close()
                except Exception:
                    pass

        try:
            await asyncio.gather(
                pipe(prev_reader, prev_decoder, next_writer),
                pipe(next_reader, next_decoder, prev_writer),
            )
        finally:
            t = self._tunnels.get(tunnel_id)
            if t is not None:
                t["state"] = TunnelState.DEAD

    async def _receiver_loop(self, tunnel_id: bytes) -> None:
        t = self._tunnels[tunnel_id]
        reader = t["reader"]
        decoder = t["decoder"]
        writer = t["prev_writer"]
        session = t["session"]
        queue = t["received_queue"]

        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    return
                for frame in decoder.feed(chunk):
                    if frame.type == MessageType.TUNNEL_DATA:
                        try:
                            _, seq, e2e_payload = decode_tunnel_data(frame.payload)
                            plaintext = session.decrypt(e2e_payload)
                        except Exception as exc:
                            log.warning(
                                "tunnel %s decrypt failed: %s",
                                tunnel_id.hex()[:8], exc,
                            )
                            continue
                        await queue.put((seq, plaintext))
                        try:
                            writer.write(encode_frame(
                                MessageType.TUNNEL_ACK,
                                encode_tunnel_ack(tunnel_id, seq),
                                request_id=os.urandom(16),
                            ))
                            await writer.drain()
                        except Exception as exc:
                            log.debug("ACK send failed: %s", exc)
                            return
                    elif frame.type == MessageType.TUNNEL_CLOSE:
                        return
        except (ConnectionError, FrameError, asyncio.CancelledError):
            pass
        finally:
            t["state"] = TunnelState.DEAD
            try:
                writer.close()
            except Exception:
                pass

    async def _initiator_reader_loop(self, tunnel_id: bytes) -> None:
        t = self._tunnels[tunnel_id]
        reader = t["reader"]
        decoder = t["decoder"]
        pending_acks = t["pending_acks"]

        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    return
                for frame in decoder.feed(chunk):
                    if frame.type == MessageType.TUNNEL_ACK:
                        try:
                            _, seq = decode_tunnel_ack(frame.payload)
                        except Exception:
                            continue
                        fut = pending_acks.pop(seq, None)
                        if fut is not None and not fut.done():
                            fut.set_result(True)
                    elif frame.type == MessageType.TUNNEL_CLOSE:
                        return
        except (ConnectionError, FrameError, asyncio.CancelledError):
            pass
        finally:
            t["state"] = TunnelState.DEAD
            for fut in pending_acks.values():
                if not fut.done():
                    fut.set_exception(ConnectionError("tunnel died"))
            pending_acks.clear()

    async def _open_tunnel_connection(self, contact: Contact):
        addr = contact.primary_address()
        host, port_str = addr.rsplit(":", 1)
        port = int(port_str)

        ssl_arg = self._client_ctx
        server_hostname = "p2p-peer" if ssl_arg is not None else None

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host, port, ssl=ssl_arg, server_hostname=server_hostname,
            ),
            timeout=RPC_TIMEOUT,
        )
        if ssl_arg is not None:
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is None:
                writer.close()
                raise ConnectionError("TLS expected but no ssl_object")
            assert_peer_matches(ssl_obj, contact.node_id)
        return reader, writer

    async def _get_or_lookup_contact(self, node_id: bytes) -> Contact | None:
        c = self.routing_table.get_by_id(node_id)
        if c is not None:
            return c
        try:
            results = await self.lookup_node(node_id)
        except Exception:
            return None
        for c in results:
            if c.node_id == node_id:
                return c
        return None

    # ---- PUBLIC TUNNEL API ----

    def get_tunnel_state(self, tunnel_id: bytes) -> TunnelState | None:
        t = self._tunnels.get(tunnel_id)
        if t is None:
            return None
        return t["state"]

    async def build_tunnel(
        self,
        receiver_node_id: bytes,
        path: list[bytes] | None = None,
    ) -> bytes:
        if path is None:
            path = await self._auto_build_path(receiver_node_id)
        if len(path) < 3:
            raise ValueError(
                f"path must have at least 1 relay, got {len(path)}"
            )
        if path[0] != self.identity.node_id:
            raise ValueError("path[0] must be own node_id")
        if path[-1] != receiver_node_id:
            raise ValueError("path[-1] must be receiver_node_id")
        if len(set(path)) != len(path):
            raise ValueError("path contains duplicate node_ids")
        if self.identity.node_id in path[1:-1]:
            raise ValueError("own node_id cannot be an intermediate relay")

        tunnel_id = os.urandom(16)

        init_state, e2e_init_wire = start_handshake(
            self.identity.private_key,
            self.identity.node_id,
            self.identity.public_key_bytes,
            receiver_node_id,
        )

        first_relay_id = path[1]
        first_relay = await self._get_or_lookup_contact(first_relay_id)
        if first_relay is None:
            raise RuntimeError(
                f"don't know relay {first_relay_id.hex()[:8]}"
            )

        reader, writer = await self._open_tunnel_connection(first_relay)

        build_payload = encode_tunnel_build(
            tunnel_id, path, 1, e2e_init_wire,
        )
        rid = os.urandom(16)
        writer.write(encode_frame(
            MessageType.TUNNEL_BUILD, build_payload, request_id=rid,
        ))
        await writer.drain()

        decoder = FrameDecoder()
        build_ok_payload = None
        try:
            while build_ok_payload is None:
                chunk = await asyncio.wait_for(
                    reader.read(4096), timeout=TUNNEL_BUILD_TIMEOUT,
                )
                if not chunk:
                    raise ConnectionError("relay closed during build")
                for f in decoder.feed(chunk):
                    if f.request_id != rid:
                        continue
                    if f.type == MessageType.TUNNEL_BUILD_OK:
                        build_ok_payload = f.payload
                    elif f.type == MessageType.TUNNEL_BUILD_FAIL:
                        _, reason = decode_tunnel_build_fail(f.payload)
                        writer.close()
                        raise RuntimeError(f"tunnel build failed: {reason}")
                    elif f.type == MessageType.ERROR:
                        writer.close()
                        raise RuntimeError(
                            f"tunnel build error: "
                            f"{f.payload.decode('utf-8', 'replace')}"
                        )
                    break
        except Exception:
            writer.close()
            raise

        _, e2e_receiver_wire = decode_tunnel_build_ok(build_ok_payload)
        session = finish_handshake(init_state, e2e_receiver_wire)

        self._tunnels[tunnel_id] = {
            "state": TunnelState.ACTIVE,
            "role": "initiator",
            "path": path,
            "session": session,
            "reader": reader,
            "writer": writer,
            "decoder": decoder,
            "send_seq": 0,
            "pending_acks": {},
        }

        task = asyncio.create_task(self._initiator_reader_loop(tunnel_id))
        self._tunnels[tunnel_id]["initiator_task"] = task

        return tunnel_id

    async def _auto_build_path(self, receiver_node_id: bytes) -> list[bytes]:
        """Собирает путь через 2 живых релея. Все кандидаты проверяются
        параллельным PING-ом, чтобы в путь не попал мёртвый узел."""
        # Lookup плюс полный пул из routing table
        lookup_result: list[Contact] = []
        try:
            lookup_result = await self.lookup_node(receiver_node_id)
        except Exception as exc:
            log.debug("auto_build_path: lookup failed: %s", exc)

        seen: set[bytes] = set()
        pool: list[Contact] = []
        for c in lookup_result:
            if c.node_id in seen or c.node_id in (
                self.identity.node_id, receiver_node_id,
            ):
                continue
            seen.add(c.node_id)
            pool.append(c)
        for bucket in self.routing_table._buckets:
            for c in bucket.get_contacts():
                if c.node_id in seen or c.node_id in (
                    self.identity.node_id, receiver_node_id,
                ):
                    continue
                seen.add(c.node_id)
                pool.append(c)

        async def _check(c: Contact) -> Contact | None:
            try:
                await asyncio.wait_for(self.ping(c), timeout=1.0)
                return c
            except Exception:
                return None

        results = await asyncio.gather(
            *(_check(c) for c in pool),
            return_exceptions=True,
        )
        alive = [
            c for c, ok in zip(pool, results)
            if isinstance(ok, Contact)
        ]
        alive.sort(key=lambda c: xor_distance(receiver_node_id, c.node_id))

        if len(alive) < 2:
            raise RuntimeError(
                f"not enough live relays for tunnel to "
                f"{receiver_node_id.hex()[:8]}: "
                f"found {len(alive)}, need 2"
            )

        return [
            self.identity.node_id,
            alive[0].node_id,
            alive[1].node_id,
            receiver_node_id,
        ]

    async def send_via_tunnel(
        self, tunnel_id: bytes, plaintext: bytes,
        timeout: float = TUNNEL_ACK_TIMEOUT,
    ) -> bool:
        t = self._tunnels.get(tunnel_id)
        if t is None or t.get("role") != "initiator":
            raise ValueError(
                f"tunnel {tunnel_id.hex()[:8]} not an active initiator tunnel"
            )
        if t["state"] != TunnelState.ACTIVE:
            raise ValueError(
                f"tunnel {tunnel_id.hex()[:8]} is {t['state']}"
            )

        seq = t["send_seq"]
        t["send_seq"] += 1
        fut = asyncio.get_running_loop().create_future()
        t["pending_acks"][seq] = fut

        e2e_payload = t["session"].encrypt(plaintext)
        try:
            t["writer"].write(encode_frame(
                MessageType.TUNNEL_DATA,
                encode_tunnel_data(tunnel_id, seq, e2e_payload),
                request_id=os.urandom(16),
            ))
            await t["writer"].drain()
        except Exception as exc:
            t["pending_acks"].pop(seq, None)
            raise RuntimeError(f"send failed: {exc}") from exc

        try:
            await asyncio.wait_for(fut, timeout=timeout)
            return True
        except asyncio.TimeoutError:
            t["pending_acks"].pop(seq, None)
            return False
        except ConnectionError:
            return False

    async def receive_from_tunnel(
        self, tunnel_id: bytes, timeout: float = 5.0,
    ) -> tuple[int, bytes]:
        t = self._tunnels.get(tunnel_id)
        if t is None or t.get("role") != "receiver":
            raise ValueError(
                f"tunnel {tunnel_id.hex()[:8]} not a receiver tunnel"
            )
        return await asyncio.wait_for(t["received_queue"].get(), timeout=timeout)

    async def close_tunnel(self, tunnel_id: bytes) -> None:
        t = self._tunnels.get(tunnel_id)
        if t is None:
            return
        if t.get("role") == "initiator":
            try:
                t["writer"].write(encode_frame(
                    MessageType.TUNNEL_CLOSE,
                    b"",
                    request_id=os.urandom(16),
                ))
                await t["writer"].drain()
            except Exception:
                pass
            try:
                t["writer"].close()
            except Exception:
                pass
        t["state"] = TunnelState.DEAD


    async def send_reliable(
        self,
        tunnel_id: bytes,
        plaintext: bytes,
        timeout: float = TUNNEL_ACK_TIMEOUT,
    ) -> tuple[bool, bytes]:
        """Отправка с автоматическим перестроением при отказе релея.

        Возвращает (success, current_tunnel_id). Если туннель был
        перестроен — current_tunnel_id != tunnel_id, и клиент должен
        дальше использовать новое значение.
        """
        try:
            if await self.send_via_tunnel(tunnel_id, plaintext, timeout=timeout):
                return True, tunnel_id
        except Exception as exc:
            log.debug(
                "send via %s failed, will reroute: %s",
                tunnel_id.hex()[:8], exc,
            )

        new_id = await self._reroute_tunnel(tunnel_id)
        if new_id is None:
            return False, tunnel_id

        try:
            if await self.send_via_tunnel(new_id, plaintext, timeout=timeout):
                return True, new_id
        except Exception as exc:
            log.debug(
                "send via rerouted %s failed: %s",
                new_id.hex()[:8], exc,
            )
        return False, new_id

    async def _reroute_tunnel(self, tunnel_id: bytes) -> bytes | None:
        """Строит новый туннель к тому же получателю. Все кандидаты
        проверяются параллельным PING-ом, чтобы в путь не попал мёртвый
        узел (например, остановленный в предыдущем сценарии)."""
        t = self._tunnels.get(tunnel_id)
        if t is None or t.get("role") != "initiator":
            return None

        old_path = list(t.get("path", []))
        if len(old_path) < 3:
            return None
        receiver_id = old_path[-1]

        t["state"] = TunnelState.DEAD
        try:
            t["writer"].close()
        except Exception:
            pass

        # 1. Lookup для актуализации после падения
        try:
            await self.lookup_node(receiver_id)
        except Exception as exc:
            log.debug("reroute: lookup failed: %s", exc)

        # 2. Полный пул из routing table
        seen: set[bytes] = set()
        candidates: list[Contact] = []
        for bucket in self.routing_table._buckets:
            for c in bucket.get_contacts():
                if c.node_id in seen:
                    continue
                seen.add(c.node_id)
                if c.node_id in (self.identity.node_id, receiver_id):
                    continue
                candidates.append(c)

        old_relays = set(old_path[1:-1])
        candidates.sort(key=lambda c: (
            c.node_id in old_relays,           # свежие — первыми
            xor_distance(receiver_id, c.node_id),
        ))

        # 3. Параллельный PING всех кандидатов
        async def _check(c: Contact) -> Contact | None:
            try:
                await asyncio.wait_for(self.ping(c), timeout=1.0)
                return c
            except Exception:
                return None

        results = await asyncio.gather(
            *(_check(c) for c in candidates),
            return_exceptions=True,
        )
        alive = [
            c for c, ok in zip(candidates, results)
            if isinstance(ok, Contact)
        ]
        alive.sort(key=lambda c: xor_distance(receiver_id, c.node_id))

        if len(alive) < 2:
            log.warning(
                "reroute: not enough live candidates (%d) for tunnel "
                "to %s",
                len(alive), receiver_id.hex()[:8],
            )
            return None

        new_path = [
            self.identity.node_id,
            alive[0].node_id,
            alive[1].node_id,
            receiver_id,
        ]
        try:
            return await self.build_tunnel(receiver_id, path=new_path)
        except Exception as exc:
            log.warning("reroute: build failed: %s", exc)
            return None