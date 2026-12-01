from __future__ import annotations

import os
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from ..identity import compute_node_id, verify_node_id

E2E_PROTOCOL_DOMAIN = b"p2p-e2e-v1"
SESSION_ID_BYTES = 16
COUNTER_BYTES = 4
NONCE_BYTES = 12
KEY_BYTES = 32


class E2EError(Exception):
    """Нарушение E2E-протокола: подпись, transcript, replay."""


@dataclass
class E2EHandshakeInitiator:
    """Состояние инициатора до получения ответа от получателя."""

    session_id: bytes
    ephemeral_private: X25519PrivateKey
    ephemeral_public: bytes
    own_node_id: bytes
    own_identity_pub: bytes
    peer_node_id: bytes
    initiator_signature: bytes  # подпись на (session_id || "initiator" || eph_pub)


@dataclass
class E2ESession:
    """Установленная E2E-сессия. Хранит раздельные ключи направлений,
    монотонные счётчики и replay-окно для приёма."""

    session_id: bytes
    send_key: bytes
    recv_key: bytes
    peer_node_id: bytes
    send_counter: int = 0
    highest_recv_counter: int = -1
    _aead_send: AESGCM = field(init=False, repr=False)
    _aead_recv: AESGCM = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._aead_send = AESGCM(self.send_key)
        self._aead_recv = AESGCM(self.recv_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        """Возвращает wire-payload: session_id(16) || counter(4) || ct+tag."""
        if self.send_counter > 0xFFFFFFFF:
            raise E2EError("send counter overflow; rotate session")
        nonce = self.session_id[:8] + self.send_counter.to_bytes(
            COUNTER_BYTES, "big",
        )
        ct = self._aead_send.encrypt(nonce, plaintext, self.session_id)
        packet = (
            self.session_id
            + self.send_counter.to_bytes(COUNTER_BYTES, "big")
            + ct
        )
        self.send_counter += 1
        return packet

    def decrypt(self, packet: bytes) -> bytes:
        """Обратная операция; защита от replay по counter."""
        if len(packet) < SESSION_ID_BYTES + COUNTER_BYTES + 16:
            raise E2EError("packet too short")
        sid = packet[:SESSION_ID_BYTES]
        if sid != self.session_id:
            raise E2EError(
                f"session_id mismatch: got {sid.hex()[:8]}, "
                f"expected {self.session_id.hex()[:8]}"
            )
        counter = int.from_bytes(
            packet[SESSION_ID_BYTES:SESSION_ID_BYTES + COUNTER_BYTES],
            "big",
        )
        if counter <= self.highest_recv_counter:
            raise E2EError(
                f"replay/out-of-order: counter {counter} <= "
                f"{self.highest_recv_counter}"
            )
        nonce = sid[:8] + counter.to_bytes(COUNTER_BYTES, "big")
        ct = packet[SESSION_ID_BYTES + COUNTER_BYTES:]
        try:
            plaintext = self._aead_recv.decrypt(nonce, ct, sid)
        except InvalidTag as exc:
            raise E2EError(f"AEAD authentication failed: {exc}") from exc
        self.highest_recv_counter = counter
        return plaintext


def _hkdf(shared_secret: bytes, session_id: bytes) -> tuple[bytes, bytes]:
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * KEY_BYTES,
        salt=session_id,
        info=E2E_PROTOCOL_DOMAIN,
    ).derive(shared_secret)
    return okm[:KEY_BYTES], okm[KEY_BYTES:]


def _transcript(
    session_id: bytes,
    initiator_node_id: bytes,
    receiver_node_id: bytes,
    initiator_eph: bytes,
    receiver_eph: bytes,
) -> bytes:
    return b"".join([
        E2E_PROTOCOL_DOMAIN,
        session_id,
        initiator_node_id,
        receiver_node_id,
        initiator_eph,
        receiver_eph,
    ])


def start_handshake(
    identity_priv: Ed25519PrivateKey,
    own_node_id: bytes,
    own_identity_pub: bytes,
    peer_node_id: bytes,
) -> tuple[E2EHandshakeInitiator, bytes]:
    """Инициатор: генерирует эфемерную пару X25519 и подпись.

    Возвращает (state, wire_payload) для отправки E2E_INIT.
    Wire-payload: session_id || eph_pub || identity_pub || signature_init.
    """
    ephemeral_private = X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw,
    )
    session_id = os.urandom(SESSION_ID_BYTES)

    # Подпись инициатора на свою часть транскрипта
    sig_msg = b"".join([
        E2E_PROTOCOL_DOMAIN, b"|initiator|",
        session_id, own_node_id, peer_node_id, ephemeral_public,
    ])
    sig = identity_priv.sign(sig_msg)

    state = E2EHandshakeInitiator(
        session_id=session_id,
        ephemeral_private=ephemeral_private,
        ephemeral_public=ephemeral_public,
        own_node_id=own_node_id,
        own_identity_pub=own_identity_pub,
        peer_node_id=peer_node_id,
        initiator_signature=sig,
    )

    wire = (
        session_id
        + ephemeral_public
        + own_identity_pub
        + sig
    )
    return state, wire


def respond_handshake(
    identity_priv: Ed25519PrivateKey,
    own_node_id: bytes,
    own_identity_pub: bytes,
    expected_initiator_node_id: bytes,
    initiator_wire: bytes,
) -> tuple[E2ESession, bytes]:
    """Получатель: парсит E2E_INIT, проверяет подпись инициатора,
    генерирует свою эфемерную пару, возвращает (session, wire_response).

    Wire-response: eph_pub || identity_pub || signature_recv.
    """
    if len(initiator_wire) != SESSION_ID_BYTES + 32 + 32 + 64:
        raise E2EError(f"bad initiator payload length: {len(initiator_wire)}")
    pos = 0
    session_id = initiator_wire[pos:pos + SESSION_ID_BYTES]; pos += SESSION_ID_BYTES
    initiator_eph = initiator_wire[pos:pos + 32]; pos += 32
    initiator_identity_pub = initiator_wire[pos:pos + 32]; pos += 32
    initiator_sig = initiator_wire[pos:pos + 64]; pos += 64

    if not verify_node_id(initiator_identity_pub, expected_initiator_node_id):
        raise E2EError(
            "initiator identity public key does not match expected NodeID"
        )

    sig_msg = b"".join([
        E2E_PROTOCOL_DOMAIN, b"|initiator|",
        session_id, expected_initiator_node_id, own_node_id, initiator_eph,
    ])
    try:
        Ed25519PublicKey.from_public_bytes(initiator_identity_pub).verify(
            initiator_sig, sig_msg,
        )
    except InvalidSignature as exc:
        raise E2EError(f"initiator signature invalid: {exc}") from exc

    # Генерируем свою эфемерную пару
    ephemeral_private = X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw,
    )

    # Shared secret
    shared = ephemeral_private.exchange(
        X25519PublicKey.from_public_bytes(initiator_eph)
    )

    # Подпись получателя на полный транскрипт
    full_transcript = _transcript(
        session_id,
        expected_initiator_node_id,
        own_node_id,
        initiator_eph,
        ephemeral_public,
    )
    recv_sig = identity_priv.sign(full_transcript)

    # Ключи: initiator видит (init→recv, recv→init),
    # receiver должен видеть (recv→init, init→recv) — наоборот.
    init_to_recv, recv_to_init = _hkdf(shared, session_id)
    session = E2ESession(
        session_id=session_id,
        send_key=recv_to_init,
        recv_key=init_to_recv,
        peer_node_id=expected_initiator_node_id,
    )

    wire = ephemeral_public + own_identity_pub + recv_sig
    return session, wire


def finish_handshake(
    state: E2EHandshakeInitiator,
    receiver_wire: bytes,
) -> E2ESession:
    """Инициатор: парсит E2E_RESPONSE, проверяет подпись получателя,
    строит E2ESession."""
    if len(receiver_wire) != 32 + 32 + 64:
        raise E2EError(f"bad receiver payload length: {len(receiver_wire)}")
    pos = 0
    receiver_eph = receiver_wire[pos:pos + 32]; pos += 32
    receiver_identity_pub = receiver_wire[pos:pos + 32]; pos += 32
    receiver_sig = receiver_wire[pos:pos + 64]; pos += 64

    if not verify_node_id(receiver_identity_pub, state.peer_node_id):
        raise E2EError(
            "receiver identity public key does not match expected NodeID"
        )

    full_transcript = _transcript(
        state.session_id,
        state.own_node_id,
        state.peer_node_id,
        state.ephemeral_public,
        receiver_eph,
    )
    try:
        Ed25519PublicKey.from_public_bytes(receiver_identity_pub).verify(
            receiver_sig, full_transcript,
        )
    except InvalidSignature as exc:
        raise E2EError(f"receiver signature invalid: {exc}") from exc

    shared = state.ephemeral_private.exchange(
        X25519PublicKey.from_public_bytes(receiver_eph)
    )
    init_to_recv, recv_to_init = _hkdf(shared, state.session_id)

    return E2ESession(
        session_id=state.session_id,
        send_key=init_to_recv,
        recv_key=recv_to_init,
        peer_node_id=state.peer_node_id,
    )