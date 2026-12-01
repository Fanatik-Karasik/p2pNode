import os

import pytest

from p2p.identity import Identity
from p2p.security.e2e import (
    E2EError,
    E2ESession,
    finish_handshake,
    respond_handshake,
    start_handshake,
)


def _pair_handshake():
    init_id = Identity.generate()
    recv_id = Identity.generate()

    state, wire_init = start_handshake(
        init_id.private_key,
        init_id.node_id,
        init_id.public_key_bytes,
        recv_id.node_id,
    )
    recv_session, wire_resp = respond_handshake(
        recv_id.private_key,
        recv_id.node_id,
        recv_id.public_key_bytes,
        init_id.node_id,
        wire_init,
    )
    init_session = finish_handshake(state, wire_resp)
    return init_session, recv_session


def test_handshake_produces_symmetric_keys():
    init_sess, recv_sess = _pair_handshake()
    assert init_sess.session_id == recv_sess.session_id
    # ключи направлений должны совпадать крест-накрест
    assert init_sess.send_key == recv_sess.recv_key
    assert init_sess.recv_key == recv_sess.send_key


def test_roundtrip_encryption():
    init_sess, recv_sess = _pair_handshake()
    plaintext = b"hello over tunnel, intermediates don't see this"
    packet = init_sess.encrypt(plaintext)
    decrypted = recv_sess.decrypt(packet)
    assert decrypted == plaintext


def test_bidirectional():
    init_sess, recv_sess = _pair_handshake()
    p1 = init_sess.encrypt(b"ping")
    p2 = recv_sess.encrypt(b"pong")
    assert recv_sess.decrypt(p1) == b"ping"
    assert init_sess.decrypt(p2) == b"pong"


def test_wire_packet_does_not_contain_plaintext():
    init_sess, _ = _pair_handshake()
    plaintext = b"very secret application message"
    packet = init_sess.encrypt(plaintext)
    assert plaintext not in packet
    assert b"secret" not in packet


def test_tampered_ciphertext_rejected():
    init_sess, recv_sess = _pair_handshake()
    packet = bytearray(init_sess.encrypt(b"data"))
    packet[-1] ^= 0xFF  # портим последний байт тега
    with pytest.raises(E2EError, match="AEAD"):
        recv_sess.decrypt(bytes(packet))


def test_session_id_mismatch_rejected():
    """Соединяем две независимые пары — пакет одной не примется другой."""
    a_init, a_recv = _pair_handshake()
    b_init, b_recv = _pair_handshake()
    packet = a_init.encrypt(b"from a")
    with pytest.raises(E2EError, match="session_id"):
        b_recv.decrypt(packet)


def test_replay_rejected():
    init_sess, recv_sess = _pair_handshake()
    packet = init_sess.encrypt(b"once")
    assert recv_sess.decrypt(packet) == b"once"
    with pytest.raises(E2EError, match="replay"):
        recv_sess.decrypt(packet)


def test_out_of_order_rejected():
    init_sess, recv_sess = _pair_handshake()
    p1 = init_sess.encrypt(b"first")
    p2 = init_sess.encrypt(b"second")
    assert recv_sess.decrypt(p2) == b"second"
    # p1 теперь «в прошлом» — counter меньше highest_recv_counter
    with pytest.raises(E2EError, match="replay/out-of-order"):
        recv_sess.decrypt(p1)


def test_tampered_initiator_signature_rejected():
    init_id = Identity.generate()
    recv_id = Identity.generate()
    state, wire_init = start_handshake(
        init_id.private_key,
        init_id.node_id,
        init_id.public_key_bytes,
        recv_id.node_id,
    )
    bad = bytearray(wire_init)
    bad[-1] ^= 0xFF  # портим подпись инициатора
    with pytest.raises(E2EError, match="initiator signature invalid"):
        respond_handshake(
            recv_id.private_key,
            recv_id.node_id,
            recv_id.public_key_bytes,
            init_id.node_id,
            bytes(bad),
        )


def test_identity_mismatch_rejected_by_receiver():
    """Инициатор заявляет чужой NodeID, но подписывает своим ключом."""
    init_id = Identity.generate()
    recv_id = Identity.generate()
    fake_peer = Identity.generate()

    state, wire_init = start_handshake(
        init_id.private_key,
        init_id.node_id,
        init_id.public_key_bytes,
        fake_peer.node_id,  # инициатор считает получателем fake
    )
    # Получатель ожидает init_id, но публичный ключ в wire — от init_id,
    # а expected_initiator_node_id = fake_peer.node_id → mismatch
    with pytest.raises(E2EError, match="identity public key does not match"):
        respond_handshake(
            recv_id.private_key,
            recv_id.node_id,
            recv_id.public_key_bytes,
            fake_peer.node_id,  # получатель считает инициатором fake
            wire_init,
        )


def test_tampered_receiver_signature_rejected():
    init_id = Identity.generate()
    recv_id = Identity.generate()

    state, wire_init = start_handshake(
        init_id.private_key,
        init_id.node_id,
        init_id.public_key_bytes,
        recv_id.node_id,
    )
    recv_session, wire_resp = respond_handshake(
        recv_id.private_key,
        recv_id.node_id,
        recv_id.public_key_bytes,
        init_id.node_id,
        wire_init,
    )
    bad = bytearray(wire_resp)
    bad[-1] ^= 0xFF  # портим подпись получателя
    with pytest.raises(E2EError, match="receiver signature invalid"):
        finish_handshake(state, bytes(bad))


def test_counter_overflow_guard():
    """При counter > 2^32 - 1 шифрование должно отказать явно."""
    init_sess, _ = _pair_handshake()
    init_sess.send_counter = 0x100000000
    with pytest.raises(E2EError, match="counter overflow"):
        init_sess.encrypt(b"x")