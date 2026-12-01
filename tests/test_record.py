import time

import pytest

from p2p.dht.record import (
    MAX_TTL,
    NodeRecord,
    record_key,
    sign_record,
    validate_record,
    verify_record_signature,
)
from p2p.identity import Identity


def _make(identity, seq=1, ttl=180.0, addresses=None):
    now = time.time()
    record = NodeRecord(
        node_id=identity.node_id,
        identity_public_key=identity.public_key_bytes,
        addresses=addresses or ["127.0.0.1:9000"],
        sequence_number=seq,
        issued_at=now,
        expires_at=now + ttl,
    )
    return sign_record(record, identity.private_key)


def test_sign_and_validate():
    identity = Identity.generate()
    record = _make(identity)
    assert verify_record_signature(record)
    assert validate_record(record, time.time()) is None


def test_tampered_address_invalidates_signature():
    identity = Identity.generate()
    record = _make(identity)
    record.addresses = ["127.0.0.1:9999"]
    assert not verify_record_signature(record)
    assert validate_record(record, time.time()) == "bad_signature"


def test_sequence_change_invalidates_signature():
    identity = Identity.generate()
    record = _make(identity, seq=5)
    record.sequence_number = 3
    assert not verify_record_signature(record)


def test_node_id_must_match_pubkey():
    a = Identity.generate()
    b = Identity.generate()
    record = _make(a)
    record.identity_public_key = b.public_key_bytes
    sign_record(record, b.private_key)  # подписали валидным ключом B
    assert validate_record(record, time.time()) == "node_id_mismatch"


def test_expired_record_rejected():
    identity = Identity.generate()
    now = time.time()
    record = NodeRecord(
        node_id=identity.node_id,
        identity_public_key=identity.public_key_bytes,
        addresses=["127.0.0.1:9000"],
        sequence_number=1,
        issued_at=now - 300,
        expires_at=now - 1,
    )
    sign_record(record, identity.private_key)
    assert validate_record(record, now) == "expired"


def test_ttl_too_large_rejected():
    identity = Identity.generate()
    record = _make(identity, ttl=MAX_TTL + 50)
    assert "ttl_too_large" in (validate_record(record, time.time()) or "")


def test_bad_address_rejected():
    identity = Identity.generate()
    record = _make(identity, addresses=["no-port-here"])
    assert "bad_address" in (validate_record(record, time.time()) or "")


def test_record_key_only_depends_on_node_id():
    identity = Identity.generate()
    r1 = _make(identity, seq=1)
    r2 = _make(identity, seq=2)
    assert record_key(r1) == record_key(r2)