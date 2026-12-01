import time

from p2p.dht.record import NodeRecord, record_key, sign_record
from p2p.dht.storage import DHTStorage, StoreResult
from p2p.identity import Identity


def _record(identity, seq=1, ttl=180.0):
    now = time.time()
    record = NodeRecord(
        node_id=identity.node_id,
        identity_public_key=identity.public_key_bytes,
        addresses=["127.0.0.1:9000"],
        sequence_number=seq,
        issued_at=now,
        expires_at=now + ttl,
    )
    return sign_record(record, identity.private_key)


def test_store_and_get():
    storage = DHTStorage()
    record = _record(Identity.generate())
    assert storage.store(record) == StoreResult.OK
    assert storage.get(record_key(record)) is not None


def test_duplicate_accepted_as_noop():
    storage = DHTStorage()
    record = _record(Identity.generate())
    storage.store(record)
    assert storage.store(record) == StoreResult.DUPLICATE


def test_rollback_rejected():
    storage = DHTStorage()
    identity = Identity.generate()
    r_high = _record(identity, seq=5)
    r_low = _record(identity, seq=3)
    storage.store(r_high)
    assert storage.store(r_low) == StoreResult.ROLLBACK
    assert storage.get(record_key(r_high)).sequence_number == 5


def test_same_sequence_different_signature_rejected():
    storage = DHTStorage()
    identity = Identity.generate()
    r1 = _record(identity, seq=5)
    r2 = _record(identity, seq=5)
    # адреса одинаковые, но issued_at разные → подписи разные
    storage.store(r1)
    assert storage.store(r2) == StoreResult.ROLLBACK


def test_expired_on_store():
    storage = DHTStorage()
    identity = Identity.generate()
    now = time.time()
    record = NodeRecord(
        node_id=identity.node_id,
        identity_public_key=identity.public_key_bytes,
        addresses=["127.0.0.1:9000"],
        sequence_number=1,
        issued_at=now - 200,
        expires_at=now - 1,
    )
    sign_record(record, identity.private_key)
    assert storage.store(record) == StoreResult.EXPIRED


def test_expired_evicted_on_get():
    storage = DHTStorage()
    record = _record(Identity.generate(), ttl=1)
    storage.store(record)
    key = record_key(record)
    assert storage.get(key, now=time.time() + 100) is None


def test_cleanup():
    storage = DHTStorage()
    for _ in range(3):
        record = _record(Identity.generate(), ttl=0.3)
        storage.store(record)
    assert len(storage) == 3
    time.sleep(0.4)
    assert storage.cleanup() == 3
    assert len(storage) == 0