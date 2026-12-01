import os

from p2p.dht.contact import Contact
from p2p.dht.k_bucket import AddResult, KBucket


def _contact(seed: int) -> Contact:
    return Contact(
        node_id=seed.to_bytes(32, "big"),
        public_key=os.urandom(32),
        addresses=[f"127.0.0.1:{9000 + seed}"],
    )


def test_add_and_update_lru():
    bucket = KBucket(capacity=3)
    a, b, c = _contact(1), _contact(2), _contact(3)

    assert bucket.add_or_update(a) is AddResult.ADDED
    assert bucket.add_or_update(b) is AddResult.ADDED
    assert bucket.add_or_update(c) is AddResult.ADDED
    # порядок: a, b, c (a — самый старый)

    # touch b → b уходит в конец
    bucket.touch(b.node_id)
    order = [ct.node_id for ct in bucket.get_contacts()]
    assert order == [a.node_id, c.node_id, b.node_id]

    # обновление существующего — тоже перемещает в конец
    assert bucket.add_or_update(a) is AddResult.UPDATED
    order = [ct.node_id for ct in bucket.get_contacts()]
    assert order == [c.node_id, b.node_id, a.node_id]


def test_full_bucket_returns_full():
    bucket = KBucket(capacity=2)
    a, b, c = _contact(1), _contact(2), _contact(3)
    bucket.add_or_update(a)
    bucket.add_or_update(b)
    assert bucket.is_full()
    assert bucket.add_or_update(c) is AddResult.FULL


def test_replace_oldest():
    bucket = KBucket(capacity=2)
    a, b, c = _contact(1), _contact(2), _contact(3)
    bucket.add_or_update(a)
    bucket.add_or_update(b)
    bucket.replace_oldest(c)
    order = [ct.node_id for ct in bucket.get_contacts()]
    assert order == [b.node_id, c.node_id]


def test_remove():
    bucket = KBucket(capacity=2)
    a = _contact(1)
    bucket.add_or_update(a)
    assert bucket.remove(a.node_id) is True
    assert bucket.remove(a.node_id) is False