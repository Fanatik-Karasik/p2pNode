import os

import pytest

from p2p.dht.xor import NODE_ID_BITS, bucket_index, xor_distance


def test_zero_distance():
    a = os.urandom(32)
    assert xor_distance(a, a) == 0


def test_symmetric():
    a, b = os.urandom(32), os.urandom(32)
    assert xor_distance(a, b) == xor_distance(b, a)


def test_identical_id_raises():
    a = os.urandom(32)
    with pytest.raises(ValueError):
        bucket_index(a, a)


def test_bucket_index_bounds():
    # d = 2^255 → bucket 0 (MSB differs, farthest)
    own = b"\x00" * 32
    other = b"\x80" + b"\x00" * 31
    assert bucket_index(own, other) == 0

    # d = 1 → bucket 255 (LSB differs, closest)
    other = b"\x00" * 31 + b"\x01"
    assert bucket_index(own, other) == NODE_ID_BITS - 1