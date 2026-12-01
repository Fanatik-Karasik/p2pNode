from pathlib import Path

from p2p.identity import (
    Identity,
    compute_node_id,
    verify_node_id,
)


def test_node_id_is_deterministic():
    identity = Identity.generate()
    nid1 = compute_node_id(identity.public_key_bytes)
    nid2 = compute_node_id(identity.public_key_bytes)
    assert nid1 == nid2
    assert nid1 == identity.node_id


def test_different_keys_different_ids():
    a = Identity.generate()
    b = Identity.generate()
    assert a.node_id != b.node_id


def test_verify_node_id_rejects_tampered_key():
    a = Identity.generate()
    b = Identity.generate()
    # Заявленный NodeID от A, но ключ от B
    assert not verify_node_id(b.public_key_bytes, a.node_id)


def test_persistence_roundtrip(tmp_path: Path):
    i1 = Identity.load_or_create(tmp_path)
    i2 = Identity.load_or_create(tmp_path)
    assert i1.node_id == i2.node_id
    assert i1.public_key_bytes == i2.public_key_bytes


def test_sign_verify():
    identity = Identity.generate()
    msg = b"hello"
    sig = identity.sign(msg)
    assert identity.verify(sig, msg)
    assert not identity.verify(sig, b"hello!")