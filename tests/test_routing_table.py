import os

from p2p.dht.contact import Contact
from p2p.dht.k_bucket import AddResult
from p2p.dht.routing_table import RoutingTable


def _node_id(prefix_byte: int) -> bytes:
    return bytes([prefix_byte]) + b"\x00" * 31


def _contact(node_id: bytes) -> Contact:
    return Contact(
        node_id=node_id,
        public_key=os.urandom(32),
        addresses=["127.0.0.1:9000"],
    )


def test_add_routes_to_correct_bucket():
    own = _node_id(0x00)
    rt = RoutingTable(own, k=3)
    # other differs in MSB → bucket 0
    far = _node_id(0x80)
    result = rt.add_contact(_contact(far))
    assert result is AddResult.ADDED
    assert rt.bucket_for(far).__len__() == 1


def test_own_contact_is_ignored():
    own = _node_id(0x11)
    rt = RoutingTable(own, k=3)
    rt.add_contact(_contact(own))
    assert rt.total_contacts() == 0


def test_closest_returns_sorted_by_distance():
    own = _node_id(0x00)
    rt = RoutingTable(own, k=3)
    target = _node_id(0x00)  # target = own
    # Три контакта с разным расстоянием до target
    c1 = _contact(bytes([0x40]) + b"\x00" * 31)  # d=0x40..
    c2 = _contact(bytes([0x10]) + b"\x00" * 31)  # d=0x10..
    c3 = _contact(bytes([0x20]) + b"\x00" * 31)  # d=0x20..
    for c in (c1, c2, c3):
        rt.add_contact(c)
    closest = rt.closest(target, 3)
    assert [c.node_id for c in closest] == [
        c2.node_id, c3.node_id, c1.node_id,
    ]


def test_remove():
    own = _node_id(0x00)
    rt = RoutingTable(own, k=3)
    far = _node_id(0x80)
    rt.add_contact(_contact(far))
    assert rt.remove(far) is True
    assert rt.remove(far) is False