from __future__ import annotations

NODE_ID_BITS = 256  # SHA-256


def xor_distance(a: bytes, b: bytes) -> int:
    if len(a) != len(b):
        raise ValueError(f"length mismatch: {len(a)} vs {len(b)}")
    return int.from_bytes(a, "big") ^ int.from_bytes(b, "big")


def bucket_index(own_id: bytes, other_id: bytes) -> int:
    """Индекс k-bucket по стандартной Kademlia-нотации.

    bucket 0   = дальний (первый различающийся бит — MSB)
    bucket 255 = ближний (первый различающийся бит — LSB)
    """
    d = xor_distance(own_id, other_id)
    if d == 0:
        raise ValueError("identical node IDs")
    return NODE_ID_BITS - d.bit_length()


def sort_by_distance(
    target: bytes, contacts: list, key=lambda c: c.node_id
) -> list:
    return sorted(contacts, key=lambda c: xor_distance(target, key(c)))