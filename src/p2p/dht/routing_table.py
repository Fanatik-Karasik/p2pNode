from __future__ import annotations

from .contact import Contact
from .k_bucket import AddResult, KBucket
from .xor import NODE_ID_BITS, bucket_index, xor_distance


class RoutingTable:
    def __init__(self, own_id: bytes, k: int):
        if len(own_id) != 32:
            raise ValueError("own_id must be 32 bytes (SHA-256)")
        self._own_id = own_id
        self._k = k
        self._buckets = [KBucket(k) for _ in range(NODE_ID_BITS)]

    @property
    def own_id(self) -> bytes:
        return self._own_id

    @property
    def k(self) -> int:
        return self._k

    def bucket_for(self, node_id: bytes) -> KBucket:
        return self._buckets[bucket_index(self._own_id, node_id)]

    def add_contact(self, contact: Contact) -> AddResult:
        if contact.node_id == self._own_id:
            return AddResult.UPDATED
        return self.bucket_for(contact.node_id).add_or_update(contact)

    def handle_full_bucket(self, contact: Contact, oldest_alive: bool) -> None:
        bucket = self.bucket_for(contact.node_id)
        if oldest_alive:
            oldest = bucket.oldest()
            if oldest is not None:
                bucket.touch(oldest.node_id)
        else:
            bucket.replace_oldest(contact)

    def remove(self, node_id: bytes) -> bool:
        if node_id == self._own_id:
            return False
        return self.bucket_for(node_id).remove(node_id)

    def closest(self, target: bytes, count: int) -> list[Contact]:
        contacts: list[Contact] = []
        for bucket in self._buckets:
            contacts.extend(bucket.get_contacts())
        contacts.sort(key=lambda c: xor_distance(target, c.node_id))
        return contacts[:count]

    def total_contacts(self) -> int:
        return sum(len(b) for b in self._buckets)

    def stats(self) -> dict:
        non_empty = [(i, len(b)) for i, b in enumerate(self._buckets) if len(b) > 0]
        return {
            "total": self.total_contacts(),
            "non_empty_buckets": len(non_empty),
            "bucket_sizes": non_empty,
        }
    
    def get_by_id(self, node_id: bytes) -> Contact | None:
        if node_id == self._own_id:
            return None
        bucket = self.bucket_for(node_id)
        for c in bucket.get_contacts():
            if c.node_id == node_id:
                return c
        return None