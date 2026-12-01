from __future__ import annotations

from collections import OrderedDict
from enum import Enum

from .contact import Contact


class AddResult(Enum):
    UPDATED = "updated"   # контакт уже был, обновили last_seen
    ADDED = "added"       # был свободный слот
    FULL = "full"         # слот заполнен; вызывающий должен PING-нуть oldest


class KBucket:
    """Один k-bucket: ёмкость k, порядок LRU, oldest — первым в OrderedDict."""

    def __init__(self, capacity: int):
        self._capacity = capacity
        self._contacts: OrderedDict[bytes, Contact] = OrderedDict()

    @property
    def capacity(self) -> int:
        return self._capacity

    def __len__(self) -> int:
        return len(self._contacts)

    def __contains__(self, node_id: bytes) -> bool:
        return node_id in self._contacts

    def is_full(self) -> bool:
        return len(self._contacts) >= self._capacity

    def oldest(self) -> Contact | None:
        if not self._contacts:
            return None
        return next(iter(self._contacts.values()))

    def add_or_update(self, contact: Contact) -> AddResult:
        if contact.node_id in self._contacts:
            self._contacts[contact.node_id] = contact
            self._contacts.move_to_end(contact.node_id)
            return AddResult.UPDATED
        if len(self._contacts) < self._capacity:
            self._contacts[contact.node_id] = contact
            return AddResult.ADDED
        return AddResult.FULL

    def touch(self, node_id: bytes) -> None:
        if node_id in self._contacts:
            self._contacts.move_to_end(node_id)

    def replace_oldest(self, contact: Contact) -> None:
        if self._contacts:
            oldest_id = next(iter(self._contacts))
            del self._contacts[oldest_id]
        self._contacts[contact.node_id] = contact

    def remove(self, node_id: bytes) -> bool:
        return self._contacts.pop(node_id, None) is not None

    def get_contacts(self) -> list[Contact]:
        """Порядок: от самого старого к самому свежему."""
        return list(self._contacts.values())