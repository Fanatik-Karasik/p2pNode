from __future__ import annotations

import time
from enum import Enum

from .record import NodeRecord, record_key


class StoreResult(Enum):
    OK = "ok"
    DUPLICATE = "duplicate"
    ROLLBACK = "rollback_rejected"
    EXPIRED = "expired"


class DHTStorage:
    """Локальное хранилище одного узла. Реестр «NodeID → address» не ведётся:
    ключ — это record_key (SHA-256 от node_id)."""

    def __init__(self) -> None:
        self._records: dict[bytes, NodeRecord] = {}

    def store(self, record: NodeRecord, now: float | None = None) -> StoreResult:
        if now is None:
            now = time.time()
        if record.expires_at <= now:
            return StoreResult.EXPIRED

        key = record_key(record)
        existing = self._records.get(key)

        if existing is not None and existing.expires_at > now:
            if record.sequence_number < existing.sequence_number:
                return StoreResult.ROLLBACK
            if record.sequence_number == existing.sequence_number:
                if record.signature == existing.signature:
                    return StoreResult.DUPLICATE
                # одинаковая версия, разные подписи — попытка подмены
                return StoreResult.ROLLBACK

        self._records[key] = record
        return StoreResult.OK

    def get(self, key: bytes, now: float | None = None) -> NodeRecord | None:
        if now is None:
            now = time.time()
        record = self._records.get(key)
        if record is None:
            return None
        if record.expires_at <= now:
            del self._records[key]
            return None
        return record

    def cleanup(self, now: float | None = None) -> int:
        if now is None:
            now = time.time()
        expired = [k for k, r in self._records.items() if r.expires_at <= now]
        for k in expired:
            del self._records[k]
        return len(expired)

    def __len__(self) -> int:
        return len(self._records)

    def keys(self) -> list[bytes]:
        return list(self._records.keys())