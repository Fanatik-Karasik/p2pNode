from __future__ import annotations

import time
from collections import OrderedDict


class ReplayCache:
    """LRU с TTL для дедупликации (peer_node_id, request_id).

    Отдельный кэш для каждого узла-сервера. Защищает от повторного
    прикладного действия при replay в текущей TLS-сессии (TLS 1.3
    защищает на уровне записей, но приложение дополнительно
    гарантирует, что один и тот же request_id не вызовет хендлер
    дважды).
    """

    def __init__(self, ttl: float = 300.0, max_entries: int = 10000):
        self._ttl = ttl
        self._max_entries = max_entries
        self._cache: OrderedDict[tuple[bytes, bytes], float] = OrderedDict()

    def _evict(self, now: float) -> None:
        while self._cache:
            oldest_key, ts = next(iter(self._cache.items()))
            if now - ts > self._ttl or len(self._cache) >= self._max_entries:
                self._cache.popitem(last=False)
            else:
                break

    def check_and_add(
        self,
        peer_node_id: bytes,
        message_id: bytes,
        now: float | None = None,
    ) -> bool:
        """True — сообщение новое, можно обрабатывать.
        False — повтор, надо отклонить."""
        if now is None:
            now = time.time()
        self._evict(now)
        key = (peer_node_id, message_id)
        if key in self._cache:
            return False
        self._cache[key] = now
        return True