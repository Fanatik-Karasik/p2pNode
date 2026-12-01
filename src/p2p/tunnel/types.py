from __future__ import annotations

import enum
from dataclasses import dataclass, field


class TunnelState(str, enum.Enum):
    BUILDING = "BUILDING"
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    CLOSING = "CLOSING"
    DEAD = "DEAD"


@dataclass
class TunnelHop:
    """Состояние одного хопа внутри ретранслятора или инициатора.

    prev_writer/next_writer — асинхронные writer'ы. Для инициатора
    prev_writer = None (он сам источник). Для получателя next_writer = None.
    """

    tunnel_id: bytes
    path: list[bytes]                # [initiator_id, relay1_id, ..., receiver_id]
    current_index: int               # позиция этого узла в path
    state: TunnelState = TunnelState.BUILDING
    prev_writer: object | None = None
    next_writer: object | None = None
    e2e_session: object | None = None
    e2e_handshake: object | None = None  # E2EHandshakeInitiator только у инициатора
    tx_counter: int = 0
    rx_counter: int = 0

    @property
    def is_initiator(self) -> bool:
        return self.current_index == 0

    @property
    def is_receiver(self) -> bool:
        return self.current_index == len(self.path) - 1

    @property
    def next_node_id(self) -> bytes | None:
        if self.is_receiver:
            return None
        return self.path[self.current_index + 1]

    @property
    def prev_node_id(self) -> bytes | None:
        if self.is_initiator:
            return None
        return self.path[self.current_index - 1]

    def is_prev_writer(self, writer) -> bool:
        return self.prev_writer is not None and self.prev_writer is writer

    def is_next_writer(self, writer) -> bool:
        return self.next_writer is not None and self.next_writer is writer


@dataclass
class TunnelStats:
    """Метрики для записки (TZ 15.2)."""

    tunnel_id: bytes
    path: list[bytes]
    state: TunnelState
    build_started: float = 0.0
    build_completed: float = 0.0
    messages_sent: int = 0
    messages_acked: int = 0
    bytes_sent: int = 0
    failures: list[str] = field(default_factory=list)

    def build_duration(self) -> float:
        if self.build_completed <= 0:
            return -1.0
        return self.build_completed - self.build_started