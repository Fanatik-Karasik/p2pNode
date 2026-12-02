from __future__ import annotations

from dataclasses import dataclass


@dataclass
class HolderFailureResult:
    """Результат сценария «отказ хранителя» (TZ 15.1.4)."""

    key_hex: str
    holders: list[bytes]
    victim: bytes
    find_value_success: bool
    duration_ms: float

    def to_dict(self) -> dict:
        return {
            "key_hex": self.key_hex,
            "holders": [h.hex() for h in self.holders],
            "victim": self.victim.hex() if self.victim else None,
            "find_value_success": self.find_value_success,
            "duration_ms": round(self.duration_ms, 3),
        }


@dataclass
class RelayFailureResult:
    """Результат сценария «отказ релея» (TZ 15.1.7)."""

    old_tunnel_id: bytes
    old_path: list[bytes]
    victim_relay: bytes
    recovery_success: bool
    new_tunnel_id: bytes | None
    new_path: list[bytes] | None
    recovery_duration_ms: float
    delivery_verified: bool

    def to_dict(self) -> dict:
        return {
            "old_tunnel_id": self.old_tunnel_id.hex(),
            "old_path": [n.hex() for n in self.old_path],
            "victim_relay": self.victim_relay.hex(),
            "recovery_success": self.recovery_success,
            "new_tunnel_id": (
                self.new_tunnel_id.hex() if self.new_tunnel_id else None
            ),
            "new_path": (
                [n.hex() for n in self.new_path]
                if self.new_path else None
            ),
            "recovery_duration_ms": round(self.recovery_duration_ms, 3),
            "delivery_verified": self.delivery_verified,
        }