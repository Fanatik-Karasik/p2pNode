from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Contact:
    node_id: bytes           # 32 байта
    public_key: bytes        # 32 байта Ed25519
    addresses: list[str] = field(default_factory=list)  # ["host:port", ...]
    last_seen: float = 0.0

    def primary_address(self) -> str:
        if not self.addresses:
            raise ValueError(
                f"contact {self.node_id.hex()[:8]} has no addresses"
            )
        return self.addresses[0]

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "public_key": self.public_key,
            "addresses": self.addresses,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Contact":
        return cls(
            node_id=d["node_id"],
            public_key=d["public_key"],
            addresses=list(d.get("addresses", [])),
        )

    @classmethod
    def from_identity(cls, identity, address: str) -> "Contact":
        return cls(
            node_id=identity.node_id,
            public_key=identity.public_key_bytes,
            addresses=[address],
        )