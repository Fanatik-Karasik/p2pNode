from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..identity import verify_node_id

MAX_TTL = 300.0
MIN_TTL = 60.0
CLOCK_SKEW = 60.0
RECORD_VERSION = 1
CANONICAL_DOMAIN = b"node-record-v1"


@dataclass
class NodeRecord:
    node_id: bytes
    identity_public_key: bytes
    addresses: list[str]
    sequence_number: int
    issued_at: float
    expires_at: float
    signature: bytes = b""

    def canonical_body(self) -> bytes:
        """Порядок и размеры полей фиксированы: подпись должна быть
        воспроизводима другой реализацией."""
        addr_blob = b"\x00".join(a.encode("utf-8") for a in self.addresses)
        return b"".join([
            CANONICAL_DOMAIN,
            struct.pack("!B", RECORD_VERSION),
            self.node_id,
            self.identity_public_key,
            struct.pack("!H", len(self.addresses)),
            addr_blob,
            struct.pack("!Q", self.sequence_number),
            struct.pack("!d", self.issued_at),
            struct.pack("!d", self.expires_at),
        ])

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "identity_public_key": self.identity_public_key,
            "addresses": list(self.addresses),
            "sequence_number": int(self.sequence_number),
            "issued_at": float(self.issued_at),
            "expires_at": float(self.expires_at),
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "NodeRecord":
        return cls(
            node_id=d["node_id"],
            identity_public_key=d["identity_public_key"],
            addresses=list(d["addresses"]),
            sequence_number=int(d["sequence_number"]),
            issued_at=float(d["issued_at"]),
            expires_at=float(d["expires_at"]),
            signature=d["signature"],
        )


def record_key(record: NodeRecord) -> bytes:
    """TZ 10.3: для упрощённого уровня ключ = SHA-256("node:" || NodeID)."""
    return hashlib.sha256(b"node:" + record.node_id).digest()


def sign_record(record: NodeRecord, private_key) -> NodeRecord:
    record.signature = private_key.sign(record.canonical_body())
    return record


def verify_record_signature(record: NodeRecord) -> bool:
    if not record.signature:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(record.identity_public_key)
        pub.verify(record.signature, record.canonical_body())
        return True
    except (InvalidSignature, ValueError):
        return False


def valid_address(addr: str) -> bool:
    if not addr or ":" not in addr:
        return False
    host, port_str = addr.rsplit(":", 1)
    if not host:
        return False
    try:
        port = int(port_str)
    except ValueError:
        return False
    return 1 <= port <= 65535


def validate_record(record: NodeRecord, now: float) -> str | None:
    """None = валидна. Иначе — причина отказа (для логов и STORE_RESPONSE)."""
    if len(record.node_id) != 32:
        return "bad_node_id_len"
    if len(record.identity_public_key) != 32:
        return "bad_pubkey_len"
    if not verify_node_id(record.identity_public_key, record.node_id):
        return "node_id_mismatch"
    if not record.addresses:
        return "no_addresses"
    for addr in record.addresses:
        if not valid_address(addr):
            return f"bad_address({addr})"
    if record.sequence_number < 0:
        return "negative_sequence"
    if record.issued_at > now + CLOCK_SKEW:
        return "issued_in_future"
    if record.expires_at <= now:
        return "expired"
    ttl = record.expires_at - record.issued_at
    if ttl <= 0:
        return "non_positive_ttl"
    if ttl > MAX_TTL:
        return f"ttl_too_large({ttl})"
    if not verify_record_signature(record):
        return "bad_signature"
    return None