from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

NODE_ID_BYTES = 32
PUBLIC_KEY_BYTES = 32


def canonical_encode_public_key(public_key: Ed25519PublicKey) -> bytes:
    """Каноническое представление Ed25519 pubkey: raw 32 байта.

    Детерминировано, не зависит от DER-обёртки.
    """
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def compute_node_id(public_key_bytes: bytes) -> bytes:
    if len(public_key_bytes) != PUBLIC_KEY_BYTES:
        raise ValueError(
            f"Ed25519 public key must be {PUBLIC_KEY_BYTES} bytes, "
            f"got {len(public_key_bytes)}"
        )
    return hashlib.sha256(public_key_bytes).digest()


def verify_node_id(public_key_bytes: bytes, claimed_node_id: bytes) -> bool:
    """TZ 9: при получении pubkey узел обязан пересчитать NodeID и сравнить."""
    if len(claimed_node_id) != NODE_ID_BYTES:
        return False
    return compute_node_id(public_key_bytes) == claimed_node_id


@dataclass
class Identity:
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    node_id: bytes

    @classmethod
    def generate(cls) -> "Identity":
        priv = Ed25519PrivateKey.generate()
        return cls._from_private(priv)

    @classmethod
    def _from_private(cls, priv: Ed25519PrivateKey) -> "Identity":
        pub = priv.public_key()
        nid = compute_node_id(canonical_encode_public_key(pub))
        return cls(private_key=priv, public_key=pub, node_id=nid)

    @property
    def public_key_bytes(self) -> bytes:
        return canonical_encode_public_key(self.public_key)

    def sign(self, message: bytes) -> bytes:
        return self.private_key.sign(message)

    def verify(self, signature: bytes, message: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        try:
            self.public_key.verify(signature, message)
            return True
        except InvalidSignature:
            return False

    @classmethod
    def load_or_create(cls, state_dir: Path) -> "Identity":
        state_dir.mkdir(parents=True, exist_ok=True)
        key_file = state_dir / "identity.key"
        if key_file.exists():
            return cls._load(key_file)
        identity = cls.generate()
        identity._save(key_file)
        return identity

    @classmethod
    def _load(cls, path: Path) -> "Identity":
        raw = path.read_bytes()
        priv = Ed25519PrivateKey.from_private_bytes(raw)
        return cls._from_private(priv)

    def _save(self, path: Path) -> None:
        raw = self.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        path.write_bytes(raw)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass  # Windows