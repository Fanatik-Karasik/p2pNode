from __future__ import annotations

import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from ..identity import compute_node_id
from .certs import verify_self_signed


def _harden(ctx: ssl.SSLContext) -> None:
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_TICKET           # без session tickets → без 0-RTT
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        ctx.options |= ssl.OP_NO_RENEGOTIATION
    ctx.check_hostname = False


def make_server_context(
    cert_path: Path, key_path: Path, ca_cert_path: Path,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _harden(ctx)
    # CERT_REQUIRED гарантирует, что клиент предъявит сертификат,
    # подписанный нашим CA. Это обходит проблему Python 3.13 + TLS 1.3,
    # где CERT_OPTIONAL не всегда инициирует CertificateRequest.
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_cert_path))
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def make_client_context(
    cert_path: Path, key_path: Path, ca_cert_path: Path,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _harden(ctx)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_cert_path))
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def extract_peer_node_id(ssl_obj) -> bytes:
    """NodeID из публичного ключа в сертификате peer.

    Цепочка уже проверена OpenSSL'ом (CERT_REQUIRED + CA), поэтому
    повторная self-signed-проверка не нужна. Здесь только привязка
    pubkey → NodeID.
    """
    der = ssl_obj.getpeercert(binary_form=True)
    if not der:
        raise ValueError("peer did not present a certificate")
    cert = x509.load_der_x509_certificate(der)
    pubkey = cert.public_key()
    if not isinstance(pubkey, Ed25519PublicKey):
        raise ValueError("peer certificate key is not Ed25519")
    pub_bytes = pubkey.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return compute_node_id(pub_bytes)


def assert_peer_matches(ssl_obj, expected_node_id: bytes) -> bytes:
    actual = extract_peer_node_id(ssl_obj)
    if actual != expected_node_id:
        raise ValueError(
            f"peer certificate NodeID mismatch: expected "
            f"{expected_node_id.hex()[:16]}, got {actual.hex()[:16]}"
        )
    return actual