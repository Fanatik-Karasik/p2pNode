from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import NameOID

from ..identity import Identity


def _subject_for(node_id: bytes) -> x509.Name:
    # CN ограничен 64 байтами, полный hex (64 символа) + префикс не влезает.
    # Идентификация выполняется по публичному ключу, CN — только метка.
    return x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME, "p2p-node-" + node_id.hex()[:32],
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME, "p2p-coursework",
        ),
    ])


def generate_self_signed_cert(
    identity: Identity, out_dir: Path,
) -> tuple[Path, Path]:
    """Создаёт self-signed Ed25519 сертификат, подписанный identity.private_key.

    Сертификат сам по себе — контейнер для публичного ключа; доверие
    устанавливается не через CA, а через привязку pubkey → NodeID
    (см. security.tls.extract_peer_node_id).
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_path = out_dir / "node.crt"
    key_path = out_dir / "node.key"

    subject = _subject_for(identity.node_id)
    now = dt.datetime.now(dt.timezone.utc)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(identity.public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            ]),
            critical=False,
        )
    )
    cert = builder.sign(identity.private_key, algorithm=None)

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        identity.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def verify_self_signed(cert: x509.Certificate) -> None:
    """Проверяет, что сертификат действительно self-signed: подпись
    валидна относительно собственного публичного ключа."""
    if not isinstance(cert.public_key(), Ed25519PublicKey):
        raise ValueError("peer certificate key is not Ed25519")
    try:
        cert.public_key().verify(
            cert.signature, cert.tbs_certificate_bytes,
        )
    except Exception as exc:
        raise ValueError(f"self-signed cert signature invalid: {exc}") from exc

def generate_ca(identity: Identity, out_dir: Path) -> tuple[Path, Path]:
    """Самоподписанный CA для стенда. CA-ключ используется только
    при подписании узловых сертификатов, по сети не передаётся."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_path = out_dir / "ca.crt"
    key_path = out_dir / "ca.key"
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "p2p-stand-ca"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "p2p-coursework"),
    ])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(identity.public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0), critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(identity.private_key, algorithm=None)
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(identity.private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    return cert_path, key_path


def generate_signed_cert(
    identity: Identity,
    ca_private_key,
    ca_cert_path: Path,
    out_dir: Path,
) -> tuple[Path, Path]:
    """Узловой сертификат, подписанный CA. Используется и как серверный,
    и как клиентский (EKU = serverAuth + clientAuth)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_path = out_dir / "node.crt"
    key_path = out_dir / "node.key"
    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    subject = _subject_for(identity.node_id)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(identity.public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            ]),
            critical=False,
        )
        .sign(ca_private_key, algorithm=None)
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(identity.private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    return cert_path, key_path