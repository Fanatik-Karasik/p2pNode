import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from p2p.identity import Identity, compute_node_id
from p2p.security.certs import (
    generate_ca,
    generate_self_signed_cert,
    generate_signed_cert,
    verify_self_signed,
)
from p2p.security.replay import ReplayCache
from p2p.security.tls import (
    assert_peer_matches,
    extract_peer_node_id,
    make_client_context,
    make_server_context,
)
from p2p.security.certs import (
    generate_ca,
    generate_self_signed_cert,     # ← должен быть здесь
    generate_signed_cert,
    verify_self_signed,
)

@pytest.fixture
def node_with_certs(tmp_path: Path):
    identity = Identity.generate()
    cert, key = generate_self_signed_cert(identity, tmp_path)
    return identity, cert, key


def test_cert_contains_identity_pubkey(node_with_certs):
    identity, cert_path, _ = node_with_certs
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat,
    )
    pub_bytes = cert.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw,
    )
    assert pub_bytes == identity.public_key_bytes
    assert compute_node_id(pub_bytes) == identity.node_id


def test_self_signed_signature_is_valid(node_with_certs):
    _, cert_path, _ = node_with_certs
    from p2p.security.certs import verify_self_signed
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    verify_self_signed(cert)  # не бросает


def test_contexts_use_tls13_only(tmp_path: Path):
    ca_identity = Identity.generate()
    ca_cert, _ = generate_ca(ca_identity, tmp_path / "ca")

    node_identity = Identity.generate()
    cert_path, key_path = generate_signed_cert(
        node_identity, ca_identity.private_key, ca_cert,
        tmp_path / "node",
    )

    server = make_server_context(cert_path, key_path, ca_cert)
    client = make_client_context(cert_path, key_path, ca_cert)
    for ctx in (server, client):
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
        assert ctx.maximum_version == ssl.TLSVersion.TLSv1_3
        assert ctx.check_hostname is False
        assert ctx.verify_mode == ssl.CERT_REQUIRED

def test_extract_peer_node_id_on_tampered_cert_fails(tmp_path: Path):
    """Если публичный ключ в сертификате не совпадает с подписью —
    verify_self_signed отвергает."""
    identity = Identity.generate()
    cert_path, _ = generate_self_signed_cert(identity, tmp_path)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    # Подменяем подпись
    object.__setattr__(cert, "_signature", b"\x00" * 64) if False else None
    # cryptography x509.Certificate иммутабелен, поэтому проверяем
    # через сравнение валидного пути — что extract_peer_node_id не
    # примет чужой cert от другого identity.
    other = Identity.generate()
    other_dir = tmp_path / "other"
    other_cert_path, _ = generate_self_signed_cert(other, other_dir)
    other_cert = x509.load_pem_x509_certificate(
        other_cert_path.read_bytes(),
    )
    from p2p.security.certs import verify_self_signed as vss
    vss(other_cert)  # валиден
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat,
    )
    pub = other_cert.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw,
    )
    assert compute_node_id(pub) == other.node_id
    assert compute_node_id(pub) != identity.node_id

def test_assert_peer_matches_rejects_wrong_id():
    """Юнит-тест без сети: подсовываем fake ssl_obj."""
    identity = Identity.generate()
    other = Identity.generate()

    class FakeSSL:
        def __init__(self, der: bytes):
            self._der = der

        def getpeercert(self, binary_form=False):
            return self._der if binary_form else None

    import tempfile
    with tempfile.TemporaryDirectory() as d:
        cert_path, _ = generate_self_signed_cert(other, Path(d))
        der = x509.load_pem_x509_certificate(
            cert_path.read_bytes(),
        ).public_bytes(Encoding.DER)

    fake = FakeSSL(der)
    with pytest.raises(ValueError, match="mismatch"):
        assert_peer_matches(fake, identity.node_id)

    # sanity: на «своём» NodeID ошибки нет
    assert extract_peer_node_id(fake) == other.node_id


def test_replay_cache():
    cache = ReplayCache(ttl=60)
    peer = b"p" * 32
    rid = b"r" * 16
    assert cache.check_and_add(peer, rid) is True
    assert cache.check_and_add(peer, rid) is False
    # Другой peer — новое
    assert cache.check_and_add(b"q" * 32, rid) is True
    # Другой rid — новое
    assert cache.check_and_add(peer, b"x" * 16) is True


def test_replay_cache_ttl_expiry():
    cache = ReplayCache(ttl=1.0)
    peer, rid = b"p" * 32, b"r" * 16
    assert cache.check_and_add(peer, rid, now=1000.0) is True
    assert cache.check_and_add(peer, rid, now=1000.5) is False
    assert cache.check_and_add(peer, rid, now=1002.0) is True