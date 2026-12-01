from pathlib import Path
import socket

from p2p.dht.node import Node
from p2p.identity import Identity
from p2p.security.certs import generate_ca, generate_signed_cert
from p2p.security.tls import make_client_context, make_server_context


_CA_CACHE: dict[str, tuple] = {}


def ensure_ca(tmp_path: Path):
    if "ca" not in _CA_CACHE:
        ca_identity = Identity.generate()
        ca_cert, _ = generate_ca(ca_identity, tmp_path / "ca")
        _CA_CACHE["ca"] = (ca_identity, ca_cert)
    return _CA_CACHE["ca"]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def start_tls_node(
    port: int, tmp_path: Path, k: int = 3, alpha: int = 3,
) -> Node:
    ca_identity, ca_cert = ensure_ca(tmp_path)
    identity = Identity.generate()
    cert_path, key_path = generate_signed_cert(
        identity, ca_identity.private_key, ca_cert,
        tmp_path / identity.node_id.hex(),
    )
    server_ctx = make_server_context(cert_path, key_path, ca_cert)
    client_ctx = make_client_context(cert_path, key_path, ca_cert)
    node = Node(identity, "127.0.0.1", port, k=k, alpha=alpha)
    await node.start(server_ctx=server_ctx, client_ctx=client_ctx)
    return node