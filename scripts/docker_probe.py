#!/usr/bin/env python3
"""docker_probe.py — проверка работающего узла изнутри контейнера.

Использование:
    docker exec p2p-node-02 python -m scripts.docker_probe --state-dir /data --port 9000 --lookup <target_hex>
    docker exec p2p-node-02 python -m scripts.docker_probe --state-dir /data --port 9000 --state
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from p2p.dht.node import Node
from p2p.identity import Identity
from p2p.security.certs import generate_self_signed_cert
from p2p.security.tls import (
    make_client_context as make_ca_client_context,
)


def _make_self_signed_client(cert_path, key_path):
    """Self-signed клиентский контекст (как в docker_node.py)."""
    import ssl
    from p2p.security.tls import _harden
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _harden(ctx)
    ctx.verify_mode = ssl.CERT_NONE
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


async def _run_lookup_via_probe(
    host: str, port: int,
    identity: Identity, cert_path: Path, key_path: Path,
    target_hex: str,
) -> dict:
    """Открывает соединение с локальным узлом, но выполняет lookup
    от имени probe-клиента с собственным ephemeral TLS."""
    target = bytes.fromhex(target_hex)
    if len(target) != 32:
        raise ValueError("target must be 32-byte hex")

    client_ctx = _make_self_signed_client(cert_path, key_path)
    probe_identity = Identity.generate()
    probe_cert_dir = cert_path.parent / f"probe-{probe_identity.node_id.hex()[:8]}"
    probe_cert, probe_key = generate_self_signed_cert(
        probe_identity, probe_cert_dir,
    )
    client_ctx = _make_self_signed_client(probe_cert, probe_key)

    probe_node = Node(probe_identity, "127.0.0.1", 0, k=3, alpha=3)
    # Не стартуем сервер — probe только клиент
    probe_node._client_ctx = client_ctx
    result = await probe_node.lookup_node(target)
    return {
        "target": target_hex,
        "found_count": len(result),
        "contacts": [
            {"node_id": c.node_id.hex(), "address": c.primary_address()}
            for c in result
        ],
    }


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--lookup", default=None,
                        help="hex NodeID цели для итеративного lookup")
    parser.add_argument("--state", action="store_true",
                        help="вывести состояние узла из /data")
    args = parser.parse_args()

    state_dir = Path(args.state_dir)
    identity = Identity.load_or_create(state_dir / "identity")
    print(f"identity: NodeID={identity.node_id.hex()}")
    print(f"state_dir contents: {list(state_dir.iterdir())}")

    if args.lookup:
        cert_path = state_dir / "cert" / "node.crt"
        key_path = state_dir / "cert" / "node.key"
        result = await _run_lookup_via_probe(
            args.host, args.port, identity, cert_path, key_path,
            args.lookup,
        )
        print(json.dumps(result, indent=2))
        return

    if args.state:
        print(json.dumps({
            "node_id": identity.node_id.hex(),
            "port": args.port,
            "note": "for routing_table, use --lookup <target_hex> "
                    "with a target you don't know",
        }, indent=2))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass