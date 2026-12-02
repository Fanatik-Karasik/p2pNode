#!/usr/bin/env python3


from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from p2p.dht.node import Node
from p2p.identity import Identity
from p2p.security.certs import generate_self_signed_cert
from p2p.security.tls import make_client_context, make_server_context


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", required=True)
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--advertise-host", default=None,
                        help="хост для Contact.addresses (имя контейнера)")
    parser.add_argument("--join", action="append", default=[],
                        help="bootstrap HOST:PORT (можно несколько раз)")
    parser.add_argument("--state-dir", default="/data")
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--alpha", type=int, default=3)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format=f"%(asctime)s [{args.name}] %(levelname)-7s %(message)s",
    )

    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)

    identity = Identity.load_or_create(state_dir / "identity")
    cert_path, key_path = generate_self_signed_cert(identity, state_dir / "cert")
    server_ctx = make_server_context_self_signed(cert_path, key_path)
    client_ctx = make_client_context_self_signed(cert_path, key_path)

    advertise = args.advertise_host or args.name
    node = Node(
        identity, args.host, args.port,
        k=args.k, alpha=args.alpha,
    )
    # Переопределяем advertise-адрес для Contact (важно: внутри контейнера
    # bind 0.0.0.0, но соседям сообщаем hostname)
    node.advertise_address = f"{advertise}:{args.port}"

    await node.start(server_ctx=server_ctx, client_ctx=client_ctx)
    logging.info(
        "node up: NodeID=%s, listening on %s:%d, advertise=%s",
        identity.node_id.hex()[:16], args.host, args.port,
        node.advertise_address,
    )

    if args.join:
        try:
            await node.bootstrap(args.join)
            logging.info("bootstrap done: %s", args.join)
        except Exception as exc:
            logging.warning("bootstrap failed: %s", exc)

    await node.start_republish()

    try:
        while True:
            await asyncio.sleep(3600)
    except asyncio.CancelledError:
        pass
    finally:
        await node.stop_republish()
        await node.stop()


def make_server_context_self_signed(cert_path, key_path):
    """Контекст для self-signed схемы (см. ТЗ 11.2): сертификат не
    проверяется CA, но приложение проверяет pubkey → NodeID."""
    from p2p.security.tls import _harden
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _harden(ctx)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    # trust — тот же сертификат (self-signed), приложение дополнительно
    # сверит NodeID
    ctx.load_verify_locations(cafile=str(cert_path))
    return ctx


def make_client_context_self_signed(cert_path, key_path):
    from p2p.security.tls import _harden
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _harden(ctx)
    ctx.verify_mode = ssl.CERT_NONE  # приложение проверяет NodeID после handshake
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass