from __future__ import annotations

import asyncio
import logging
import random
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..dht.node import Node
from ..identity import Identity
from ..security.certs import generate_ca, generate_signed_cert
from ..security.tls import make_client_context, make_server_context
from .bootstrap import BootstrapScheme, build_bootstrap_plan
from .metrics import ConvergenceRound, LookupMetrics, NetworkSnapshot

import time as _time

from ..dht.record import record_key
from .failures import HolderFailureResult, RelayFailureResult

log = logging.getLogger(__name__)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class ExperimentConfig:
    n: int = 12
    k: int = 3
    alpha: int = 3
    replication_factor: int = 3
    bootstrap_scheme: BootstrapScheme = BootstrapScheme.STAR
    seed: int = 42
    host: str = "127.0.0.1"
    convergence_max_rounds: int = 10
    convergence_min_success: float = 0.95
    convergence_contact_stability: float = 0.10
    num_control_lookups: int = 30
    lookup_timeout: float = 5.0


@dataclass
class ExperimentResult:
    config: ExperimentConfig
    node_ids: list[bytes]
    addresses: list[str]
    convergence_rounds: list[ConvergenceRound]
    convergence_reached: bool
    time_to_convergence_sec: float
    bootstrap_offline_lookups_success: bool
    snapshot: NetworkSnapshot | None
    errors: list[str] = field(default_factory=list)
    holder_failure: HolderFailureResult | None = None
    relay_failure: RelayFailureResult | None = None

    def to_dict(self) -> dict:
        return {
            "config": {
                "n": self.config.n,
                "k": self.config.k,
                "alpha": self.config.alpha,
                "replication_factor": self.config.replication_factor,
                "bootstrap_scheme": self.config.bootstrap_scheme.value,
                "seed": self.config.seed,
            },
            "node_ids": [nid.hex() for nid in self.node_ids],
            "addresses": self.addresses,
            "convergence_rounds": [
                r.to_dict() for r in self.convergence_rounds
            ],
            "convergence_reached": self.convergence_reached,
            "time_to_convergence_sec": round(
                self.time_to_convergence_sec, 3,
            ),
            "bootstrap_offline_lookups_success": (
                self.bootstrap_offline_lookups_success
            ),
            "snapshot": self.snapshot.to_dict() if self.snapshot else None,
            "holder_failure": (
                self.holder_failure.to_dict()
                if self.holder_failure else None
            ),
            "relay_failure": (
                self.relay_failure.to_dict()
                if self.relay_failure else None
            ),
            "errors": self.errors,
        }

    def summary(self) -> dict:
        nd = self.snapshot.nondegenerate_check() if self.snapshot else {}
        return {
            "n": self.config.n,
            "k": self.config.k,
            "scheme": self.config.bootstrap_scheme.value,
            "converged": self.convergence_reached,
            "convergence_time_sec": round(
                self.time_to_convergence_sec, 3,
            ),
            "nondegenerate": nd,
            "bootstrap_offline_ok": self.bootstrap_offline_lookups_success,
            "holder_failure": (
                self.holder_failure.to_dict()
                if self.holder_failure else None
            ),
            "relay_failure": (
                self.relay_failure.to_dict()
                if self.relay_failure else None
            ),
            "errors": self.errors,
        }


class Orchestrator:
    SKIP_FAILURES = False
    def __init__(self, config: ExperimentConfig, tmp_dir: Path):
        self.config = config
        self.tmp_dir = tmp_dir
        self.nodes: list[Node] = []
        self.addresses: list[str] = []
        self._rng = random.Random(config.seed)

    async def _start_all(self) -> None:
        ca_identity = Identity.generate()
        ca_cert_path, _ = generate_ca(ca_identity, self.tmp_dir / "ca")
        for i in range(self.config.n):
            port = _free_port()
            identity = Identity.generate()
            cert_path, key_path = generate_signed_cert(
                identity, ca_identity.private_key, ca_cert_path,
                self.tmp_dir / f"node_{i:02d}",
            )
            server_ctx = make_server_context(
                cert_path, key_path, ca_cert_path,
            )
            client_ctx = make_client_context(
                cert_path, key_path, ca_cert_path,
            )
            node = Node(
                identity, self.config.host, port,
                k=self.config.k, alpha=self.config.alpha,
                replication_factor=self.config.replication_factor,
            )
            await node.start(server_ctx=server_ctx, client_ctx=client_ctx)
            self.nodes.append(node)
            self.addresses.append(f"{self.config.host}:{port}")
            log.info(
                "started %d/%d: %s @ %s",
                i + 1, self.config.n,
                identity.node_id.hex()[:8], self.addresses[-1],
            )

    async def _apply_bootstrap(self) -> None:
        plan = build_bootstrap_plan(
            self.config.bootstrap_scheme,
            self.config.n, self.addresses,
        )
        for i, boot_addrs in enumerate(plan):
            if not boot_addrs:
                continue
            try:
                await self.nodes[i].bootstrap(boot_addrs)
            except Exception as exc:
                log.warning("node %d bootstrap failed: %s", i, exc)
        await asyncio.sleep(0.3)

    async def _refresh_all(self) -> None:
        for node in self.nodes:
            try:
                await node.refresh()
            except Exception as exc:
                log.debug("refresh failed: %s", exc)
        await asyncio.sleep(0.2)

    def _known_ids(self, node: Node) -> set[bytes]:
        return {
            c.node_id
            for b in node.routing_table._buckets
            for c in b.get_contacts()
        }

    async def _run_convergence_round(
        self, round_idx: int,
    ) -> ConvergenceRound:
        n = self.config.n
        total_lookups = min(n, 5)
        successful = 0
        attempts = 0
        max_attempts = total_lookups * 3
        while successful + (total_lookups - successful) > 0 and attempts < max_attempts:
            if attempts >= total_lookups and successful > 0:
                break
            attempts += 1
            i = self._rng.randrange(n)
            j = self._rng.randrange(n)
            if i == j:
                continue
            initiator = self.nodes[i]
            target = self.nodes[j].identity.node_id
            try:
                result = await initiator.lookup_node(target)
                if any(c.node_id == target for c in result):
                    successful += 1
            except Exception as exc:
                log.debug("round %d lookup failed: %s", round_idx, exc)
            if attempts >= total_lookups:
                break

        total_contacts = sum(
            node.routing_table.total_contacts() for node in self.nodes
        )
        return ConvergenceRound(
            round_index=round_idx,
            total_lookups=attempts,
            successful_lookups=successful,
            total_contacts_in_tables=total_contacts,
            timestamp=time.monotonic(),
        )

    async def _wait_for_convergence(
        self,
    ) -> tuple[bool, list[ConvergenceRound], float]:
        start = time.monotonic()
        rounds: list[ConvergenceRound] = []
        consecutive_ok = 0
        prev_contacts: int | None = None
        for r in range(self.config.convergence_max_rounds):
            rr = await self._run_convergence_round(r)
            rounds.append(rr)
            log.info(
                "convergence round %d: success=%.2f contacts=%d",
                r, rr.success_rate, rr.total_contacts_in_tables,
            )

            success_ok = rr.success_rate >= self.config.convergence_min_success
            contacts_ok = True
            if prev_contacts is not None:
                if prev_contacts == 0:
                    contacts_ok = rr.total_contacts_in_tables == 0
                else:
                    delta = abs(
                        rr.total_contacts_in_tables - prev_contacts
                    )
                    contacts_ok = (
                        delta / prev_contacts
                        <= self.config.convergence_contact_stability
                    )
            prev_contacts = rr.total_contacts_in_tables

            if success_ok and contacts_ok:
                consecutive_ok += 1
            else:
                consecutive_ok = 0

            if consecutive_ok >= 2:
                return True, rounds, time.monotonic() - start

            await self._refresh_all()

        return False, rounds, time.monotonic() - start

    async def _run_control_lookups(self) -> list[LookupMetrics]:
        n = self.config.n
        results: list[LookupMetrics] = []
        attempts = 0
        max_attempts = self.config.num_control_lookups * 5

        while (
            len(results) < self.config.num_control_lookups
            and attempts < max_attempts
        ):
            attempts += 1
            i = self._rng.randrange(n)
            j = self._rng.randrange(n)
            if i == j:
                continue
            initiator = self.nodes[i]
            target = self.nodes[j].identity.node_id
            if target in self._known_ids(initiator):
                continue
            try:
                _, metrics = await initiator.lookup_node(
                    target, with_metrics=True,
                )
                results.append(metrics)
            except Exception as exc:
                log.debug("control lookup failed: %s", exc)

        if not results and n >= 2:
            for _ in range(min(self.config.num_control_lookups, n)):
                i, j = self._rng.sample(range(n), 2)
                initiator = self.nodes[i]
                target = self.nodes[j].identity.node_id
                try:
                    _, metrics = await initiator.lookup_node(
                        target, with_metrics=True,
                    )
                    results.append(metrics)
                except Exception as exc:
                    log.debug("fallback lookup failed: %s", exc)

        log.info(
            "collected %d control lookups in %d attempts",
            len(results), attempts,
        )
        return results

    async def _check_bootstrap_offline(self) -> bool:
        if not self.nodes:
            return False
        try:
            await self.nodes[0].stop()
        except Exception as exc:
            log.warning("failed to stop bootstrap node: %s", exc)
            return False

        alive = [n for n in self.nodes[1:] if n._server is not None]
        if len(alive) < 2:
            return False

        ok_count = 0
        for _ in range(5):
            i = self._rng.randrange(len(alive))
            j = self._rng.randrange(len(alive))
            if i == j:
                continue
            initiator = alive[i]
            target = alive[j].identity.node_id
            try:
                result = await initiator.lookup_node(target)
                if any(c.node_id == target for c in result):
                    ok_count += 1
            except Exception as exc:
                log.debug("post-offline lookup failed: %s", exc)

        return ok_count >= 3

    def _build_snapshot(
        self, lookup_metrics: list[LookupMetrics],
    ) -> NetworkSnapshot:
        node_contacts: dict[bytes, int] = {}
        bucket_fill: dict[bytes, list[tuple[int, int]]] = {}
        storage_sizes: dict[bytes, int] = {}
        for node in self.nodes:
            nid = node.identity.node_id
            node_contacts[nid] = node.routing_table.total_contacts()
            fill: list[tuple[int, int]] = []
            for idx, b in enumerate(node.routing_table._buckets):
                if len(b) > 0:
                    fill.append((idx, len(b)))
            bucket_fill[nid] = fill
            storage_sizes[nid] = len(node.storage)
        return NetworkSnapshot(
            timestamp=time.monotonic(),
            n=self.config.n, k=self.config.k,
            node_contacts=node_contacts,
            bucket_fill=bucket_fill,
            storage_sizes=storage_sizes,
            lookup_metrics=lookup_metrics,
        )

    async def run(self) -> ExperimentResult:
        errors: list[str] = []
        holder_failure: HolderFailureResult | None = None
        relay_failure: RelayFailureResult | None = None
        try:
            await self._start_all()
            await self._apply_bootstrap()
            await self._refresh_all()

            converged, rounds, elapsed = await self._wait_for_convergence()
            lookup_metrics = await self._run_control_lookups()
            snapshot = self._build_snapshot(lookup_metrics)

            if not self.SKIP_FAILURES:
                holder_failure = await self._test_holder_failure()
                relay_failure = await self._test_relay_failure()

            offline_ok = await self._check_bootstrap_offline()

            return ExperimentResult(
                config=self.config,
                node_ids=[n.identity.node_id for n in self.nodes],
                addresses=self.addresses,
                convergence_rounds=rounds,
                convergence_reached=converged,
                time_to_convergence_sec=elapsed,
                bootstrap_offline_lookups_success=offline_ok,
                snapshot=snapshot,
                errors=errors,
                holder_failure=holder_failure,
                relay_failure=relay_failure,
            )
        finally:
            for node in self.nodes:
                try:
                    await node.stop()
                except Exception:
                    pass

    def _alive_indices(self) -> list[int]:
        return [
            i for i, n in enumerate(self.nodes)
            if n._server is not None
        ]

    async def _stop_node_safely(self, idx: int) -> bool:
        if idx < 0 or idx >= len(self.nodes):
            return False
        node = self.nodes[idx]
        if node._server is None:
            return False
        try:
            await node.stop()
            return True
        except Exception as exc:
            log.warning("stop node %d failed: %s", idx, exc)
            return False

    # ---- СЦЕНАРИЙ: отказ хранителя ----

    async def _test_holder_failure(self) -> HolderFailureResult | None:
        alive = self._alive_indices()
        if len(alive) < 5:
            return None

        owner_candidates = [i for i in alive if i != 0]
        if not owner_candidates:
            return None
        owner_idx = self._rng.choice(owner_candidates)
        owner = self.nodes[owner_idx]

        record = owner.create_self_record(ttl=180)
        key = record_key(record)

        t0 = time.monotonic()
        try:
            ok = await owner.put_record(record)
        except Exception as exc:
            log.warning("holder test: put_record failed: %s", exc)
            return None
        if not ok:
            log.warning("holder test: STORE quorum not reached")
            return None

        holders_idx = [
            i for i in alive
            if self.nodes[i].storage.get(key, now=time.time()) is not None
        ]
        holders_ids = [self.nodes[i].identity.node_id for i in holders_idx]

        victim_candidates = [i for i in holders_idx if i != owner_idx]
        if not victim_candidates:
            return HolderFailureResult(
                key_hex=key.hex(),
                holders=holders_ids,
                victim=b"",
                find_value_success=False,
                duration_ms=(time.monotonic() - t0) * 1000,
            )
        victim_idx = self._rng.choice(victim_candidates)
        victim_id = self.nodes[victim_idx].identity.node_id

        await self._stop_node_safely(victim_idx)
        await asyncio.sleep(0.3)

        reader_candidates = [
            i for i in self._alive_indices()
            if i not in holders_idx and i != owner_idx
        ]
        if not reader_candidates:
            return None
        reader = self.nodes[self._rng.choice(reader_candidates)]

        t0 = time.monotonic()
        try:
            found = await reader.get_record(key)
        except Exception as exc:
            log.warning("holder test: get_record failed: %s", exc)
            found = None
        duration_ms = (time.monotonic() - t0) * 1000

        log.info(
            "holder failure: holders=%d, victim=%s, find=%s in %.1f ms",
            len(holders_ids), victim_id.hex()[:8],
            found is not None, duration_ms,
        )

        return HolderFailureResult(
            key_hex=key.hex(),
            holders=holders_ids,
            victim=victim_id,
            find_value_success=found is not None,
            duration_ms=duration_ms,
        )

    # ---- СЦЕНАРИЙ: отказ релея ----

    async def _test_relay_failure(self) -> RelayFailureResult | None:
        alive = self._alive_indices()
        if len(alive) < 5:
            return None

        a_idx, d_idx = self._rng.sample(alive, 2)
        a = self.nodes[a_idx]
        d = self.nodes[d_idx]

        try:
            tunnel_id = await a.build_tunnel(d.identity.node_id)
        except Exception as exc:
            log.warning("relay test: build_tunnel failed: %s", exc)
            return None

        path = list(a._tunnels[tunnel_id]["path"])
        relay_ids = path[1:-1]
        if not relay_ids:
            return None

        victim_id = relay_ids[0]
        victim_idx = next(
            (
                i for i, n in enumerate(self.nodes)
                if n.identity.node_id == victim_id
            ),
            None,
        )
        if victim_idx is None:
            return None

        try:
            ok_before = await a.send_via_tunnel(
                tunnel_id, b"before", timeout=5.0,
            )
            if ok_before:
                await d.receive_from_tunnel(tunnel_id, timeout=5.0)
        except Exception as exc:
            log.warning("relay test: initial send failed: %s", exc)
            return None

        await self._stop_node_safely(victim_idx)
        await asyncio.sleep(0.5)

        t_rec = time.monotonic()
        try:
            ok_after, new_tid = await asyncio.wait_for(
                a.send_reliable(tunnel_id, b"after", timeout=5.0),
                timeout=30.0,
            )
        except Exception as exc:
            log.warning("relay test: send_reliable failed: %s", exc)
            ok_after, new_tid = False, tunnel_id
        duration_ms = (time.monotonic() - t_rec) * 1000

        new_path: list[bytes] | None = None
        delivery_verified = False
        if new_tid != tunnel_id and ok_after:
            t = a._tunnels.get(new_tid)
            if t is not None:
                new_path = list(t["path"])
            try:
                _, data = await d.receive_from_tunnel(
                    new_tid, timeout=5.0,
                )
                delivery_verified = (data == b"after")
            except Exception as exc:
                log.debug("relay test: receive after recovery failed: %s", exc)

        log.info(
            "relay failure: path_len=%d, victim=%s, recovery=%s "
            "(new=%s), delivery=%s, %.1f ms",
            len(path), victim_id.hex()[:8], ok_after,
            new_tid != tunnel_id, delivery_verified, duration_ms,
        )

        return RelayFailureResult(
            old_tunnel_id=tunnel_id,
            old_path=path,
            victim_relay=victim_id,
            recovery_success=ok_after and new_tid != tunnel_id,
            new_tunnel_id=new_tid if new_tid != tunnel_id else None,
            new_path=new_path,
            recovery_duration_ms=duration_ms,
            delivery_verified=delivery_verified,
        )