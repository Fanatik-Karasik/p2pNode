from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class LookupMetrics:
    """Метрики одного итеративного lookup (TZ 10.2)."""

    lookup_id: str
    initiator_node_id: bytes
    target_node_id: bytes
    target_absent_before: bool
    contacted_nodes: list[bytes] = field(default_factory=list)
    rpc_count: int = 0
    iterations: int = 0
    timeouts: int = 0
    errors: int = 0
    found: bool = False
    duration_ms: float = 0.0
    started_at: float = 0.0
    finished_at: float = 0.0

    def to_dict(self) -> dict:
        return {
            "lookup_id": self.lookup_id,
            "initiator_node_id": self.initiator_node_id.hex(),
            "target_node_id": self.target_node_id.hex(),
            "target_absent_before": self.target_absent_before,
            "contacted_nodes": [n.hex() for n in self.contacted_nodes],
            "rpc_count": self.rpc_count,
            "iterations": self.iterations,
            "timeouts": self.timeouts,
            "errors": self.errors,
            "found": self.found,
            "duration_ms": round(self.duration_ms, 3),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


@dataclass
class ConvergenceRound:
    round_index: int
    total_lookups: int
    successful_lookups: int
    total_contacts_in_tables: int
    timestamp: float = 0.0

    @property
    def success_rate(self) -> float:
        if self.total_lookups == 0:
            return 0.0
        return self.successful_lookups / self.total_lookups

    def to_dict(self) -> dict:
        return {
            "round_index": self.round_index,
            "total_lookups": self.total_lookups,
            "successful_lookups": self.successful_lookups,
            "success_rate": round(self.success_rate, 4),
            "total_contacts_in_tables": self.total_contacts_in_tables,
            "timestamp": self.timestamp,
        }


@dataclass
class NetworkSnapshot:
    """Снимок состояния DHT и lookup-метрик для проверки невырожденности."""

    timestamp: float
    n: int
    k: int
    node_contacts: dict[bytes, int]
    bucket_fill: dict[bytes, list[tuple[int, int]]]
    storage_sizes: dict[bytes, int]
    lookup_metrics: list[LookupMetrics]

    def nondegenerate_check(self) -> dict:
        n = self.n
        threshold = n - 1

        below = sum(1 for c in self.node_contacts.values() if c < threshold)
        total = len(self.node_contacts) or 1
        pct_below = below / total

        absent_lookups = [
            m for m in self.lookup_metrics if m.target_absent_before
        ]
        with_intermediate = sum(
            1 for m in absent_lookups if len(m.contacted_nodes) >= 1
        )
        successful = sum(1 for m in self.lookup_metrics if m.found)
        success_rate = (
            successful / len(self.lookup_metrics)
            if self.lookup_metrics else 0.0
        )

        return {
            "total_nodes": total,
            "nodes_below_n_minus_1": below,
            "pct_below_n_minus_1": round(pct_below, 4),
            "criteria_80pct_below_n_minus_1": pct_below >= 0.80,
            "total_lookups": len(self.lookup_metrics),
            "absent_before_lookups": len(absent_lookups),
            "criteria_30_absent_lookups": len(absent_lookups) >= 30,
            "lookups_with_intermediate": with_intermediate,
            "criteria_all_have_intermediate": (
                with_intermediate == len(absent_lookups)
                if absent_lookups else False
            ),
            "lookup_success_rate": round(success_rate, 4),
        }

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "n": self.n,
            "k": self.k,
            "node_contacts": {
                nid.hex(): c for nid, c in self.node_contacts.items()
            },
            "bucket_fill": {
                nid.hex(): fill for nid, fill in self.bucket_fill.items()
            },
            "storage_sizes": {
                nid.hex(): s for nid, s in self.storage_sizes.items()
            },
            "lookup_metrics": [m.to_dict() for m in self.lookup_metrics],
            "nondegenerate_check": self.nondegenerate_check(),
        }