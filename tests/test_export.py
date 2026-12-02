import json
import tempfile
from pathlib import Path

from p2p.experiment.bootstrap import BootstrapScheme
from p2p.experiment.export import compute_lookup_statistics, export_result
from p2p.experiment.metrics import LookupMetrics
from p2p.experiment.orchestrator import ExperimentConfig, Orchestrator


def _fake_metrics(n: int, success_ratio: float = 1.0) -> list[LookupMetrics]:
    out: list[LookupMetrics] = []
    for i in range(n):
        m = LookupMetrics(
            lookup_id=f"lookup-{i}",
            initiator_node_id=b"\x01" * 32,
            target_node_id=b"\x02" * 32,
            target_absent_before=True,
            rpc_count=3 + i % 3,
            iterations=2 + i % 2,
            timeouts=0,
            errors=0,
            found=(i / n) < success_ratio,
            duration_ms=10.0 + i * 1.5,
            started_at=1000.0 + i,
            finished_at=1000.0 + i + 0.01,
        )
        m.contacted_nodes = [b"\x03" * 32, b"\x04" * 32]
        out.append(m)
    return out


def test_compute_lookup_statistics_basic():
    metrics = _fake_metrics(25, success_ratio=0.8)
    stats = compute_lookup_statistics(metrics)
    assert stats["count"] == 25
    assert stats["success_rate"] == 0.8
    assert stats["duration_ms"]["count"] == 25
    assert stats["duration_ms"]["p95"] is not None
    assert stats["target_absent_rate"] == 1.0
    assert stats["with_intermediate_rate"] == 1.0


def test_compute_lookup_statistics_small_sample():
    metrics = _fake_metrics(10)
    stats = compute_lookup_statistics(metrics)
    assert stats["duration_ms"]["p95"] is None  # <20 наблюдений


def test_compute_lookup_statistics_empty():
    assert compute_lookup_statistics([]) == {"count": 0}


async def test_export_creates_all_files():
    with tempfile.TemporaryDirectory() as td:
        config = ExperimentConfig(
            n=4, k=2, alpha=2,
            bootstrap_scheme=BootstrapScheme.STAR,
            num_control_lookups=5,
            convergence_max_rounds=2,
            convergence_min_success=0.5,
        )
        orch = Orchestrator(config, Path(td) / "tmp")
        orch.SKIP_FAILURES = True
        result = await orch.run()

        out_dir = Path(td) / "out"
        paths = export_result(result, out_dir)

        assert paths["result"].exists()
        assert paths["summary"].exists()
        assert paths["lookups"].exists()
        assert paths["convergence"].exists()

        summary = json.loads(paths["summary"].read_text(encoding="utf-8"))
        assert summary["n"] == 4
        assert summary["k"] == 2
        assert "nondegenerate" in summary
        assert "lookup_statistics" in summary
        assert summary["holder_failure"] is None
        assert summary["relay_failure"] is None

        # lookups.csv содержит заголовок + строки
        with paths["lookups"].open(encoding="utf-8") as f:
            header = f.readline().strip().split(",")
            assert header[0] == "lookup_id"
            assert "duration_ms" in header