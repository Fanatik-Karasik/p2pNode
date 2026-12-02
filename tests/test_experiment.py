import tempfile
from pathlib import Path

import pytest

from p2p.experiment.bootstrap import (
    BootstrapScheme,
    build_bootstrap_plan,
    multi_seed,
    ring,
    star,
    tree,
)
from p2p.experiment.orchestrator import ExperimentConfig, Orchestrator


def test_star_plan():
    addrs = [f"127.0.0.1:{9000 + i}" for i in range(5)]
    plan = star(5, addrs, seed_count=1)
    assert plan[0] == []
    for i in range(1, 5):
        assert plan[i] == [addrs[0]]


def test_ring_plan():
    addrs = [f"127.0.0.1:{9000 + i}" for i in range(5)]
    plan = ring(5, addrs)
    assert plan[0] == [addrs[4]]
    assert plan[1] == [addrs[0]]
    assert plan[2] == [addrs[1]]
    assert plan[3] == [addrs[2]]
    assert plan[4] == [addrs[3]]


def test_tree_plan():
    addrs = [f"127.0.0.1:{9000 + i}" for i in range(7)]
    plan = tree(7, addrs, fanout=2)
    assert plan[0] == []
    assert plan[1] == [addrs[0]]
    assert plan[2] == [addrs[0]]
    assert plan[3] == [addrs[1]]
    assert plan[4] == [addrs[1]]
    assert plan[5] == [addrs[2]]
    assert plan[6] == [addrs[2]]


def test_multi_seed_plan():
    addrs = [f"127.0.0.1:{9000 + i}" for i in range(6)]
    plan = multi_seed(6, addrs, seed_count=3)
    for i in range(3):
        assert plan[i] == []
    for i in range(3, 6):
        assert plan[i] == addrs[:3]


def test_build_plan_validates_length():
    with pytest.raises(ValueError):
        build_bootstrap_plan(
            BootstrapScheme.STAR, 5, ["127.0.0.1:9000"],
        )


async def test_orchestrator_smoke():
    """N=4, только проверка жизнеспособности всей цепочки."""
    with tempfile.TemporaryDirectory() as td:
        config = ExperimentConfig(
            n=4, k=2, alpha=2,
            bootstrap_scheme=BootstrapScheme.STAR,
            num_control_lookups=5,
            convergence_max_rounds=3,
            convergence_min_success=0.5,
        )
        orch = Orchestrator(config, Path(td))
        result = await orch.run()
        assert len(result.node_ids) == 4
        assert len(result.convergence_rounds) >= 1
        assert result.snapshot is not None
        check = result.snapshot.nondegenerate_check()
        assert check["total_nodes"] == 4


async def test_orchestrator_nondegenerate_contract():
    """Проверяет контракт nondegenerate_check(): полный набор полей,
    корректные значения, корректная агрегация из снимка сети.

    Гарантированное выполнение критерия 80% при N=6,k=2 НЕ ожидается —
    это цель калибровки параметров (ТЗ раздел 6), а не свойство любой
    конфигурации. Реальная проверка критерия — через CLI
    run_experiment.py на N=12, k=3.
    """
    with tempfile.TemporaryDirectory() as td:
        config = ExperimentConfig(
            n=6, k=2, alpha=2,
            bootstrap_scheme=BootstrapScheme.STAR,
            num_control_lookups=10,
            convergence_max_rounds=3,
            convergence_min_success=0.5,
        )
        orch = Orchestrator(config, Path(td))
        orch.SKIP_FAILURES = True  # при N=6 нет 2 релеев для relay-теста
        result = await orch.run()
        check = result.snapshot.nondegenerate_check()

        required = [
            "total_nodes",
            "nodes_below_n_minus_1",
            "pct_below_n_minus_1",
            "criteria_80pct_below_n_minus_1",
            "total_lookups",
            "absent_before_lookups",
            "criteria_30_absent_lookups",
            "lookups_with_intermediate",
            "criteria_all_have_intermediate",
            "lookup_success_rate",
        ]
        for key in required:
            assert key in check, f"missing key {key}"

        assert check["total_nodes"] == 6
        assert 0 <= check["nodes_below_n_minus_1"] <= 6
        assert 0.0 <= check["pct_below_n_minus_1"] <= 1.0
        expected_pct = check["nodes_below_n_minus_1"] / 6
        assert abs(check["pct_below_n_minus_1"] - expected_pct) < 1e-3
        assert 0.0 <= check["lookup_success_rate"] <= 1.0
        assert isinstance(check["criteria_80pct_below_n_minus_1"], bool)
        assert isinstance(check["criteria_30_absent_lookups"], bool)
        assert isinstance(check["criteria_all_have_intermediate"], bool)

        assert len(result.snapshot.node_contacts) == 6
        assert len(result.snapshot.bucket_fill) == 6
        assert len(result.snapshot.storage_sizes) == 6